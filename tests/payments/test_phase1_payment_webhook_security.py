import hashlib
import hmac
import json
import os
import re
import sys
import unittest
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

import requests

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from app.extensions import db
from app.models import Apartment, Booking, Payment, Receipt
from app.seed import seed_database
from app.services import BookingService, PaymentService
from tests.conftest import clean_test_db, seed_test_apartment


class Phase1PaymentWebhookSecurityTestCase(unittest.TestCase):
    TEST_SECRET = 'sk_test_phase1_webhook_secret_key_123456'
    TEST_WEBHOOK_SECRET = 'whsec_test_phase1_signing_secret_95b0'
    FIXED_NOW_TS = 1760270400

    def setUp(self):
        self.app = create_app('testing')
        # Keep CSRF ENABLED to verify global CSRF protection + narrow webhook exemption
        self.app.config['WTF_CSRF_ENABLED'] = True
        self.app.config['SECRET_KEY'] = 'phase1-test-flask-secret-key'
        self.app.config['PAYSTACK_SECRET_KEY'] = self.TEST_SECRET
        self.app.config['PAYSTACK_WEBHOOK_SECRET'] = 'wrong-placeholder-must-not-be-used'

        self.app_context = self.app.app_context()
        self.app_context.push()
        clean_test_db()
        db.create_all()
        seed_database(self.app)
        seed_test_apartment()

        self.client = self.app.test_client()
        self.booking_service = BookingService()
        self.payment_service = PaymentService()

    def tearDown(self):
        clean_test_db()
        self.app_context.pop()

    def _sign_payload(self, raw_bytes, secret=None):
        key = (self.TEST_SECRET if secret is None else secret).encode('utf-8')
        return hmac.new(key, raw_bytes, hashlib.sha512).hexdigest()

    def _sign_modern_header(self, raw_bytes, timestamp=None, secret=None, key_id='whk_primary01'):
        ts = self.FIXED_NOW_TS if timestamp is None else timestamp
        sec = self.TEST_WEBHOOK_SECRET if secret is None else secret
        signed_payload = f"{ts}.".encode('ascii') + raw_bytes
        digest = hmac.new(sec.encode('utf-8'), signed_payload, hashlib.sha512).hexdigest()
        return f"t={ts},v1={key_id}:{digest}"

    def _mock_verify_success(self, reference, expected_kobo):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {'content-type': 'application/json'}
        mock_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'success',
                'reference': reference,
                'amount': expected_kobo,
                'currency': 'NGN'
            }
        }
        return mock_resp

    def _create_pending_booking_and_payment(self, day_offset=5, tx_ref='PAY-THA-TEST0001'):
        apt = Apartment.query.first()
        today = datetime.utcnow().date()
        booking, _ = self.booking_service.create_booking(
            apartment_id=apt.apartment_id,
            check_in_date=today + timedelta(days=day_offset),
            check_out_date=today + timedelta(days=day_offset + 2),
            guest_name='Phase One Guest',
            guest_email=f'guest{day_offset}@example.com',
            guest_phone='08012345678',
            guest_count=2
        )
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee or 50000.0), 2)
        booking.total_amount = expected_total
        payment = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='paystack',
            transaction_ref=tx_ref,
            paystack_reference=tx_ref,
            status='pending',
            verification_status='pending'
        )
        db.session.add(payment)
        db.session.commit()
        return booking, payment, int(round(expected_total * 100))

    def _extract_csrf_token(self, html_text):
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
        if not match:
            match = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html_text)
        self.assertIsNotNone(match, 'Expected CSRF token in rendered HTML')
        return match.group(1)

    # ------------------------------------------------------------------
    # 1. Webhook Security & CSRF Tests
    # ------------------------------------------------------------------

    @patch('app.services.requests.get')
    def test_webhook_valid_signature_succeeds_with_csrf_enabled(self, mock_get):
        booking, payment, expected_kobo = self._create_pending_booking_and_payment(
            day_offset=10, tx_ref='PAY-THA-WHOK001'
        )
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {'content-type': 'application/json'}
        mock_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'success',
                'reference': 'PAY-THA-WHOK001',
                'amount': expected_kobo,
                'currency': 'NGN'
            }
        }
        mock_get.return_value = mock_resp

        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-WHOK001'}
        }).encode('utf-8')
        signature = self._sign_payload(raw_body)

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': signature}
        )

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()['status'], 'success')

        refreshed_booking = Booking.query.get(booking.booking_id)
        refreshed_payment = Payment.query.get(payment.payment_id)
        self.assertEqual(refreshed_booking.status, 'confirmed')
        self.assertEqual(refreshed_booking.payment_status, 'VERIFIED')
        self.assertEqual(refreshed_payment.status, 'verified')
        self.assertEqual(Receipt.query.filter_by(payment_id=payment.payment_id).count(), 1)

    @patch('app.services.requests.get')
    def test_webhook_missing_signature_rejected_fail_closed(self, mock_get):
        booking, payment, _ = self._create_pending_booking_and_payment(
            day_offset=14, tx_ref='PAY-THA-NOSIG01'
        )
        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-NOSIG01'}
        }).encode('utf-8')

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json'
        )

        self.assertEqual(resp.status_code, 401)
        mock_get.assert_not_called()
        self.assertNotIn(self.TEST_SECRET, resp.get_data(as_text=True))
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'pending')

    @patch('app.services.requests.get')
    def test_webhook_invalid_signature_rejected_fail_closed(self, mock_get):
        booking, _, _ = self._create_pending_booking_and_payment(
            day_offset=18, tx_ref='PAY-THA-BADSIG1'
        )
        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-BADSIG1'}
        }).encode('utf-8')
        valid_sig = self._sign_payload(raw_body)

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': 'deadbeef0000invalid'}
        )

        self.assertEqual(resp.status_code, 401)
        mock_get.assert_not_called()
        body_text = resp.get_data(as_text=True)
        self.assertNotIn(self.TEST_SECRET, body_text)
        self.assertNotIn(valid_sig, body_text)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')

    @patch('app.services.requests.get')
    def test_webhook_missing_secret_rejected_fail_closed(self, mock_get):
        self.app.config['PAYSTACK_SECRET_KEY'] = ''
        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-NOSEC01'}
        }).encode('utf-8')

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': 'anything'}
        )

        self.assertEqual(resp.status_code, 500)
        mock_get.assert_not_called()

    def test_webhook_malformed_json_rejected(self):
        raw_body = b'{not-valid-json'
        signature = self._sign_payload(raw_body)

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': signature}
        )
        self.assertEqual(resp.status_code, 400)

        # Missing event field also rejected
        no_event_body = json.dumps({'data': {'reference': 'PAY-THA-X'}}).encode('utf-8')
        resp2 = self.client.post(
            '/payments/webhook/paystack',
            data=no_event_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_payload(no_event_body)}
        )
        self.assertEqual(resp2.status_code, 400)

        # charge.success without reference rejected
        no_ref_body = json.dumps({'event': 'charge.success', 'data': {}}).encode('utf-8')
        resp3 = self.client.post(
            '/payments/webhook/paystack',
            data=no_ref_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_payload(no_ref_body)}
        )
        self.assertEqual(resp3.status_code, 400)

    def test_csrf_remains_enforced_on_sensitive_post_routes(self):
        booking, _, _ = self._create_pending_booking_and_payment(
            day_offset=22, tx_ref='PAY-THA-CSRF001'
        )
        apt = Apartment.query.first()

        # Payment initialization POST without CSRF token must be rejected
        resp_init = self.client.post(
            f'/payments/paystack/initialize/{booking.booking_ref}',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(resp_init.status_code, 400)
        self.assertIn('CSRF', resp_init.get_json().get('message', ''))

        # Booking creation POST without CSRF token must be rejected
        resp_book = self.client.post(
            f'/bookings/create/{apt.apartment_id}',
            data={'guest_name': 'No CSRF'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(resp_book.status_code, 400)
        self.assertIn('CSRF', resp_book.get_json().get('message', ''))

    # ------------------------------------------------------------------
    # 2. Webhook Processing & Failure Classification Tests
    # ------------------------------------------------------------------

    @patch('app.services.requests.get')
    def test_webhook_unsupported_event_safely_ignored(self, mock_get):
        raw_body = json.dumps({
            'event': 'transfer.success',
            'data': {'reference': 'TRF-12345'}
        }).encode('utf-8')

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_payload(raw_body)}
        )

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()['status'], 'ignored')
        mock_get.assert_not_called()

    @patch('app.services.requests.get')
    def test_webhook_duplicate_delivery_is_idempotent(self, mock_get):
        booking, payment, expected_kobo = self._create_pending_booking_and_payment(
            day_offset=26, tx_ref='PAY-THA-DUP0001'
        )
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {'content-type': 'application/json'}
        mock_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'success',
                'reference': 'PAY-THA-DUP0001',
                'amount': expected_kobo,
                'currency': 'NGN'
            }
        }
        mock_get.return_value = mock_resp

        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-DUP0001'}
        }).encode('utf-8')
        sig = self._sign_payload(raw_body)

        r1 = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': sig}
        )
        r2 = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': sig}
        )

        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(mock_get.call_count, 1)
        self.assertEqual(Receipt.query.filter_by(payment_id=payment.payment_id).count(), 1)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')

    @patch('app.services.requests.get')
    def test_webhook_definitive_verification_failure_returns_non_2xx(self, mock_get):
        booking, payment, _ = self._create_pending_booking_and_payment(
            day_offset=30, tx_ref='PAY-THA-FAIL001'
        )
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {'content-type': 'application/json'}
        mock_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'failed',
                'reference': 'PAY-THA-FAIL001',
                'amount': 1000,
                'currency': 'NGN'
            }
        }
        mock_get.return_value = mock_resp

        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-FAIL001'}
        }).encode('utf-8')

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_payload(raw_body)}
        )

        self.assertEqual(resp.status_code, 422)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'EXPIRED')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'failed')

    @patch('app.services.requests.get')
    def test_webhook_transient_timeout_returns_503_and_preserves_pending_booking(self, mock_get):
        booking, payment, _ = self._create_pending_booking_and_payment(
            day_offset=34, tx_ref='PAY-THA-TOUT001'
        )
        mock_get.side_effect = requests.exceptions.Timeout('Paystack read timed out')

        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-TOUT001'}
        }).encode('utf-8')

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_payload(raw_body)}
        )

        self.assertEqual(resp.status_code, 503)
        self.assertNotIn('timed out', resp.get_data(as_text=True))
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Booking.query.get(booking.booking_id).payment_status, 'PENDING_PAYMENT')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'pending')

    @patch('app.services.requests.get')
    def test_webhook_paystack_5xx_returns_503_and_preserves_pending_booking(self, mock_get):
        booking, payment, _ = self._create_pending_booking_and_payment(
            day_offset=38, tx_ref='PAY-THA-502ERR1'
        )
        mock_resp = MagicMock()
        mock_resp.status_code = 502
        mock_resp.headers = {'content-type': 'text/plain'}
        mock_get.return_value = mock_resp

        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-502ERR1'}
        }).encode('utf-8')

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_payload(raw_body)}
        )

        self.assertEqual(resp.status_code, 503)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'pending')

    @patch('app.services.requests.get')
    def test_webhook_ongoing_paystack_status_not_marked_failed(self, mock_get):
        booking, payment, expected_kobo = self._create_pending_booking_and_payment(
            day_offset=42, tx_ref='PAY-THA-PEND001'
        )
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {'content-type': 'application/json'}
        mock_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'ongoing',
                'reference': 'PAY-THA-PEND001',
                'amount': expected_kobo,
                'currency': 'NGN'
            }
        }
        mock_get.return_value = mock_resp

        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-PEND001'}
        }).encode('utf-8')

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_payload(raw_body)}
        )

        self.assertEqual(resp.status_code, 503)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'pending')

    @patch('app.services.requests.get')
    def test_webhook_db_failure_returns_500_without_leaking_internals(self, mock_get):
        booking, payment, expected_kobo = self._create_pending_booking_and_payment(
            day_offset=46, tx_ref='PAY-THA-DBERR01'
        )
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {'content-type': 'application/json'}
        mock_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'success',
                'reference': 'PAY-THA-DBERR01',
                'amount': expected_kobo,
                'currency': 'NGN'
            }
        }
        mock_get.return_value = mock_resp

        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-DBERR01'}
        }).encode('utf-8')

        with patch('app.services.db.session.add', side_effect=RuntimeError('Simulated DB deadlock secret_detail')):
            resp = self.client.post(
                '/payments/webhook/paystack',
                data=raw_body,
                content_type='application/json',
                headers={'X-Paystack-Signature': self._sign_payload(raw_body)}
            )

        self.assertEqual(resp.status_code, 500)
        body_text = resp.get_data(as_text=True)
        self.assertNotIn('deadlock', body_text)
        self.assertNotIn('secret_detail', body_text)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'pending')

    # ------------------------------------------------------------------
    # 3. Payment Initialization HTTP Method Tests
    # ------------------------------------------------------------------

    @patch('app.services.requests.post')
    def test_payment_initialize_get_rejected_and_does_not_mutate_state(self, mock_post):
        apt = Apartment.query.first()
        today = datetime.utcnow().date()
        booking, _ = self.booking_service.create_booking(
            apartment_id=apt.apartment_id,
            check_in_date=today + timedelta(days=50),
            check_out_date=today + timedelta(days=52),
            guest_name='Get Method Guest',
            guest_email='getmethod@example.com',
            guest_phone='08011112222'
        )

        resp = self.client.get(f'/payments/paystack/initialize/{booking.booking_ref}')

        self.assertEqual(resp.status_code, 405)
        mock_post.assert_not_called()
        self.assertEqual(Payment.query.filter_by(booking_id=booking.booking_id).count(), 0)

    @patch('app.services.requests.post')
    def test_payment_initialize_post_with_csrf_succeeds(self, mock_post):
        from app.models import Role, User
        apt = Apartment.query.first()
        today = datetime.utcnow().date()
        cust_role = Role.query.filter_by(role_name='Customer').first()
        owner = User(
            full_name='Post Init Guest',
            email='postinit@example.com',
            phone='08011113333',
            role_id=cust_role.role_id,
            status='active'
        )
        owner.set_password('TestPass123!')
        db.session.add(owner)
        db.session.commit()

        booking, _ = self.booking_service.create_booking(
            apartment_id=apt.apartment_id,
            check_in_date=today + timedelta(days=54),
            check_out_date=today + timedelta(days=56),
            guest_name='Post Init Guest',
            guest_email='postinit@example.com',
            guest_phone='08011113333',
            user_id=owner.user_id
        )

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(owner.user_id)
            sess['_fresh'] = True

        # Fetch CSRF token from booking detail page (real authenticated user flow)
        detail_resp = self.client.get(f'/bookings/detail/{booking.booking_ref}')
        self.assertEqual(detail_resp.status_code, 200)
        csrf_token = self._extract_csrf_token(detail_resp.get_data(as_text=True))

        mock_post_resp = MagicMock()
        mock_post_resp.status_code = 200
        mock_post_resp.headers = {'content-type': 'application/json'}
        mock_post_resp.json.return_value = {
            'status': True,
            'data': {
                'authorization_url': 'https://checkout.paystack.com/phase1-test',
                'reference': 'PAY-THA-INITOK'
            }
        }
        mock_post.return_value = mock_post_resp

        resp = self.client.post(
            f'/payments/paystack/initialize/{booking.booking_ref}',
            data={'csrf_token': csrf_token},
            headers={'Referer': f'https://localhost/bookings/detail/{booking.booking_ref}'}
        )

        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers['Location'], 'https://checkout.paystack.com/phase1-test')
        self.assertEqual(Payment.query.filter_by(booking_id=booking.booking_id).count(), 1)

    @patch('app.services.requests.post')
    def test_existing_booking_detail_checkout_workflow_remains_functional(self, mock_post):
        from app.models import Role, User
        apt = Apartment.query.first()
        today = datetime.utcnow().date()
        cust_role = Role.query.filter_by(role_name='Customer').first()
        owner = User(
            full_name='Detail Flow Guest',
            email='detailflow@example.com',
            phone='08011114444',
            role_id=cust_role.role_id,
            status='active'
        )
        owner.set_password('TestPass123!')
        db.session.add(owner)
        db.session.commit()

        booking, _ = self.booking_service.create_booking(
            apartment_id=apt.apartment_id,
            check_in_date=today + timedelta(days=58),
            check_out_date=today + timedelta(days=60),
            guest_name='Detail Flow Guest',
            guest_email='detailflow@example.com',
            guest_phone='08011114444',
            user_id=owner.user_id
        )

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(owner.user_id)
            sess['_fresh'] = True

        detail_resp = self.client.get(f'/bookings/detail/{booking.booking_ref}')
        self.assertEqual(detail_resp.status_code, 200)
        csrf_token = self._extract_csrf_token(detail_resp.get_data(as_text=True))

        mock_post_resp = MagicMock()
        mock_post_resp.status_code = 200
        mock_post_resp.headers = {'content-type': 'application/json'}
        mock_post_resp.json.return_value = {
            'status': True,
            'data': {
                'authorization_url': 'https://checkout.paystack.com/detail-checkout',
                'reference': 'PAY-THA-DETAIL'
            }
        }
        mock_post.return_value = mock_post_resp

        post_resp = self.client.post(
            f'/bookings/detail/{booking.booking_ref}',
            data={'csrf_token': csrf_token, 'payment_method': 'paystack'},
            headers={'Referer': f'https://localhost/bookings/detail/{booking.booking_ref}'}
        )

        self.assertEqual(post_resp.status_code, 302)
        self.assertEqual(post_resp.headers['Location'], 'https://checkout.paystack.com/detail-checkout')

    # ------------------------------------------------------------------
    # 4. Payment Verification Route Reliability Tests
    # ------------------------------------------------------------------

    @patch('app.services.requests.get')
    def test_verify_route_valid_reference_redirects_to_success(self, mock_get):
        from app.models import Role, User
        booking, _, expected_kobo = self._create_pending_booking_and_payment(
            day_offset=62, tx_ref='PAY-THA-VEROK01'
        )
        cust_role = Role.query.filter_by(role_name='Customer').first()
        owner = User(
            full_name='Verify Success Owner',
            email='verok_owner@example.com',
            phone='08011115555',
            role_id=cust_role.role_id,
            status='active'
        )
        owner.set_password('TestPass123!')
        db.session.add(owner)
        db.session.flush()
        booking.user_id = owner.user_id
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(owner.user_id)
            sess['_fresh'] = True

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {'content-type': 'application/json'}
        mock_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'success',
                'reference': 'PAY-THA-VEROK01',
                'amount': expected_kobo,
                'currency': 'NGN'
            }
        }
        mock_get.return_value = mock_resp

        resp = self.client.get('/payments/verify/PAY-THA-VEROK01')

        self.assertEqual(resp.status_code, 302)
        self.assertIn(f'/bookings/success/{booking.booking_ref}', resp.headers['Location'])

    @patch('app.services.requests.get')
    def test_verify_route_failed_reference_redirects_to_booking_detail(self, mock_get):
        from app.models import Role, User
        booking, _, _ = self._create_pending_booking_and_payment(
            day_offset=66, tx_ref='PAY-THA-VERFL01'
        )
        cust_role = Role.query.filter_by(role_name='Customer').first()
        owner = User(
            full_name='Verify Failed Owner',
            email='verfl_owner@example.com',
            phone='08011116666',
            role_id=cust_role.role_id,
            status='active'
        )
        owner.set_password('TestPass123!')
        db.session.add(owner)
        db.session.flush()
        booking.user_id = owner.user_id
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(owner.user_id)
            sess['_fresh'] = True

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {'content-type': 'application/json'}
        mock_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'failed',
                'reference': 'PAY-THA-VERFL01',
                'amount': 500,
                'currency': 'NGN'
            }
        }
        mock_get.return_value = mock_resp

        resp = self.client.get('/payments/verify/PAY-THA-VERFL01')

        self.assertEqual(resp.status_code, 302)
        self.assertIn(f'/bookings/detail/{booking.booking_ref}', resp.headers['Location'])

    def test_verify_route_unknown_reference_no_build_error(self):
        from app.models import Role, User
        cust_role = Role.query.filter_by(role_name='Customer').first()
        user = User(
            full_name='Unknown Ref Tester',
            email='unkref@example.com',
            phone='08011117777',
            role_id=cust_role.role_id,
            status='active'
        )
        user.set_password('TestPass123!')
        db.session.add(user)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.user_id)
            sess['_fresh'] = True

        resp = self.client.get('/payments/verify/UNKNOWN-NONEXISTENT-REF-999')

        self.assertEqual(resp.status_code, 302)
        self.assertIn('/apartments/', resp.headers['Location'])
        body_text = resp.get_data(as_text=True)
        self.assertNotIn('BuildError', body_text)
        self.assertNotIn('Traceback', body_text)

    @patch('app.routes.payment.payment_service.verify_paystack_payment_detailed')
    def test_verify_route_unexpected_exception_no_stack_trace_exposed(self, mock_verify):
        from app.models import Role, User
        cust_role = Role.query.filter_by(role_name='Customer').first()
        user = User(
            full_name='Crash Test User',
            email='crashtest@example.com',
            phone='08011118888',
            role_id=cust_role.role_id,
            status='active'
        )
        user.set_password('TestPass123!')
        db.session.add(user)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.user_id)
            sess['_fresh'] = True

        mock_verify.side_effect = RuntimeError('Internal sensitive failure trace')

        resp = self.client.get('/payments/verify/PAY-THA-CRASH01', follow_redirects=False)

        self.assertEqual(resp.status_code, 302)
        self.assertIn('/apartments/', resp.headers['Location'])
        body_text = resp.get_data(as_text=True)
        self.assertNotIn('Internal sensitive failure trace', body_text)
        self.assertNotIn('Traceback', body_text)

    @patch('app.services.requests.get')
    def test_cancelled_booking_cannot_be_confirmed_via_callback_webhook_or_reinit(self, mock_get):
        from app.models import Role, User
        booking, payment, expected_kobo = self._create_pending_booking_and_payment(
            day_offset=70, tx_ref='PAY-THA-CANBLK1'
        )
        cust_role = Role.query.filter_by(role_name='Customer').first()
        owner = User(
            full_name='Cancelled Owner',
            email='canowner@example.com',
            phone='08011119999',
            role_id=cust_role.role_id,
            status='active'
        )
        owner.set_password('TestPass123!')
        db.session.add(owner)
        db.session.flush()
        booking.user_id = owner.user_id
        booking.status = 'cancelled'
        booking.payment_status = 'CANCELLED'
        db.session.commit()

        # 1. Cannot initialize payment for cancelled booking
        res, msg = self.payment_service.initialize_paystack_payment(booking.booking_ref)
        self.assertIsNone(res)
        self.assertIn('cancelled', msg.lower())

        # 2. Authenticated owner callback cannot confirm cancelled booking
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(owner.user_id)
            sess['_fresh'] = True

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {'content-type': 'application/json'}
        mock_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'success',
                'reference': 'PAY-THA-CANBLK1',
                'amount': expected_kobo,
                'currency': 'NGN'
            }
        }
        mock_get.return_value = mock_resp

        cb_resp = self.client.get('/payments/paystack/callback?reference=PAY-THA-CANBLK1')
        self.assertEqual(cb_resp.status_code, 302)
        self.assertNotIn('/bookings/success/', cb_resp.headers['Location'])
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'cancelled')
        mock_get.assert_not_called()

        # 3. Webhook cannot confirm cancelled booking
        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-CANBLK1'}
        }).encode('utf-8')
        wh_resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_payload(raw_body)}
        )
        self.assertEqual(wh_resp.status_code, 422)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'cancelled')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'pending')

    @patch('app.services.requests.get')
    def test_duplicate_webhook_after_checkout_does_not_downgrade_booking_status(self, mock_get):
        booking, payment, expected_kobo = self._create_pending_booking_and_payment(
            day_offset=74, tx_ref='PAY-THA-POSTCK1'
        )
        payment.status = 'verified'
        payment.verification_status = 'verified'
        booking.status = 'checked_out'
        booking.payment_status = 'VERIFIED'
        booking.checked_out_at = datetime.utcnow()
        db.session.commit()

        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-POSTCK1'}
        }).encode('utf-8')
        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_payload(raw_body)}
        )

        self.assertEqual(resp.status_code, 200)
        mock_get.assert_not_called()
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'checked_out')

    # ------------------------------------------------------------------
    # 5. Modern Paystack-Signature (whsec_) & Dual-Mode Precedence Tests
    # ------------------------------------------------------------------

    @patch('app.routes.payment.time.time', return_value=1760270400.0)
    @patch('app.services.requests.get')
    def test_modern_paystack_signature_valid_whsec_accepted_and_confirms(self, mock_get, _mock_time):
        self.app.config['PAYSTACK_WEBHOOK_SECRET'] = self.TEST_WEBHOOK_SECRET
        booking, payment, expected_kobo = self._create_pending_booking_and_payment(
            day_offset=78, tx_ref='PAY-THA-NEWWH01'
        )
        mock_get.return_value = self._mock_verify_success('PAY-THA-NEWWH01', expected_kobo)

        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-NEWWH01'}
        }).encode('utf-8')
        header_val = self._sign_modern_header(raw_body)

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'Paystack-Signature': header_val}
        )

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()['status'], 'success')
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'verified')
        self.assertEqual(Receipt.query.filter_by(payment_id=payment.payment_id).count(), 1)

    @patch('app.routes.payment.time.time', return_value=1760270400.0)
    @patch('app.services.requests.get')
    def test_modern_signature_requires_complete_whsec_prefix_and_rejects_wrong_secret_or_tampered_body(self, mock_get, _mock_time):
        self.app.config['PAYSTACK_WEBHOOK_SECRET'] = self.TEST_WEBHOOK_SECRET
        booking, payment, _ = self._create_pending_booking_and_payment(
            day_offset=82, tx_ref='PAY-THA-NEWBAD1'
        )
        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-NEWBAD1'}
        }).encode('utf-8')

        # 1. Tampered raw body (same valid signature for original body) rejected
        valid_sig_for_orig = self._sign_modern_header(raw_body)
        tampered_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-NEWBAD1', 'tampered': True}
        }).encode('utf-8')
        r_tamper = self.client.post(
            '/payments/webhook/paystack',
            data=tampered_body,
            content_type='application/json',
            headers={'Paystack-Signature': valid_sig_for_orig}
        )
        self.assertEqual(r_tamper.status_code, 401)

        # 2. Signed with stripped 'whsec_' prefix rejected (must use complete whsec_ secret)
        stripped_secret = self.TEST_WEBHOOK_SECRET[len('whsec_'):]
        r_stripped = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'Paystack-Signature': self._sign_modern_header(raw_body, secret=stripped_secret)}
        )
        self.assertEqual(r_stripped.status_code, 401)

        # 3. Signed with wrong whsec_ secret or API secret key rejected
        for bad_secret in ('whsec_wrong_signing_secret_0000', self.TEST_SECRET):
            r_wrong = self.client.post(
                '/payments/webhook/paystack',
                data=raw_body,
                content_type='application/json',
                headers={'Paystack-Signature': self._sign_modern_header(raw_body, secret=bad_secret)}
            )
            self.assertEqual(r_wrong.status_code, 401)
            self.assertNotIn(self.TEST_WEBHOOK_SECRET, r_wrong.get_data(as_text=True))

        mock_get.assert_not_called()
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'pending')

    @patch('app.routes.payment.time.time', return_value=1760270400.0)
    @patch('app.services.requests.get')
    def test_modern_signature_missing_webhook_secret_config_fails_closed(self, mock_get, _mock_time):
        self.app.config['PAYSTACK_WEBHOOK_SECRET'] = ''
        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-NOMODSEC'}
        }).encode('utf-8')

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'Paystack-Signature': self._sign_modern_header(raw_body)}
        )
        self.assertEqual(resp.status_code, 500)
        mock_get.assert_not_called()

    @patch('app.routes.payment.time.time', return_value=1760270400.0)
    @patch('app.services.requests.get')
    def test_modern_signature_timestamp_tolerance_and_malformed_timestamps(self, mock_get, _mock_time):
        self.app.config['PAYSTACK_WEBHOOK_SECRET'] = self.TEST_WEBHOOK_SECRET
        booking_past, _, kobo_past = self._create_pending_booking_and_payment(
            day_offset=86, tx_ref='PAY-THA-TSOK1'
        )
        booking_future, _, kobo_future = self._create_pending_booking_and_payment(
            day_offset=90, tx_ref='PAY-THA-TSOK2'
        )

        # Within 300s boundary in past (t = now - 300) and future (t = now + 300) -> accepted
        body_past = json.dumps({'event': 'charge.success', 'data': {'reference': 'PAY-THA-TSOK1'}}).encode('utf-8')
        mock_get.return_value = self._mock_verify_success('PAY-THA-TSOK1', kobo_past)
        r_ok_past = self.client.post(
            '/payments/webhook/paystack',
            data=body_past,
            content_type='application/json',
            headers={'Paystack-Signature': self._sign_modern_header(body_past, timestamp=self.FIXED_NOW_TS - 300)}
        )
        self.assertEqual(r_ok_past.status_code, 200)
        self.assertEqual(Booking.query.get(booking_past.booking_id).status, 'confirmed')

        body_future = json.dumps({'event': 'charge.success', 'data': {'reference': 'PAY-THA-TSOK2'}}).encode('utf-8')
        mock_get.return_value = self._mock_verify_success('PAY-THA-TSOK2', kobo_future)
        r_ok_future = self.client.post(
            '/payments/webhook/paystack',
            data=body_future,
            content_type='application/json',
            headers={'Paystack-Signature': self._sign_modern_header(body_future, timestamp=self.FIXED_NOW_TS + 300)}
        )
        self.assertEqual(r_ok_future.status_code, 200)
        self.assertEqual(Booking.query.get(booking_future.booking_id).status, 'confirmed')

        # Expired (>300s past), too far in future (>300s), and malformed timestamps -> 401
        mock_get.reset_mock()
        _, _, _ = self._create_pending_booking_and_payment(day_offset=94, tx_ref='PAY-THA-TSBAD')
        bad_body = json.dumps({'event': 'charge.success', 'data': {'reference': 'PAY-THA-TSBAD'}}).encode('utf-8')
        bad_timestamps = [
            self.FIXED_NOW_TS - 301,
            self.FIXED_NOW_TS + 301,
            'notanumber',
            '-1760270400',
            '1760270400.5',
            '1760_270_400',
        ]
        for bad_ts in bad_timestamps:
            resp = self.client.post(
                '/payments/webhook/paystack',
                data=bad_body,
                content_type='application/json',
                headers={'Paystack-Signature': self._sign_modern_header(bad_body, timestamp=bad_ts)}
            )
            self.assertEqual(resp.status_code, 401, f"Expected 401 for timestamp={bad_ts!r}")

        mock_get.assert_not_called()

    @patch('app.routes.payment.time.time', return_value=1760270400.0)
    @patch('app.services.requests.get')
    def test_modern_signature_malformed_headers_rejected_safely(self, mock_get, _mock_time):
        self.app.config['PAYSTACK_WEBHOOK_SECRET'] = self.TEST_WEBHOOK_SECRET
        raw_body = json.dumps({'event': 'charge.success', 'data': {'reference': 'PAY-THA-MALF'}}).encode('utf-8')
        valid_sig = hmac.new(
            self.TEST_WEBHOOK_SECRET.encode('utf-8'),
            f"{self.FIXED_NOW_TS}.".encode('ascii') + raw_body,
            hashlib.sha512
        ).hexdigest()

        malformed_headers = [
            '',
            '   ',
            'garbage-no-equals',
            f't={self.FIXED_NOW_TS}',
            f'v1=whk_1:{valid_sig}',
            f't={self.FIXED_NOW_TS},v1=missingcolon',
            f't={self.FIXED_NOW_TS},v1=:{valid_sig}',
            f't={self.FIXED_NOW_TS},v1=whk_1:',
            f't={self.FIXED_NOW_TS},t={self.FIXED_NOW_TS},v1=whk_1:{valid_sig}',
            f't={self.FIXED_NOW_TS},v1=whk_1:non_ascii_\u00e9',
        ]
        for hdr in malformed_headers:
            resp = self.client.post(
                '/payments/webhook/paystack',
                data=raw_body,
                content_type='application/json',
                headers={'Paystack-Signature': hdr}
            )
            self.assertEqual(resp.status_code, 401, f"Expected 401 for malformed header={hdr!r}")

        mock_get.assert_not_called()

    @patch('app.routes.payment.time.time', return_value=1760270400.0)
    @patch('app.services.requests.get')
    def test_modern_signature_multiple_v1_and_rotation_accepts_when_one_valid(self, mock_get, _mock_time):
        self.app.config['PAYSTACK_WEBHOOK_SECRET'] = self.TEST_WEBHOOK_SECRET
        booking, _, expected_kobo = self._create_pending_booking_and_payment(
            day_offset=98, tx_ref='PAY-THA-ROTATE1'
        )
        mock_get.return_value = self._mock_verify_success('PAY-THA-ROTATE1', expected_kobo)

        raw_body = json.dumps({'event': 'charge.success', 'data': {'reference': 'PAY-THA-ROTATE1'}}).encode('utf-8')
        signed_payload = f"{self.FIXED_NOW_TS}.".encode('ascii') + raw_body
        old_invalid_digest = hmac.new(b'whsec_retired_old_key_0000', signed_payload, hashlib.sha512).hexdigest()
        current_valid_digest = hmac.new(self.TEST_WEBHOOK_SECRET.encode('utf-8'), signed_payload, hashlib.sha512).hexdigest()

        rotated_header = (
            f"t={self.FIXED_NOW_TS},"
            f"v1=whk_old_retired:{old_invalid_digest},"
            f"v1=whk_new_active:{current_valid_digest}"
        )
        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'Paystack-Signature': rotated_header}
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()['status'], 'success')
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')

    @patch('app.routes.payment.time.time', return_value=1760270400.0)
    @patch('app.services.requests.get')
    def test_invalid_modern_signature_does_not_fall_back_to_valid_legacy_signature(self, mock_get, _mock_time):
        self.app.config['PAYSTACK_WEBHOOK_SECRET'] = self.TEST_WEBHOOK_SECRET
        booking, payment, _ = self._create_pending_booking_and_payment(
            day_offset=102, tx_ref='PAY-THA-NOFALLBACK'
        )
        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-NOFALLBACK'}
        }).encode('utf-8')
        valid_legacy_sig = self._sign_payload(raw_body)

        # Invalid/wrong-secret Paystack-Signature + valid X-Paystack-Signature -> MUST reject 401
        r_wrong = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={
                'Paystack-Signature': self._sign_modern_header(raw_body, secret='whsec_attacker_wrong'),
                'X-Paystack-Signature': valid_legacy_sig,
            }
        )
        self.assertEqual(r_wrong.status_code, 401)

        # Expired Paystack-Signature + valid X-Paystack-Signature -> MUST reject 401
        r_expired = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={
                'Paystack-Signature': self._sign_modern_header(raw_body, timestamp=self.FIXED_NOW_TS - 301),
                'X-Paystack-Signature': valid_legacy_sig,
            }
        )
        self.assertEqual(r_expired.status_code, 401)

        # Empty Paystack-Signature header + valid X-Paystack-Signature -> MUST reject 401
        r_empty = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={
                'Paystack-Signature': '',
                'X-Paystack-Signature': valid_legacy_sig,
            }
        )
        self.assertEqual(r_empty.status_code, 401)

        mock_get.assert_not_called()
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'pending')

    @patch('app.services.requests.get')
    def test_legacy_signature_rejected_when_signed_with_webhook_secret_instead_of_secret_key(self, mock_get):
        self.app.config['PAYSTACK_WEBHOOK_SECRET'] = self.TEST_WEBHOOK_SECRET
        booking, payment, _ = self._create_pending_booking_and_payment(
            day_offset=106, tx_ref='PAY-THA-LEGWRONG'
        )
        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-LEGWRONG'}
        }).encode('utf-8')

        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_payload(raw_body, secret=self.TEST_WEBHOOK_SECRET)}
        )
        self.assertEqual(resp.status_code, 401)
        mock_get.assert_not_called()
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'pending')

    @patch('app.routes.payment.time.time', return_value=1760270400.0)
    @patch('app.services.requests.get')
    def test_modern_signature_hardening_rejects_long_timestamps_bad_lengths_nonhex_and_bad_key_ids(self, mock_get, _mock_time):
        self.app.config['PAYSTACK_WEBHOOK_SECRET'] = self.TEST_WEBHOOK_SECRET
        booking, payment, _ = self._create_pending_booking_and_payment(
            day_offset=110, tx_ref='PAY-THA-HARDEN1'
        )
        raw_body = json.dumps({'event': 'charge.success', 'data': {'reference': 'PAY-THA-HARDEN1'}}).encode('utf-8')
        signed_payload = f"{self.FIXED_NOW_TS}.".encode('ascii') + raw_body
        valid_hex = hmac.new(self.TEST_WEBHOOK_SECRET.encode('utf-8'), signed_payload, hashlib.sha512).hexdigest()

        # 1. Extremely long numeric timestamps (including >4300 digits that trigger Python int() ValueError) -> 401, never 500
        for huge_ts in ('9' * 20, '9' * 5000, '00' + str(self.FIXED_NOW_TS)):
            resp_ts = self.client.post(
                '/payments/webhook/paystack',
                data=raw_body,
                content_type='application/json',
                headers={'Paystack-Signature': f"t={huge_ts},v1=whk_primary01:{valid_hex}"}
            )
            self.assertEqual(resp_ts.status_code, 401, f"Expected 401 for huge/bad timestamp len={len(huge_ts)}")

        # 2. Invalid signature lengths (short / 127 chars / 129 chars) -> 401
        for bad_sig in ('deadbeef', valid_hex[:-1], valid_hex + 'a'):
            resp_len = self.client.post(
                '/payments/webhook/paystack',
                data=raw_body,
                content_type='application/json',
                headers={'Paystack-Signature': f"t={self.FIXED_NOW_TS},v1=whk_primary01:{bad_sig}"}
            )
            self.assertEqual(resp_len.status_code, 401, f"Expected 401 for signature length={len(bad_sig)}")

        # 3. Non-hexadecimal 128-char signatures -> 401
        non_hex_128 = 'g' + valid_hex[1:]
        non_hex_symbol = '!' + valid_hex[1:]
        for bad_hex in (non_hex_128, non_hex_symbol):
            resp_hex = self.client.post(
                '/payments/webhook/paystack',
                data=raw_body,
                content_type='application/json',
                headers={'Paystack-Signature': f"t={self.FIXED_NOW_TS},v1=whk_primary01:{bad_hex}"}
            )
            self.assertEqual(resp_hex.status_code, 401)

        # 4. Invalid key ID formats (missing whk_ prefix, bare whk_, whitespace/invalid chars) -> 401
        for bad_key_id in ('key_12345', 'pk_live_123', 'whk_', 'whk_bad key', 'whk_bad:col'):
            resp_kid = self.client.post(
                '/payments/webhook/paystack',
                data=raw_body,
                content_type='application/json',
                headers={'Paystack-Signature': f"t={self.FIXED_NOW_TS},v1={bad_key_id}:{valid_hex}"}
            )
            self.assertEqual(resp_kid.status_code, 401, f"Expected 401 for key_id={bad_key_id!r}")

        mock_get.assert_not_called()
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'pending')

    @patch('app.routes.payment.time.time', return_value=1760270400.0)
    @patch('app.services.requests.get')
    def test_modern_signature_ignores_unknown_header_fields_with_valid_v1(self, mock_get, _mock_time):
        self.app.config['PAYSTACK_WEBHOOK_SECRET'] = self.TEST_WEBHOOK_SECRET
        booking, payment, expected_kobo = self._create_pending_booking_and_payment(
            day_offset=114, tx_ref='PAY-THA-UNKFLD1'
        )
        mock_get.return_value = self._mock_verify_success('PAY-THA-UNKFLD1', expected_kobo)

        raw_body = json.dumps({'event': 'charge.success', 'data': {'reference': 'PAY-THA-UNKFLD1'}}).encode('utf-8')
        signed_payload = f"{self.FIXED_NOW_TS}.".encode('ascii') + raw_body
        valid_hex = hmac.new(self.TEST_WEBHOOK_SECRET.encode('utf-8'), signed_payload, hashlib.sha512).hexdigest()

        header_with_unknown = f"t={self.FIXED_NOW_TS},v0=future:ignored_sig,alg=hmac-sha512,v1=whk_live01:{valid_hex}"
        resp = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'Paystack-Signature': header_with_unknown}
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()['status'], 'success')
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'verified')


if __name__ == '__main__':
    unittest.main()
