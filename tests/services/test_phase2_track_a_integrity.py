import hashlib
import hmac
import json
import os
import sys
import unittest
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from app.extensions import db
from app.models import (
    Agent,
    Apartment,
    Availability,
    Booking,
    Commission,
    CorporateEnquiry,
    Inspection,
    Notification,
    Payment,
    Receipt,
    Refund,
    Role,
    User,
)
from app.seed import seed_database
from app.services import ApartmentService, BookingService, PaymentService
from tests.conftest import clean_test_db, seed_test_apartment


class Phase2TrackAIntegrityTestCase(unittest.TestCase):
    TEST_SECRET = 'sk_test_phase2_track_a_secret_123456'

    def setUp(self):
        self.app = create_app('testing')
        self.app.config['SECRET_KEY'] = 'phase2-track-a-test-key'
        self.app.config['PAYSTACK_SECRET_KEY'] = self.TEST_SECRET
        self.app_context = self.app.app_context()
        self.app_context.push()
        clean_test_db()
        db.create_all()
        seed_database(self.app)
        seed_test_apartment()

        self.client = self.app.test_client()
        self.booking_service = BookingService()
        self.payment_service = PaymentService()
        self.apt_service = ApartmentService()
        self.admin_user = User.query.filter_by(email='admin@theheightapartment.com').first()

    def tearDown(self):
        clean_test_db()
        self.app_context.pop()

    def _login_as_admin(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin_user.user_id)
            sess['_fresh'] = True

    def _sign_webhook(self, raw_body):
        return hmac.new(self.TEST_SECRET.encode('utf-8'), raw_body, hashlib.sha512).hexdigest()

    def _mock_paystack_init(self, auth_url='https://checkout.paystack.com/attempt'):
        m = MagicMock()
        m.status_code = 200
        m.headers = {'content-type': 'application/json'}
        m.json.return_value = {'status': True, 'data': {'authorization_url': auth_url}}
        return m

    def _mock_paystack_verify(self, reference, amount_kobo, status='success'):
        m = MagicMock()
        m.status_code = 200
        m.headers = {'content-type': 'application/json'}
        m.json.return_value = {
            'status': True if status == 'success' else False,
            'data': {
                'status': status,
                'reference': reference,
                'amount': amount_kobo,
                'currency': 'NGN'
            }
        }
        return m

    def _create_booking(self, apt_id=None, day_offset=5, nights=2, email='p2guest@example.com'):
        apt = Apartment.query.get(apt_id) if apt_id else Apartment.query.first()
        today = datetime.utcnow().date()
        booking, msg = self.booking_service.create_booking(
            apartment_id=apt.apartment_id,
            check_in_date=today + timedelta(days=day_offset),
            check_out_date=today + timedelta(days=day_offset + nights),
            guest_name='Phase 2 Guest',
            guest_email=email,
            guest_phone='08012340000',
            guest_count=2
        )
        return booking, msg

    # ==================================================================
    # STAGE 1 — PAYMENT ATTEMPT INTEGRITY (P2-CRIT-01, P2-CRIT-03, P2-HIGH-04, P2-LOW-02)
    # ==================================================================

    @patch('app.services.requests.get')
    @patch('app.services.requests.post')
    def test_s1_retry_preserves_prior_payment_reference_and_allows_first_attempt_verification(self, mock_post, mock_get):
        booking, _ = self._create_booking(day_offset=5, email='retry1@example.com')
        mock_post.return_value = self._mock_paystack_init()

        r1, _ = self.payment_service.initialize_paystack_payment(booking.booking_ref)
        r2, _ = self.payment_service.initialize_paystack_payment(booking.booking_ref)

        ref1 = r1['reference']
        ref2 = r2['reference']
        self.assertNotEqual(ref1, ref2)

        # Both payment attempts must remain persisted in DB
        payments = Payment.query.filter_by(booking_id=booking.booking_id).all()
        self.assertEqual(len(payments), 2)
        self.assertEqual({p.transaction_ref for p in payments}, {ref1, ref2})

        # Customer completes payment using Attempt #1 (ref1) -> must still verify and confirm!
        expected_kobo = int(round(float(booking.total_amount) * 100))
        mock_get.return_value = self._mock_paystack_verify(ref1, expected_kobo, status='success')

        res = self.payment_service.verify_paystack_payment_detailed(ref1)
        self.assertTrue(res['success'])
        self.assertEqual(res['outcome'], 'verified')
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')
        self.assertEqual(Booking.query.get(booking.booking_id).payment_reference, ref1)

    @patch('app.services.requests.get')
    @patch('app.services.requests.post')
    def test_s1_failed_older_attempt_does_not_corrupt_already_confirmed_booking(self, mock_post, mock_get):
        booking, _ = self._create_booking(day_offset=9, email='failold@example.com')
        mock_post.return_value = self._mock_paystack_init()

        r1, _ = self.payment_service.initialize_paystack_payment(booking.booking_ref)
        r2, _ = self.payment_service.initialize_paystack_payment(booking.booking_ref)
        ref1, ref2 = r1['reference'], r2['reference']
        expected_kobo = int(round(float(booking.total_amount) * 100))

        # Attempt #2 succeeds and confirms booking
        mock_get.return_value = self._mock_paystack_verify(ref2, expected_kobo, status='success')
        res2 = self.payment_service.verify_paystack_payment_detailed(ref2)
        self.assertTrue(res2['success'])
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')

        # Older Attempt #1 arrives later with failed status -> must NOT corrupt confirmed booking!
        mock_get.return_value = self._mock_paystack_verify(ref1, expected_kobo, status='failed')
        res1 = self.payment_service.verify_paystack_payment_detailed(ref1)
        self.assertFalse(res1['success'])
        self.assertEqual(res1['outcome'], 'terminal_failure')

        refreshed_booking = Booking.query.get(booking.booking_id)
        p1 = Payment.query.filter_by(transaction_ref=ref1).first()
        p2 = Payment.query.filter_by(transaction_ref=ref2).first()
        self.assertEqual(refreshed_booking.status, 'confirmed')
        self.assertEqual(refreshed_booking.payment_status, 'VERIFIED')
        self.assertEqual(p1.status, 'failed')
        self.assertEqual(p2.status, 'verified')

    @patch('app.services.requests.get')
    @patch('app.services.requests.post')
    def test_s1_duplicate_successful_charge_flagged_without_duplicate_receipt_and_idempotent(self, mock_post, mock_get):
        booking, _ = self._create_booking(day_offset=13, email='dupcharge@example.com')
        mock_post.return_value = self._mock_paystack_init()

        r1, _ = self.payment_service.initialize_paystack_payment(booking.booking_ref)
        r2, _ = self.payment_service.initialize_paystack_payment(booking.booking_ref)
        ref1, ref2 = r1['reference'], r2['reference']
        expected_kobo = int(round(float(booking.total_amount) * 100))

        # Attempt #1 confirms booking and generates 1 receipt
        mock_get.return_value = self._mock_paystack_verify(ref1, expected_kobo, status='success')
        res1 = self.payment_service.verify_paystack_payment_detailed(ref1)
        self.assertEqual(res1['outcome'], 'verified')
        self.assertEqual(Receipt.query.count(), 1)

        # Attempt #2 ALSO succeeds on Paystack -> flagged as duplicate_charge, NO 2nd receipt
        mock_get.return_value = self._mock_paystack_verify(ref2, expected_kobo, status='success')
        raw_body = json.dumps({'event': 'charge.success', 'data': {'reference': ref2}}).encode('utf-8')
        wh = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_webhook(raw_body)}
        )
        self.assertEqual(wh.status_code, 200)
        self.assertEqual(wh.get_json()['status'], 'flagged')

        p2 = Payment.query.filter_by(transaction_ref=ref2).first()
        self.assertEqual(p2.status, 'duplicate_charge')
        self.assertEqual(p2.verification_status, 'duplicate_review')
        self.assertEqual(Receipt.query.count(), 1)
        self.assertEqual(
            Notification.query.filter_by(notification_type='DUPLICATE_PAYMENT_DETECTED').count(), 1
        )

        # Repeat webhook for duplicate charge -> idempotent, zero extra Paystack calls
        mock_get.reset_mock()
        wh2 = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_webhook(raw_body)}
        )
        self.assertEqual(wh2.status_code, 200)
        mock_get.assert_not_called()
        self.assertEqual(Receipt.query.count(), 1)

    def test_s1_expired_booking_cannot_initialize_paystack_payment(self):
        booking, _ = self._create_booking(day_offset=17, email='expinit@example.com')
        booking.status = 'EXPIRED'
        booking.payment_status = 'TIMED_OUT'
        db.session.commit()

        res, msg = self.payment_service.initialize_paystack_payment(booking.booking_ref)
        self.assertIsNone(res)
        self.assertIn('expired', msg.lower())

    def test_s1_missing_paystack_secret_fails_fast_without_callback_fallback(self):
        booking, _ = self._create_booking(day_offset=20, email='nosec@example.com')
        self.app.config['PAYSTACK_SECRET_KEY'] = ''

        res, msg = self.payment_service.initialize_paystack_payment(booking.booking_ref)
        self.assertFalse(res['success'])
        self.assertIsNone(res['authorization_url'])
        self.assertEqual(Payment.query.filter_by(booking_id=booking.booking_id).count(), 0)

    # ==================================================================
    # STAGE 2 — LATE PAYMENT INTEGRITY (P2-CRIT-02, P2-LOW-03)
    # ==================================================================

    @patch('app.services.requests.get')
    def test_s2_late_payment_reinstates_expired_booking_when_dates_still_available(self, mock_get):
        booking, _ = self._create_booking(day_offset=25, email='latefree@example.com')
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)
        payment = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='paystack',
            transaction_ref='PAY-THA-LATEFREE',
            paystack_reference='PAY-THA-LATEFREE',
            status='expired',
            verification_status='expired'
        )
        booking.status = 'EXPIRED'
        booking.payment_status = 'TIMED_OUT'
        db.session.add(payment)
        db.session.commit()

        mock_get.return_value = self._mock_paystack_verify('PAY-THA-LATEFREE', int(round(expected_total * 100)))
        res = self.payment_service.verify_paystack_payment_detailed('PAY-THA-LATEFREE')

        self.assertTrue(res['success'])
        self.assertEqual(res['outcome'], 'verified')
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'verified')
        self.assertEqual(Receipt.query.filter_by(payment_id=payment.payment_id).count(), 1)

    @patch('app.services.requests.get')
    def test_s2_late_payment_with_conflicting_booking_records_payment_without_double_booking(self, mock_get):
        apt = Apartment.query.first()
        booking_a, _ = self._create_booking(apt_id=apt.apartment_id, day_offset=30, email='guesta@example.com')
        expected_total = round(float(booking_a.final_amount) + float(booking_a.caution_fee), 2)
        payment_a = Payment(
            booking_id=booking_a.booking_id,
            amount=expected_total,
            payment_method='paystack',
            transaction_ref='PAY-THA-LATECONF',
            paystack_reference='PAY-THA-LATECONF',
            status='expired',
            verification_status='expired'
        )
        booking_a.status = 'EXPIRED'
        booking_a.payment_status = 'TIMED_OUT'
        db.session.add(payment_a)
        db.session.commit()

        # Guest B takes the EXACT SAME physical unit & dates and confirms
        booking_b = Booking(
            apartment_id=apt.apartment_id,
            check_in=booking_a.check_in,
            check_out=booking_a.check_out,
            guest_count=2,
            total_price=booking_a.total_price,
            final_amount=booking_a.final_amount,
            caution_fee=50000.00,
            total_amount=expected_total,
            status='confirmed',
            booking_status='CONFIRMED',
            payment_status='VERIFIED',
            guest_name='Guest B Winner',
            guest_email='guestb@example.com',
            guest_phone='08099998888'
        )
        db.session.add(booking_b)
        db.session.commit()

        # Guest A's delayed webhook arrives with genuine Paystack success
        mock_get.return_value = self._mock_paystack_verify('PAY-THA-LATECONF', int(round(expected_total * 100)))
        raw_body = json.dumps({'event': 'charge.success', 'data': {'reference': 'PAY-THA-LATECONF'}}).encode('utf-8')
        wh = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_webhook(raw_body)}
        )

        self.assertEqual(wh.status_code, 200)
        self.assertEqual(wh.get_json()['status'], 'flagged')

        refreshed_a = Booking.query.get(booking_a.booking_id)
        refreshed_p = Payment.query.get(payment_a.payment_id)
        self.assertEqual(refreshed_a.status, 'EXPIRED')  # MUST stay unconfirmed (no double-booking!)
        self.assertEqual(refreshed_a.payment_status, 'VERIFIED_CONFLICT')
        self.assertEqual(refreshed_p.status, 'verified')
        self.assertEqual(refreshed_p.verification_status, 'inventory_conflict')
        self.assertEqual(Receipt.query.filter_by(payment_id=payment_a.payment_id).count(), 0)
        self.assertEqual(
            Notification.query.filter_by(notification_type='PAYMENT_INVENTORY_CONFLICT').count(), 1
        )

        # Repeated callback/webhook for conflicting late payment is idempotent
        mock_get.reset_mock()
        wh2 = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_webhook(raw_body)}
        )
        self.assertEqual(wh2.status_code, 200)
        mock_get.assert_not_called()
        self.assertEqual(Booking.query.get(booking_a.booking_id).status, 'EXPIRED')

    @patch('app.services.requests.get')
    def test_s2_late_payment_with_management_blocked_dates_does_not_confirm(self, mock_get):
        apt = Apartment.query.first()
        booking, _ = self._create_booking(apt_id=apt.apartment_id, day_offset=35, email='lateblk@example.com')
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)
        payment = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='paystack',
            transaction_ref='PAY-THA-LATEBLK1',
            paystack_reference='PAY-THA-LATEBLK1',
            status='pending'
        )
        booking.status = 'EXPIRED'
        booking.payment_status = 'TIMED_OUT'
        db.session.add(payment)
        db.session.add(Availability(apartment_id=apt.apartment_id, date=booking.check_in, status='blocked'))
        db.session.commit()

        mock_get.return_value = self._mock_paystack_verify('PAY-THA-LATEBLK1', int(round(expected_total * 100)))
        res = self.payment_service.verify_paystack_payment_detailed('PAY-THA-LATEBLK1')

        self.assertFalse(res['success'])
        self.assertEqual(res['outcome'], 'inventory_conflict')
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'EXPIRED')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'verified')

    # ==================================================================
    # STAGE 3 — AVAILABILITY & INVENTORY INTEGRITY (P2-CRIT-04, P2-MED-03, P2-MED-04)
    # ==================================================================

    def _get_isolated_single_unit(self):
        units = (
            Apartment.query
            .filter(Apartment.title.ilike('%2-Bedrooms%'))
            .order_by(Apartment.apartment_id.asc())
            .all()
        )
        primary = units[0]
        primary.status = 'available'
        for sister in units[1:]:
            sister.status = 'unavailable'
        db.session.commit()
        return primary

    def test_s3_blocked_dates_block_customer_booking_and_corporate_conversion(self):
        # Isolate a single active unit so sister units cannot absorb the booking or block
        studio = self._get_isolated_single_unit()
        self.assertIsNotNone(studio)
        today = datetime.utcnow().date()
        cin = today + timedelta(days=40)
        cout = today + timedelta(days=42)

        db.session.add(Availability(apartment_id=studio.apartment_id, date=cin, status='blocked'))
        db.session.commit()

        # 1. Category availability reports 0 free units
        avail_count, _ = self.apt_service.get_category_availability(studio.category_id, cin, cout)
        self.assertEqual(avail_count, 0)

        # 2. Customer create_booking rejected
        b, _ = self.booking_service.create_booking(
            apartment_id=studio.apartment_id,
            check_in_date=cin,
            check_out_date=cout,
            guest_name='Blocked Guest',
            guest_email='blocked@example.com',
            guest_phone='08011112222'
        )
        self.assertIsNone(b)

        # 3. Corporate conversion rejected on blocked dates
        enquiry = CorporateEnquiry(
            company_name='Acme Corp',
            contact_person='Jane Doe',
            phone='08033334444',
            email='corp@acme.com',
            check_in=cin,
            check_out=cout,
            apartment_id=studio.apartment_id,
            quoted_amount=90000.00,
            caution_fee=50000.00
        )
        db.session.add(enquiry)
        db.session.commit()

        self._login_as_admin()
        resp = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': studio.apartment_id}
        )
        self.assertEqual(resp.status_code, 302)
        self.assertIsNone(CorporateEnquiry.query.get(enquiry.enquiry_id).booking_id)

    def test_s3_block_property_dates_refuses_to_overwrite_active_booking(self):
        apt = Apartment.query.first()
        booking, _ = self._create_booking(apt_id=apt.apartment_id, day_offset=45, email='activeblk@example.com')
        booking.status = 'confirmed'
        booking.payment_status = 'VERIFIED'
        db.session.commit()

        self._login_as_admin()
        resp = self.client.post(
            '/admin/bookings/block-dates',
            data={
                'apartment_id': apt.apartment_id,
                'check_in': booking.check_in.strftime('%Y-%m-%d'),
                'check_out': booking.check_out.strftime('%Y-%m-%d'),
                'reason': 'Maintenance'
            }
        )
        self.assertEqual(resp.status_code, 302)
        blocked_count = Availability.query.filter_by(
            apartment_id=apt.apartment_id, date=booking.check_in, status='blocked'
        ).count()
        self.assertEqual(blocked_count, 0)

    # ==================================================================
    # STAGE 4 — ADMINISTRATIVE STATE INTEGRITY (P2-HIGH-01, P2-HIGH-02)
    # ==================================================================

    def test_s4_admin_state_transition_guards_enforced(self):
        booking, _ = self._create_booking(day_offset=50, email='statetest@example.com')
        self._login_as_admin()

        # 1. Cannot confirm unpaid booking without payment evidence
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'confirmed'})
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Booking.query.get(booking.booking_id).payment_status, 'PENDING_PAYMENT')

        # 2. Cannot check in unpaid/pending booking (and must NOT force payment_status='VERIFIED')
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_in'})
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Booking.query.get(booking.booking_id).payment_status, 'PENDING_PAYMENT')

        # 3. Uploaded bank transfer proof ALONE cannot confirm via ordinary status update;
        #    admin MUST use the explicit payment verification workflow first.
        proof_pay = Payment(
            booking_id=booking.booking_id,
            amount=float(booking.total_amount),
            payment_method='bank_transfer',
            transaction_ref='TXN-PROOF-001',
            payment_proof_path='uploads/proof_test.png',
            status='pending',
            verification_status='pending'
        )
        db.session.add(proof_pay)
        db.session.commit()

        # Ordinary Confirm Booking MUST reject unverified bank transfer proof
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'confirmed'})
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Booking.query.get(booking.booking_id).payment_status, 'PENDING_PAYMENT')
        self.assertEqual(Payment.query.get(proof_pay.payment_id).status, 'pending')

        # Explicit admin payment verification verifies proof, confirms booking, and issues 1 receipt
        self.client.post(f'/admin/payments/{proof_pay.payment_id}/verify')
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')
        self.assertEqual(Booking.query.get(booking.booking_id).payment_status, 'VERIFIED')
        self.assertEqual(Payment.query.get(proof_pay.payment_id).status, 'verified')
        self.assertEqual(Payment.query.get(proof_pay.payment_id).verification_status, 'verified')
        self.assertEqual(Receipt.query.filter_by(payment_id=proof_pay.payment_id).count(), 1)

        # 4. Cannot check out a confirmed booking before check-in
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_out'})
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')

        # 5. Valid forward progression: confirmed -> checked_in -> checked_out
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_in'})
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'checked_in')
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_out'})
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'checked_out')

        # 6. Cannot downgrade checked_out booking back to confirmed, checked_in, pending, or cancelled
        for forbidden in ('pending', 'confirmed', 'checked_in', 'cancelled'):
            self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': forbidden})
            self.assertEqual(Booking.query.get(booking.booking_id).status, 'checked_out')

    def test_s4_cancelled_booking_cannot_be_revived_by_admin_status_update(self):
        booking, _ = self._create_booking(day_offset=55, email='canrevive@example.com')
        self._login_as_admin()

        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'cancelled'})
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'cancelled')

        for target in ('pending', 'confirmed', 'checked_in', 'checked_out'):
            self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': target})
            self.assertEqual(Booking.query.get(booking.booking_id).status, 'cancelled')

    # ==================================================================
    # STAGE 5 — SUPPORTING INTEGRITY CORRECTIONS (P2-MED-01, P2-MED-02, P2-MED-04, P2-MED-05, P2-LOW-01)
    # ==================================================================

    def test_s5_cancellation_preserves_management_blocked_dates(self):
        apt = Apartment.query.first()
        booking, _ = self._create_booking(apt_id=apt.apartment_id, day_offset=60, nights=2, email='canblk@example.com')
        booking.status = 'confirmed'
        booking.payment_status = 'VERIFIED'
        # Day 1 is booked, Day 2 happens to be management-blocked
        db.session.add(Availability(apartment_id=apt.apartment_id, date=booking.check_in, status='booked'))
        db.session.add(Availability(apartment_id=apt.apartment_id, date=booking.check_in + timedelta(days=1), status='blocked'))
        db.session.commit()

        self._login_as_admin()
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'cancelled'})

        self.assertIsNone(Availability.query.filter_by(apartment_id=apt.apartment_id, date=booking.check_in).first())
        self.assertIsNotNone(
            Availability.query.filter_by(
                apartment_id=apt.apartment_id,
                date=booking.check_in + timedelta(days=1),
                status='blocked'
            ).first()
        )

    def test_s5_pending_booking_reuse_requires_exact_date_match(self):
        studio = self._get_isolated_single_unit()
        today = datetime.utcnow().date()
        b1, _ = self.booking_service.create_booking(
            apartment_id=studio.apartment_id,
            check_in_date=today + timedelta(days=65),
            check_out_date=today + timedelta(days=67),
            guest_name='Reuse Guest',
            guest_email='reuse@example.com',
            guest_phone='08011119999'
        )
        self.assertIsNotNone(b1)

        # Exact same dates -> reuses b1
        b_same, _ = self.booking_service.create_booking(
            apartment_id=studio.apartment_id,
            check_in_date=today + timedelta(days=65),
            check_out_date=today + timedelta(days=67),
            guest_name='Reuse Guest',
            guest_email='reuse@example.com',
            guest_phone='08011119999'
        )
        self.assertEqual(b_same.booking_id, b1.booking_id)

        # Different overlapping dates -> must NOT silently return b1 with wrong dates
        b_diff, _ = self.booking_service.create_booking(
            apartment_id=studio.apartment_id,
            check_in_date=today + timedelta(days=66),
            check_out_date=today + timedelta(days=69),
            guest_name='Reuse Guest',
            guest_email='reuse@example.com',
            guest_phone='08011119999'
        )
        self.assertIsNone(b_diff)

    def test_s5_inspection_approval_is_idempotent_no_duplicate_refunds(self):
        booking, _ = self._create_booking(day_offset=72, email='inspidem@example.com')
        booking.status = 'checked_out'
        booking.payment_status = 'VERIFIED'
        booking.checked_out_at = datetime.utcnow()
        db.session.commit()

        insp = Inspection(
            booking_id=booking.booking_id,
            inspector_id=self.admin_user.user_id,
            damage_found=False,
            recommendation='full_refund',
            approval_status='pending'
        )
        db.session.add(insp)
        db.session.commit()

        self._login_as_admin()
        self.client.post(f'/admin/inspections/{insp.inspection_id}/approve')
        self.client.post(f'/admin/inspections/{insp.inspection_id}/approve')

        self.assertEqual(Refund.query.filter_by(inspection_id=insp.inspection_id).count(), 1)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'completed')

    def test_s5_expiry_expires_pending_payments_and_rejects_past_checkin_dates(self):
        booking, _ = self._create_booking(day_offset=78, email='exppay@example.com')
        pay = Payment(
            booking_id=booking.booking_id,
            amount=float(booking.total_amount),
            payment_method='paystack',
            transaction_ref='PAY-THA-EXPPAY1',
            paystack_reference='PAY-THA-EXPPAY1',
            status='pending'
        )
        booking.created_at = datetime.utcnow() - timedelta(minutes=45)
        db.session.add(pay)
        db.session.commit()

        self.booking_service.expire_stale_pending_bookings(timeout_minutes=30)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'EXPIRED')
        self.assertEqual(Payment.query.get(pay.payment_id).status, 'expired')

        # Past check-in date rejected
        apt = Apartment.query.first()
        yesterday = datetime.utcnow().date() - timedelta(days=1)
        past_b, msg = self.booking_service.create_booking(
            apartment_id=apt.apartment_id,
            check_in_date=yesterday,
            check_out_date=yesterday + timedelta(days=2),
            guest_name='Past Guest',
            guest_email='past@example.com',
            guest_phone='08012345678'
        )
        self.assertIsNone(past_b)
        self.assertIn('past', msg.lower())


if __name__ == '__main__':
    unittest.main()
