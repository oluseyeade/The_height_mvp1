import email as email_stdlib
from email.header import decode_header, make_header
import os
import re
import smtplib
import socket
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

from sqlalchemy.orm import Session as SQLAlchemySession

from config import _normalize_mail_sender
from app import create_app
from app.extensions import db, mail
from app.models import (
    Agent,
    Apartment,
    Booking,
    Commission,
    CorporateEnquiry,
    EmailLog,
    Payment,
    Receipt,
    Role,
    User,
    UserEmailOTP,
)
from app.seed import seed_database
from app.services import BookingService, EmailOTPService, EmailService, PaymentService, UserService
from tests.conftest import clean_test_db, seed_test_apartment


class TestZohoEmailIntegration(unittest.TestCase):
    """
    Focused automated tests for Zoho Mail SMTP, Authenticator OTP, and Transactional Emails.
    STRICTLY MOCKED SMTP ONLY — zero live network connections or real emails are ever sent.
    """

    def setUp(self):
        os.environ['TEST_DATABASE_URL'] = 'sqlite:///:memory:'
        self.app = create_app('testing')
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['PAYSTACK_SECRET_KEY'] = 'sk_test_zoho_mail_suite'
        self.app.config['MAIL_SERVER'] = 'smtppro.zoho.com'
        self.app.config['MAIL_PORT'] = 465
        self.app.config['MAIL_USE_SSL'] = True
        self.app.config['MAIL_USE_TLS'] = False
        self.app.config['MAIL_USERNAME'] = 'info@theheightapartments.com'
        self.app.config['MAIL_PASSWORD'] = 'mock-zoho-secret-app-pw'
        self.app.config['MAIL_SENDER_NAME'] = 'The Height Apartments'
        self.app.config['MAIL_DEFAULT_SENDER'] = ('The Height Apartments', 'info@theheightapartments.com')
        self.app.config['MAIL_SUPPRESS_SEND'] = True
        mail.init_app(self.app)

        self.ctx = self.app.app_context()
        self.ctx.push()
        clean_test_db()
        db.create_all()
        seed_database(self.app)
        seed_test_apartment()

        self.client = self.app.test_client()
        self.booking_service = BookingService()
        self.payment_service = PaymentService()
        self.user_service = UserService()
        self.admin_user = User.query.filter_by(email='admin@theheightapartment.com').first()

    def tearDown(self):
        clean_test_db()
        self.ctx.pop()

    def _mock_paystack_verify(self, reference, amount_kobo, status='success'):
        resp = MagicMock()
        resp.status_code = 200
        resp.headers = {'content-type': 'application/json'}
        resp.json.return_value = {
            'status': True,
            'message': 'Verification successful',
            'data': {
                'status': status,
                'reference': reference,
                'amount': amount_kobo,
                'currency': 'NGN',
            },
        }
        return resp

    # =========================================================================
    # 1. ZOHO SMTP TRANSPORT CONFIGURATION (SSL 465 & STARTTLS 587) — MOCKED
    # =========================================================================

    @patch('flask_mail.smtplib.SMTP_SSL')
    def test_zoho_smtp_ssl_port_465_transport_and_sender_identity(self, mock_smtp_ssl):
        mock_conn = MagicMock()
        mock_smtp_ssl.return_value = mock_conn

        self.app.config['MAIL_SERVER'] = 'smtppro.zoho.com'
        self.app.config['MAIL_PORT'] = 465
        self.app.config['MAIL_USE_SSL'] = True
        self.app.config['MAIL_USE_TLS'] = False
        self.app.config['MAIL_SUPPRESS_SEND'] = False
        mail.init_app(self.app)

        ok, msg = EmailService.send_email(
            recipient='authorized.tester@example.com',
            subject='Zoho SSL 465 Test',
            text_body='Plain text body',
            html_body='<p>HTML body</p>'
        )
        self.assertTrue(ok, msg)
        mock_smtp_ssl.assert_called_once_with('smtppro.zoho.com', 465, timeout=15.0)
        mock_conn.login.assert_called_once_with('info@theheightapartments.com', 'mock-zoho-secret-app-pw')
        mock_conn.sendmail.assert_called_once()
        mock_conn.starttls.assert_not_called()

        # Verify From header uses exact official sender identity (RFC 2047 decoded)
        sent_from = mock_conn.sendmail.call_args[0][0]
        raw_mime = mock_conn.sendmail.call_args[0][2]
        if isinstance(raw_mime, bytes):
            raw_mime = raw_mime.decode('utf-8', errors='replace')
        parsed_mime = email_stdlib.message_from_string(raw_mime)
        decoded_from = str(make_header(decode_header(parsed_mime['From'])))
        self.assertIn('info@theheightapartments.com', sent_from)
        self.assertEqual(decoded_from, 'The Height Apartments <info@theheightapartments.com>')

        log = EmailLog.query.order_by(EmailLog.email_id.desc()).first()
        self.assertIsNotNone(log)
        self.assertEqual(log.status, 'sent')
        self.assertEqual(log.recipient, 'authorized.tester@example.com')

    @patch('flask_mail.smtplib.SMTP')
    def test_zoho_smtp_starttls_port_587_alternative(self, mock_smtp):
        mock_conn = MagicMock()
        mock_smtp.return_value = mock_conn

        self.app.config['MAIL_SERVER'] = 'smtppro.zoho.com'
        self.app.config['MAIL_PORT'] = 587
        self.app.config['MAIL_USE_SSL'] = False
        self.app.config['MAIL_USE_TLS'] = True
        self.app.config['MAIL_SUPPRESS_SEND'] = False
        mail.init_app(self.app)

        ok, msg = EmailService.send_email(
            recipient='authorized.tester@example.com',
            subject='Zoho TLS 587 Test',
            text_body='Plain text body'
        )
        self.assertTrue(ok, msg)
        mock_smtp.assert_called_once_with('smtppro.zoho.com', 587, timeout=15.0)
        mock_conn.starttls.assert_called_once()
        mock_conn.login.assert_called_once_with('info@theheightapartments.com', 'mock-zoho-secret-app-pw')
        mock_conn.sendmail.assert_called_once()

    def test_missing_smtp_credentials_and_conflicting_ssl_tls_handled_safely(self):
        # Missing MAIL_PASSWORD
        self.app.config['MAIL_PASSWORD'] = ''
        ok, err = EmailService.send_email('tester@example.com', 'Test', 'Body')
        self.assertFalse(ok)
        self.assertIn('MAIL_PASSWORD', err)

        # Missing MAIL_USERNAME
        self.app.config['MAIL_PASSWORD'] = 'mock-zoho-secret-app-pw'
        self.app.config['MAIL_USERNAME'] = ''
        ok2, err2 = EmailService.send_email('tester@example.com', 'Test', 'Body')
        self.assertFalse(ok2)
        self.assertIn('MAIL_USERNAME', err2)

        # Missing MAIL_SERVER
        self.app.config['MAIL_USERNAME'] = 'info@theheightapartments.com'
        self.app.config['MAIL_SERVER'] = ''
        ok3, err3 = EmailService.send_email('tester@example.com', 'Test', 'Body')
        self.assertFalse(ok3)
        self.assertIn('MAIL_SERVER', err3)

        # Conflicting SSL + TLS both True
        self.app.config['MAIL_SERVER'] = 'smtppro.zoho.com'
        self.app.config['MAIL_USE_SSL'] = True
        self.app.config['MAIL_USE_TLS'] = True
        ok4, err4 = EmailService.send_email('tester@example.com', 'Test', 'Body')
        self.assertFalse(ok4)
        self.assertIn('cannot both be enabled', err4.lower())

        self.assertEqual(EmailLog.query.filter_by(status='failed').count(), 4)

    @patch('flask_mail.smtplib.SMTP_SSL')
    def test_invalid_smtp_auth_error_handled_and_password_redacted(self, mock_smtp_ssl):
        mock_conn = MagicMock()
        mock_conn.login.side_effect = smtplib.SMTPAuthenticationError(
            535, b'5.7.8 Authentication Failed for mock-zoho-secret-app-pw'
        )
        mock_smtp_ssl.return_value = mock_conn

        self.app.config['MAIL_SUPPRESS_SEND'] = False
        mail.init_app(self.app)

        ok, err = EmailService.send_email('tester@example.com', 'Auth Fail Test', 'Body')
        self.assertFalse(ok)
        self.assertNotIn('mock-zoho-secret-app-pw', err)

        log = EmailLog.query.order_by(EmailLog.email_id.desc()).first()
        self.assertIsNotNone(log)
        self.assertEqual(log.status, 'failed')
        self.assertNotIn('mock-zoho-secret-app-pw', log.error_message or '')

    # =========================================================================
    # 2. AUTHENTICATOR OTP DELIVERY, EXPIRATION, SINGLE-USE & REDACTION
    # =========================================================================

    def test_otp_delivery_redaction_single_use_expiration_and_failure_invalidation(self):
        user, _ = self.user_service.register_user(
            full_name='OTP Guest',
            email='otp.guest@example.com',
            phone='08011112222',
            password='Password123!',
            role_name='Customer'
        )

        captured = []
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            otp_rec, sent_ok, msg = EmailOTPService.generate_otp(user.user_id, session_nonce='nonce-1')

        self.assertTrue(sent_ok, msg)
        self.assertIsNotNone(otp_rec)
        self.assertEqual(len(captured), 1)
        sent_msg = captured[0]
        self.assertEqual(sent_msg.sender, 'The Height Apartments <info@theheightapartments.com>')
        self.assertIn('info@theheightapartments.com', sent_msg.html)
        self.assertNotIn('info@theheightapts.com', sent_msg.html)

        m = re.search(r'(\d{6})', sent_msg.body)
        self.assertIsNotNone(m)
        otp_code = m.group(1)

        # CRITICAL: OTP code MUST NEVER be stored in EmailLog.body
        otp_log = EmailLog.query.filter_by(recipient='otp.guest@example.com').order_by(EmailLog.email_id.desc()).first()
        self.assertIsNotNone(otp_log)
        self.assertEqual(otp_log.status, 'sent')
        self.assertEqual(otp_log.body, EmailService.REDACTED_LOG_PLACEHOLDER)
        self.assertNotIn(otp_code, otp_log.body)

        # Valid single-use verification succeeds once, then reuse is blocked
        ok1, _ = EmailOTPService.verify_otp(user.user_id, otp_code, session_nonce='nonce-1')
        self.assertTrue(ok1)
        ok_reuse, _ = EmailOTPService.verify_otp(user.user_id, otp_code, session_nonce='nonce-1')
        self.assertFalse(ok_reuse)

        # Expired OTP is rejected
        otp_rec.created_at = datetime.utcnow() - timedelta(minutes=2)
        db.session.commit()
        captured.clear()
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            otp_rec2, sent_ok2, _ = EmailOTPService.generate_otp(user.user_id, session_nonce='nonce-2')
        self.assertTrue(sent_ok2)
        otp_code2 = re.search(r'(\d{6})', captured[0].body).group(1)
        otp_rec2.expires_at = datetime.utcnow() - timedelta(seconds=1)
        db.session.commit()

        ok_exp, exp_msg = EmailOTPService.verify_otp(user.user_id, otp_code2, session_nonce='nonce-2')
        self.assertFalse(ok_exp)
        self.assertIn('expired', exp_msg.lower())

        # SMTP failure immediately invalidates generated OTP
        otp_rec2.created_at = datetime.utcnow() - timedelta(minutes=2)
        db.session.commit()
        with patch.object(mail, 'send', side_effect=RuntimeError('SMTP unreachable')):
            otp_fail, sent_fail, _ = EmailOTPService.generate_otp(user.user_id, session_nonce='nonce-3')
        self.assertFalse(sent_fail)
        self.assertIsNone(otp_fail)
        latest_otp = UserEmailOTP.query.filter_by(user_id=user.user_id, session_nonce='nonce-3').first()
        self.assertIsNotNone(latest_otp)
        self.assertTrue(latest_otp.used)

    # =========================================================================
    # 3. CUSTOMER REGISTRATION & AGENT WELCOME EMAILS
    # =========================================================================

    def test_customer_registration_and_agent_welcome_emails_with_failure_isolation(self):
        captured = []
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            r_cust = self.client.post('/auth/register', data={
                'full_name': 'Chinedu Okafor',
                'email': 'chinedu.reg@example.com',
                'phone': '08022223333',
                'password': 'Password123!',
                'confirm_password': 'Password123!'
            })
        self.assertEqual(r_cust.status_code, 302)
        self.assertIsNotNone(User.query.filter_by(email='chinedu.reg@example.com').first())
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].sender, 'The Height Apartments <info@theheightapartments.com>')
        self.assertIn('Welcome', captured[0].subject)
        self.assertIn('info@theheightapartments.com', captured[0].html)

        # Agent registration sends standardised HTML + plain-text welcome email
        captured.clear()
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            r_agent = self.client.post('/agents/register', data={
                'full_name': 'Amaka Agent',
                'email': 'amaka.agent@example.com',
                'phone': '08033334444',
                'password': 'Password123!',
                'bank_name': 'GTBank',
                'account_number': '0123456789'
            })
        self.assertEqual(r_agent.status_code, 302)
        agent_user = User.query.filter_by(email='amaka.agent@example.com').first()
        self.assertIsNotNone(agent_user)
        agent = Agent.query.filter_by(user_id=agent_user.user_id).first()
        self.assertIsNotNone(agent)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].sender, 'The Height Apartments <info@theheightapartments.com>')
        self.assertIn(agent.agent_code, captured[0].html)
        self.assertIn('3%', captured[0].html)
        self.assertIn('7%', captured[0].html)

        # SMTP failure MUST NOT corrupt customer account creation
        with patch.object(mail, 'send', side_effect=RuntimeError('SMTP down')):
            r_fail = self.client.post('/auth/register', data={
                'full_name': 'Resilient Customer',
                'email': 'resilient.cust@example.com',
                'phone': '08044445555',
                'password': 'Password123!',
                'confirm_password': 'Password123!'
            })
        self.assertEqual(r_fail.status_code, 302)
        self.assertIsNotNone(User.query.filter_by(email='resilient.cust@example.com').first())

    # =========================================================================
    # 4. RESERVATION NOTIFICATION (PENDING) & REUSE DEDUPLICATION
    # =========================================================================

    def test_pending_reservation_notification_distinguishes_unconfirmed_and_skips_reuse(self):
        apt = Apartment.query.first()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=20)
        cout = cin + timedelta(days=2)

        captured = []
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            b1, _ = self.booking_service.create_booking(
                apartment_id=apt.apartment_id,
                check_in_date=cin,
                check_out_date=cout,
                guest_name='Pending Guest',
                guest_email='pending.guest@example.com',
                guest_phone='08055556666'
            )
            # Reuse same pending reservation -> MUST NOT send a duplicate reservation email
            b_reuse, _ = self.booking_service.create_booking(
                apartment_id=apt.apartment_id,
                check_in_date=cin,
                check_out_date=cout,
                guest_name='Pending Guest',
                guest_email='pending.guest@example.com',
                guest_phone='08055556666'
            )

        self.assertEqual(b_reuse.booking_id, b1.booking_id)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].sender, 'The Height Apartments <info@theheightapartments.com>')
        self.assertIn('Payment Pending', captured[0].subject)
        self.assertIn('NOT yet confirmed', captured[0].html)
        self.assertIn('NOT confirmed', captured[0].body)

        # Confirmation email MUST BE REFUSED while booking is still pending/unverified
        captured.clear()
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            ok_conf, _ = EmailService.send_booking_confirmation_email(b1)
        self.assertFalse(ok_conf)
        self.assertEqual(len(captured), 0)

    # =========================================================================
    # 5. PAYMENT-VERIFIED CONFIRMATION, RECEIPT.EMAIL_SENT IDEMPOTENCY & FAILURE ISOLATION
    # =========================================================================

    @patch('app.services.requests.get')
    def test_paystack_verified_booking_sends_single_confirmation_and_isolates_smtp_failure(self, mock_get):
        apt = Apartment.query.first()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=30)
        cout = cin + timedelta(days=2)

        with patch.object(mail, 'send'):
            booking, _ = self.booking_service.create_booking(
                apartment_id=apt.apartment_id,
                check_in_date=cin,
                check_out_date=cout,
                guest_name='Verified Guest',
                guest_email='verified.guest@example.com',
                guest_phone='08066667777'
            )

        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)
        payment = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='paystack',
            transaction_ref='PAY-ZOHO-CONF01',
            paystack_reference='PAY-ZOHO-CONF01',
            status='pending',
            verification_status='pending'
        )
        db.session.add(payment)
        db.session.commit()

        mock_get.return_value = self._mock_paystack_verify('PAY-ZOHO-CONF01', int(round(expected_total * 100)))

        captured = []
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            res = self.payment_service.verify_paystack_payment_detailed('PAY-ZOHO-CONF01')

        self.assertTrue(res['success'])
        self.assertEqual(res['outcome'], 'verified')
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].sender, 'The Height Apartments <info@theheightapartments.com>')
        self.assertIn('Booking Confirmed', captured[0].subject)
        self.assertIn(booking.booking_ref, captured[0].html)

        receipt = Receipt.query.filter_by(payment_id=payment.payment_id).first()
        self.assertIsNotNone(receipt)
        self.assertTrue(receipt.email_sent)
        self.assertIsNotNone(receipt.sent_at)
        self.assertIn(receipt.receipt_number, captured[0].html)

        # Duplicate confirmation attempt for same receipt MUST NOT send a second email
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            ok_dup, dup_msg = EmailService.send_booking_confirmation_email(
                Booking.query.get(booking.booking_id), receipt=receipt
            )
        self.assertTrue(ok_dup)
        self.assertIn('already sent', dup_msg.lower())
        self.assertEqual(len(captured), 1)

        # Repeat Paystack verification is idempotent and sends NO extra email
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            res2 = self.payment_service.verify_paystack_payment_detailed('PAY-ZOHO-CONF01')
        self.assertTrue(res2['success'])
        self.assertEqual(res2['outcome'], 'already_verified')
        self.assertEqual(len(captured), 1)
        # Referral commission remains untouched / checkout-only
        self.assertEqual(Commission.query.filter_by(booking_id=booking.booking_id).count(), 0)

    @patch('app.services.requests.get')
    def test_smtp_failure_during_payment_confirmation_preserves_verified_booking_and_receipt(self, mock_get):
        apt = Apartment.query.first()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=40)
        cout = cin + timedelta(days=2)

        with patch.object(mail, 'send'):
            booking, _ = self.booking_service.create_booking(
                apartment_id=apt.apartment_id,
                check_in_date=cin,
                check_out_date=cout,
                guest_name='SMTP Failure Guest',
                guest_email='smtpfail.guest@example.com',
                guest_phone='08077778888'
            )

        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)
        payment = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='paystack',
            transaction_ref='PAY-ZOHO-FAIL01',
            paystack_reference='PAY-ZOHO-FAIL01',
            status='pending',
            verification_status='pending'
        )
        db.session.add(payment)
        db.session.commit()

        mock_get.return_value = self._mock_paystack_verify('PAY-ZOHO-FAIL01', int(round(expected_total * 100)))

        # Simulate total SMTP outage during confirmation email dispatch
        with patch.object(mail, 'send', side_effect=smtplib.SMTPException('Zoho temporarily unavailable')):
            res = self.payment_service.verify_paystack_payment_detailed('PAY-ZOHO-FAIL01')

        # Payment verification & booking confirmation MUST STILL SUCCEED!
        self.assertTrue(res['success'])
        self.assertEqual(res['outcome'], 'verified')
        refreshed_b = Booking.query.get(booking.booking_id)
        refreshed_p = Payment.query.get(payment.payment_id)
        receipt = Receipt.query.filter_by(payment_id=payment.payment_id).first()

        self.assertEqual(refreshed_b.status, 'confirmed')
        self.assertEqual(refreshed_b.payment_status, 'VERIFIED')
        self.assertEqual(refreshed_p.status, 'verified')
        self.assertIsNotNone(receipt)
        self.assertFalse(receipt.email_sent)

        # Failed EmailLog entry recorded cleanly
        fail_log = EmailLog.query.filter_by(recipient='smtpfail.guest@example.com', status='failed').first()
        self.assertIsNotNone(fail_log)

    def test_emaillog_db_error_does_not_invalidate_successful_delivery(self):
        captured = []
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            with patch.object(SQLAlchemySession, 'commit', side_effect=RuntimeError('EmailLog DB unavailable')):
                ok, msg = EmailService.send_email('tester@example.com', 'Log Resilience', 'Hello')
        self.assertTrue(ok, msg)
        self.assertEqual(len(captured), 1)

    def test_bank_transfer_verification_confirmation_and_receipt_flag_update_isolation(self):
        apt = Apartment.query.first()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=50)
        cout = cin + timedelta(days=2)

        with patch.object(mail, 'send'):
            booking, _ = self.booking_service.create_booking(
                apartment_id=apt.apartment_id,
                check_in_date=cin,
                check_out_date=cout,
                guest_name='Transfer Guest',
                guest_email='transfer.guest@example.com',
                guest_phone='08088889999'
            )

        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)
        payment = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='bank_transfer',
            transaction_ref='BT-ZOHO-001',
            payment_proof_path='uploads/proof_bt_zoho_001.png',
            status='pending',
            verification_status='pending'
        )
        db.session.add(payment)
        db.session.commit()

        captured = []
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            ok, msg = self.payment_service.verify_payment(
                payment_id=payment.payment_id,
                verified_by_user_id=self.admin_user.user_id
            )

        self.assertTrue(ok, msg)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].sender, 'The Height Apartments <info@theheightapartments.com>')
        self.assertIn('Booking Confirmed', captured[0].subject)
        self.assertIn(booking.booking_ref, captured[0].html)

        receipt = Receipt.query.filter_by(payment_id=payment.payment_id).first()
        self.assertIsNotNone(receipt)
        self.assertTrue(receipt.email_sent)
        self.assertIsNotNone(receipt.sent_at)

        # Verify flag-update DB error in independent session never corrupts confirmed booking/payment
        receipt.email_sent = False
        receipt.sent_at = None
        db.session.commit()

        captured.clear()
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            with patch.object(SQLAlchemySession, 'commit', side_effect=RuntimeError('Flag update DB error')):
                ok_flag, _ = EmailService.send_booking_confirmation_email(
                    Booking.query.get(booking.booking_id),
                    receipt=receipt
                )

        self.assertTrue(ok_flag)
        self.assertEqual(len(captured), 1)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')
        self.assertEqual(Payment.query.get(payment.payment_id).status, 'verified')

    # =========================================================================
    # 6. PHASE 6 HARDENING: SMTP SOCKET TIMEOUT, SAFE TEARDOWN, ISOLATED SESSIONS,
    #    CONFIRMATION SAFEGUARDS, SENDER NORMALIZATION & SANITIZED WARNING LOGS
    # =========================================================================

    @patch('flask_mail.smtplib.SMTP_SSL')
    def test_phase6_custom_smtp_ssl_timeout_and_safe_teardown_on_timeout(self, mock_smtp_ssl):
        mock_conn = MagicMock()
        mock_conn.sendmail.side_effect = socket.timeout('timed out waiting for Zoho SMTP')
        mock_conn.quit.side_effect = smtplib.SMTPServerDisconnected('Connection unexpectedly closed')
        mock_smtp_ssl.return_value = mock_conn

        self.app.config['MAIL_TIMEOUT'] = 7
        self.app.config['MAIL_USE_SSL'] = True
        self.app.config['MAIL_USE_TLS'] = False
        self.app.config['MAIL_SUPPRESS_SEND'] = False
        mail.init_app(self.app)

        prev_global_timeout = socket.getdefaulttimeout()
        ok, err = EmailService.send_email('timeout.tester@example.com', 'Timeout Test', 'Body')

        self.assertFalse(ok)
        self.assertIn('timed out', err.lower())
        mock_smtp_ssl.assert_called_once_with('smtppro.zoho.com', 465, timeout=7.0)
        # Safe teardown falls back to close() when quit() fails without masking timeout error
        mock_conn.quit.assert_called_once()
        mock_conn.close.assert_called_once()
        # Global socket timeout must remain untouched
        self.assertEqual(socket.getdefaulttimeout(), prev_global_timeout)

        log = EmailLog.query.filter_by(recipient='timeout.tester@example.com').order_by(EmailLog.email_id.desc()).first()
        self.assertIsNotNone(log)
        self.assertEqual(log.status, 'failed')
        self.assertIn('timed out', (log.error_message or '').lower())

    def test_phase6_stalled_local_loopback_smtp_socket_fails_within_configured_timeout(self):
        """
        Uses an ephemeral local loopback (127.0.0.1) TCP listener that accepts a socket
        and never sends an SMTP banner — zero external network contact — proving that
        TimeoutConnection enforces a real socket timeout within MAIL_TIMEOUT.
        """
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.bind(('127.0.0.1', 0))
        server_sock.listen(1)
        port = server_sock.getsockname()[1]
        accepted = []

        def _stall_accept():
            try:
                server_sock.settimeout(3.0)
                conn, _ = server_sock.accept()
                accepted.append(conn)
                time.sleep(1.5)
            except Exception:
                pass

        t = threading.Thread(target=_stall_accept, daemon=True)
        t.start()

        try:
            self.app.config['MAIL_SERVER'] = '127.0.0.1'
            self.app.config['MAIL_PORT'] = port
            self.app.config['MAIL_USE_SSL'] = False
            self.app.config['MAIL_USE_TLS'] = False
            self.app.config['MAIL_TIMEOUT'] = 0.25
            self.app.config['MAIL_SUPPRESS_SEND'] = False
            mail.init_app(self.app)

            start = time.monotonic()
            ok, err = EmailService.send_email('stalled.socket@example.com', 'Stalled Socket Test', 'Body')
            elapsed = time.monotonic() - start

            self.assertFalse(ok)
            self.assertLess(elapsed, 2.0, f"Stalled SMTP socket hung too long: {elapsed:.2f}s")
            self.assertTrue(
                'timed out' in err.lower() or 'timeout' in err.lower(),
                f"Expected timeout error message, got: {err}"
            )
        finally:
            for c in accepted:
                try:
                    c.close()
                except Exception:
                    pass
            try:
                server_sock.close()
            except Exception:
                pass
            t.join(timeout=2.0)

    def test_phase6_emaillog_uses_independent_session_without_committing_or_rolling_back_caller_state(self):
        """
        Uses a temporary isolated file-backed SQLite database (true multi-connection pool)
        to prove that EmailService._record_email_log() neither prematurely commits nor
        rolls back unrelated pending ORM work on the caller's db.session.
        """
        tmp_fd, tmp_path = tempfile.mkstemp(prefix='tha_phase6_iso_', suffix='.db')
        os.close(tmp_fd)
        prev_db_url = os.environ.get('TEST_DATABASE_URL')

        try:
            os.environ['TEST_DATABASE_URL'] = f"sqlite:///{tmp_path.replace(os.sep, '/')}"
            iso_app = create_app('testing')
            iso_app.config['MAIL_SUPPRESS_SEND'] = True
            mail.init_app(iso_app)

            with iso_app.app_context():
                db.create_all()
                seed_database(iso_app)
                cust_role = Role.query.filter_by(role_name='Customer').first()

                # Case 1: Successful EmailLog commit MUST NOT prematurely commit caller's pending User
                pending_user_1 = User(
                    full_name='Uncommitted User One',
                    email='uncommitted1@example.com',
                    phone='08012340001',
                    role_id=cust_role.role_id,
                    status='active'
                )
                pending_user_1.set_password('Password123!')
                db.session.add(pending_user_1)

                EmailService._record_email_log(
                    recipient='iso1@example.com',
                    subject='Isolation Check 1',
                    body_for_log='Hello',
                    status='sent'
                )

                # Independent reader MUST see EmailLog persisted, and MUST NOT see uncommitted pending_user_1
                reader = SQLAlchemySession(bind=db.engine)
                try:
                    self.assertEqual(reader.query(EmailLog).filter_by(recipient='iso1@example.com').count(), 1)
                    self.assertEqual(reader.query(User).filter_by(email='uncommitted1@example.com').count(), 0)
                finally:
                    reader.close()

                # Caller rollback reverts pending_user_1 while EmailLog remains intact
                db.session.rollback()
                self.assertIsNone(User.query.filter_by(email='uncommitted1@example.com').first())
                self.assertEqual(EmailLog.query.filter_by(recipient='iso1@example.com').count(), 1)

                # Case 2: Failed EmailLog write MUST NOT roll back caller's pending User
                pending_user_2 = User(
                    full_name='Uncommitted User Two',
                    email='uncommitted2@example.com',
                    phone='08012340002',
                    role_id=cust_role.role_id,
                    status='active'
                )
                pending_user_2.set_password('Password123!')
                db.session.add(pending_user_2)

                with patch.object(SQLAlchemySession, 'commit', side_effect=RuntimeError('Simulated EmailLog write failure')):
                    EmailService._record_email_log(
                        recipient='iso2@example.com',
                        subject='Isolation Check 2',
                        body_for_log='Hello',
                        status='sent'
                    )

                # Caller can still commit pending_user_2 cleanly!
                db.session.commit()
                self.assertIsNotNone(User.query.filter_by(email='uncommitted2@example.com').first())
                self.assertEqual(EmailLog.query.filter_by(recipient='iso2@example.com').count(), 0)

                db.session.remove()
                db.engine.dispose()
        finally:
            if prev_db_url is not None:
                os.environ['TEST_DATABASE_URL'] = prev_db_url
            else:
                os.environ.pop('TEST_DATABASE_URL', None)
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    def test_phase6_confirmation_safeguards_customer_payment_validation_and_corporate_preservation(self):
        apt = Apartment.query.first()
        today = datetime.utcnow().date()

        # 1. Customer booking marked confirmed/VERIFIED WITHOUT any verified Payment/Receipt MUST be refused
        orphan_booking = Booking(
            apartment_id=apt.apartment_id,
            check_in=today + timedelta(days=60),
            check_out=today + timedelta(days=62),
            guest_count=2,
            total_price=360000.0,
            discount_amount=0.0,
            final_amount=360000.0,
            caution_fee_amount=50000.0,
            caution_fee=50000.0,
            total_amount=410000.0,
            payment_status='VERIFIED',
            booking_status='CONFIRMED',
            status='confirmed',
            booking_ref='THA-NO-PAY-01',
            guest_name='Orphan Customer',
            guest_email='orphan.customer@example.com',
            guest_phone='08090001111',
            source='website'
        )
        db.session.add(orphan_booking)
        db.session.commit()

        captured = []
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            ok_orphan, err_orphan = EmailService.send_booking_confirmation_email(orphan_booking)
        self.assertFalse(ok_orphan)
        self.assertIn('lacks a verified payment', err_orphan.lower())
        self.assertEqual(len(captured), 0)

        # 2. Mismatched or unverified Receipt passed explicitly MUST be refused
        unverified_pay = Payment(
            booking_id=orphan_booking.booking_id,
            amount=410000.0,
            payment_method='bank_transfer',
            transaction_ref='BT-UNVERIFIED-01',
            status='pending',
            verification_status='pending'
        )
        db.session.add(unverified_pay)
        db.session.flush()
        bad_receipt = Receipt(
            payment_id=unverified_pay.payment_id,
            receipt_number='RCP-BAD-001',
            generated_at=datetime.utcnow()
        )
        db.session.add(bad_receipt)
        db.session.commit()

        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            ok_bad, err_bad = EmailService.send_booking_confirmation_email(orphan_booking, receipt=bad_receipt)
        self.assertFalse(ok_bad)
        self.assertIn('does not belong to a verified payment', err_bad.lower())
        self.assertEqual(len(captured), 0)

        # 3. Corporate booking WITHOUT customer Payment/Receipt row MUST STILL BE ALLOWED
        corp_booking = Booking(
            apartment_id=apt.apartment_id,
            check_in=today + timedelta(days=70),
            check_out=today + timedelta(days=73),
            guest_count=3,
            total_price=540000.0,
            discount_amount=0.0,
            final_amount=540000.0,
            caution_fee_amount=50000.0,
            caution_fee=50000.0,
            total_amount=590000.0,
            payment_status='VERIFIED',
            booking_status='Confirmed',
            status='confirmed',
            booking_ref='THA-CORP-NOPAY',
            guest_name='Acme Corp (Jane Doe)',
            guest_email='corporate.guest@example.com',
            guest_phone='08090002222',
            source='management_corporate'
        )
        db.session.add(corp_booking)
        db.session.commit()

        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            ok_corp, msg_corp = EmailService.send_booking_confirmation_email(corp_booking)
        self.assertTrue(ok_corp, msg_corp)
        self.assertEqual(len(captured), 1)
        self.assertIn('THA-CORP-NOPAY', captured[0].subject)

    def test_phase6_sender_address_normalization_prevents_double_wrapping(self):
        # Bare address -> (display_name, bare_email)
        self.assertEqual(
            _normalize_mail_sender('info@theheightapartments.com', default_name='The Height Apartments'),
            ('The Height Apartments', 'info@theheightapartments.com')
        )
        # RFC 5322 formatted string -> clean tuple without double-wrapping
        self.assertEqual(
            _normalize_mail_sender('The Height Apartments <info@theheightapartments.com>', default_name='The Height Apartments'),
            ('The Height Apartments', 'info@theheightapartments.com')
        )
        # Pre-wrapped tuple -> clean tuple without double-wrapping
        self.assertEqual(
            _normalize_mail_sender(('The Height Apartments', 'The Height Apartments <info@theheightapartments.com>')),
            ('The Height Apartments', 'info@theheightapartments.com')
        )

        # Runtime EmailService.get_sender() + actual MIME From header check
        self.app.config['MAIL_DEFAULT_SENDER'] = 'The Height Apartments <info@theheightapartments.com>'
        self.assertEqual(
            EmailService.get_sender(),
            ('The Height Apartments', 'info@theheightapartments.com')
        )
        with patch('flask_mail.smtplib.SMTP_SSL') as mock_smtp_ssl:
            mock_conn = MagicMock()
            mock_smtp_ssl.return_value = mock_conn
            self.app.config['MAIL_USE_SSL'] = True
            self.app.config['MAIL_USE_TLS'] = False
            self.app.config['MAIL_SUPPRESS_SEND'] = False
            mail.init_app(self.app)

            ok, _ = EmailService.send_email('sender.norm@example.com', 'Norm Test', 'Body')
            self.assertTrue(ok)
            raw_mime = mock_conn.sendmail.call_args[0][2]
            if isinstance(raw_mime, bytes):
                raw_mime = raw_mime.decode('utf-8', errors='replace')
            parsed_mime = email_stdlib.message_from_string(raw_mime)
            decoded_from = str(make_header(decode_header(parsed_mime['From'])))
            self.assertEqual(decoded_from, 'The Height Apartments <info@theheightapartments.com>')
            self.assertNotIn('<<', decoded_from)

    def test_phase6_sanitized_warning_logged_on_registration_email_error(self):
        secret_pw = self.app.config['MAIL_PASSWORD']

        # Customer registration route logs sanitized warning without leaking password
        with patch.object(
            EmailService,
            'send_registration_email',
            side_effect=RuntimeError(f"Template/SMTP crash leaking {secret_pw}")
        ):
            with self.assertLogs(self.app.logger, level='WARNING') as reg_logs:
                resp = self.client.post('/auth/register', data={
                    'full_name': 'Warn Log Guest',
                    'email': 'warnlog.guest@example.com',
                    'phone': '08099990001',
                    'password': 'Password123!',
                    'confirm_password': 'Password123!'
                })
        self.assertEqual(resp.status_code, 302)
        self.assertIsNotNone(User.query.filter_by(email='warnlog.guest@example.com').first())
        joined_reg_logs = '\n'.join(reg_logs.output)
        self.assertIn('Post-registration welcome email error', joined_reg_logs)
        self.assertNotIn(secret_pw, joined_reg_logs)

    def test_phase6_sanitized_warning_logged_on_corporate_email_error(self):
        secret_pw = self.app.config['MAIL_PASSWORD']

        # 1. Submit a corporate enquiry through the public corporate endpoint
        apt = Apartment.query.first()
        today = datetime.utcnow().date()
        check_in = today + timedelta(days=80)
        check_out = today + timedelta(days=82)
        with patch.object(EmailService, 'send_email', return_value=(True, 'sent')):
            enq_resp = self.client.post('/corporate/enquire', data={
                'company_name': 'WarnCorp Ltd',
                'contact_person': 'Ayo Manager',
                'phone': '08099990002',
                'email': 'warncorp@example.com',
                'check_in': check_in.isoformat(),
                'check_out': check_out.isoformat(),
                'guest_count': '2',
                'suite_count': '1'
            })
        self.assertEqual(enq_resp.status_code, 302)
        enquiry = CorporateEnquiry.query.filter_by(email='warncorp@example.com').first()
        self.assertIsNotNone(enquiry)

        from flask import g
        g.pop('_login_user', None)
        admin_client = self.app.test_client()
        with admin_client.session_transaction() as sess:
            sess.clear()
            sess['_user_id'] = str(self.admin_user.user_id)
            sess['_fresh'] = True

        # 2-4. Create & confirm corporate booking via /convert:
        #      booking is confirmed, payment remains PENDING_PAYMENT, 0 receipts, NO confirmation email sent
        with patch.object(EmailService, 'send_booking_confirmation_email') as mock_conf_convert:
            resp_convert = admin_client.post(
                f'/admin/corporate/{enquiry.enquiry_id}/convert',
                data={
                    'apartment_id': str(apt.apartment_id),
                    'gross_amount': '360000.00',
                    'discount': '0.00'
                }
            )
            self.assertEqual(resp_convert.status_code, 302)
            mock_conf_convert.assert_not_called()

        enq_after_convert = CorporateEnquiry.query.get(enquiry.enquiry_id)
        self.assertIsNotNone(enq_after_convert.booking_id)
        self.assertEqual(enq_after_convert.status, 'awaiting_payment')
        self.assertEqual(enq_after_convert.payment_status, 'PENDING')

        booking_after_convert = Booking.query.get(enq_after_convert.booking_id)
        self.assertEqual(booking_after_convert.status, 'confirmed')
        self.assertEqual(booking_after_convert.payment_status, 'PENDING_PAYMENT')
        self.assertEqual(Receipt.query.count(), 0)

        mandatory_caution = BookingService.resolve_mandatory_caution_fee()
        expected_total = round(360000.00 + mandatory_caution, 2)
        self.assertAlmostEqual(float(booking_after_convert.caution_fee), mandatory_caution, places=2)
        self.assertAlmostEqual(float(booking_after_convert.total_amount), expected_total, places=2)

        pending_payment = Payment.query.filter_by(
            booking_id=booking_after_convert.booking_id,
            payment_method='corporate_bank_transfer'
        ).first()
        self.assertIsNotNone(pending_payment)
        self.assertEqual(pending_payment.status, 'pending')

        # 5-12. Verify corporate bank transfer with actual bank ref + full amount (incl. mandatory caution fee);
        #       simulate Zoho SMTP failure during post-commit confirmation email and verify sanitized warning log
        #       without exposing MAIL_PASSWORD or rolling back payment verification or the single receipt.
        with patch.object(
            EmailService,
            'send_booking_confirmation_email',
            side_effect=RuntimeError(f"Corporate mail crash leaking {secret_pw}")
        ):
            with self.assertLogs(self.app.logger, level='WARNING') as corp_logs:
                resp_verify = admin_client.post(
                    f'/admin/corporate/{enquiry.enquiry_id}/verify-payment',
                    data={
                        'payment_reference': 'GTB-NIP-CORP-WARN01',
                        'received_amount': f'{expected_total:.2f}'
                    }
                )
        self.assertEqual(resp_verify.status_code, 302)

        refreshed_enq = CorporateEnquiry.query.get(enquiry.enquiry_id)
        refreshed_booking = Booking.query.get(booking_after_convert.booking_id)
        refreshed_payment = Payment.query.get(pending_payment.payment_id)

        self.assertEqual(refreshed_enq.status, 'confirmed')
        self.assertEqual(refreshed_enq.payment_status, 'VERIFIED')
        self.assertEqual(refreshed_enq.payment_reference, 'GTB-NIP-CORP-WARN01')

        self.assertEqual(refreshed_booking.status, 'confirmed')
        self.assertEqual(refreshed_booking.payment_status, 'VERIFIED')
        self.assertEqual(refreshed_booking.payment_reference, 'GTB-NIP-CORP-WARN01')

        self.assertEqual(refreshed_payment.status, 'verified')
        self.assertEqual(refreshed_payment.verification_status, 'verified')
        self.assertEqual(refreshed_payment.transaction_ref, 'GTB-NIP-CORP-WARN01')
        self.assertIsNone(refreshed_payment.paystack_reference)
        self.assertEqual(refreshed_payment.verified_by, self.admin_user.user_id)
        self.assertIsNotNone(refreshed_payment.verified_at)

        receipts = Receipt.query.filter_by(payment_id=refreshed_payment.payment_id).all()
        self.assertEqual(Receipt.query.count(), 1)
        self.assertEqual(len(receipts), 1)

        joined_corp_logs = '\n'.join(corp_logs.output)
        self.assertIn('Post-commit corporate confirmation email error', joined_corp_logs)
        self.assertNotIn(secret_pw, joined_corp_logs)

    def test_batch_a_mail_transport_port_defaults_and_production_config(self):
        from config import ProductionConfig, _resolve_mail_transport_settings

        # 1. Default Zoho SSL configuration preserved: port 465, SSL enabled, TLS disabled
        port_default, tls_default, ssl_default = _resolve_mail_transport_settings(None, None, None)
        self.assertEqual(port_default, 465)
        self.assertFalse(tls_default)
        self.assertTrue(ssl_default)

        # 2. Unset MAIL_PORT + STARTTLS enabled + SSL disabled -> defaults to port 587
        port_tls_only, tls_on, ssl_off = _resolve_mail_transport_settings(None, 'True', 'False')
        self.assertEqual(port_tls_only, 587)
        self.assertTrue(tls_on)
        self.assertFalse(ssl_off)

        # 3. Unset MAIL_PORT + STARTTLS enabled + MAIL_USE_SSL unset -> SSL auto-disabled, port 587
        port_tls_auto, tls_auto, ssl_auto = _resolve_mail_transport_settings('', 'true', None)
        self.assertEqual(port_tls_auto, 587)
        self.assertTrue(tls_auto)
        self.assertFalse(ssl_auto)

        # 4. Explicit MAIL_PORT always takes precedence
        port_explicit, tls_exp, ssl_exp = _resolve_mail_transport_settings('2525', 'true', 'false')
        self.assertEqual(port_explicit, 2525)
        self.assertTrue(tls_exp)
        self.assertFalse(ssl_exp)

        # 5. Conflicting SSL=True and TLS=True stays flagged as conflicting for validate_smtp_config()
        _, tls_both, ssl_both = _resolve_mail_transport_settings(None, 'true', 'true')
        self.assertTrue(tls_both)
        self.assertTrue(ssl_both)

        # 6. ProductionConfig explicit defaults preserved
        self.assertEqual(ProductionConfig.FLASK_ENV, 'production')
        self.assertIs(ProductionConfig.MAIL_SUPPRESS_SEND, False)


if __name__ == '__main__':
    unittest.main()
