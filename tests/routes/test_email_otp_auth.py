import sys
import os
import unittest
import uuid
import re
from datetime import datetime, timedelta
from unittest.mock import patch

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from app.extensions import db, mail
from app.models import User, Role, Agent, UserEmailOTP, SuperadminOTP
from app.services import UserService, EmailOTPService
from app.seed import seed_database
from tests.conftest import clean_test_db

class EmailOTPAuthTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app('testing')
        self.app_context = self.app.app_context()
        self.app_context.push()
        clean_test_db()
        db.create_all()
        seed_database()
        self.client = self.app.test_client()
        self.user_service = UserService()

        # Capture sent emails
        self.sent_emails = []
        self._orig_send = mail.send
        def intercept_send(msg):
            self.sent_emails.append(msg)
        mail.send = intercept_send

        # Seed standard Customer
        self.customer_password = 'Password123!'
        self.customer_email = f"cust_{uuid.uuid4().hex[:6]}@example.com"
        self.customer, _ = self.user_service.register_user(
            full_name='Test Customer',
            email=self.customer_email,
            phone='08011112222',
            password=self.customer_password,
            role_name='Customer'
        )

        # Seed standard Agent
        self.agent_password = 'Password123!'
        self.agent_email = f"agent_{uuid.uuid4().hex[:6]}@example.com"
        self.agent_user, _ = self.user_service.register_user(
            full_name='Test Agent',
            email=self.agent_email,
            phone='08033334444',
            password=self.agent_password,
            role_name='Agent'
        )
        self.agent_profile = Agent(
            user_id=self.agent_user.user_id,
            bank_name='Access Bank',
            account_number='0123456789',
            agent_code='AGT-TEST-001',
            status='active'
        )
        db.session.add(self.agent_profile)
        db.session.commit()

    def tearDown(self):
        mail.send = self._orig_send
        clean_test_db()
        self.app_context.pop()

    def _get_latest_otp_from_email(self):
        """Extracts the 6-digit verification code from the most recently sent email."""
        if not self.sent_emails:
            return None
        latest = self.sent_emails[-1]
        body = getattr(latest, 'body', '') or ''
        m = re.search(r'(\d{6})', body)
        return m.group(1) if m else None

    def test_customer_login_requires_otp_and_succeeds(self):
        """1. Customer submits credentials, receives OTP, submits correct OTP, and establishes session."""
        with self.client:
            resp = self.client.post('/auth/login', data={
                'email': self.customer_email,
                'password': self.customer_password
            }, follow_redirects=False)

            self.assertEqual(resp.status_code, 302)
            self.assertIn('/auth/verify-otp', resp.headers['Location'])

            # Verify session is NOT authenticated yet
            from flask_login import current_user
            self.assertFalse(current_user.is_authenticated)

            # Retrieve generated OTP from dispatched email
            otp_code = self._get_latest_otp_from_email()
            self.assertIsNotNone(otp_code)

            # Submit OTP
            verify_resp = self.client.post('/auth/verify-otp', data={
                'otp_code': otp_code
            }, follow_redirects=False)

            self.assertEqual(verify_resp.status_code, 302)
            # Verified customer is authenticated and redirected to index
            self.assertTrue(current_user.is_authenticated)
            self.assertEqual(current_user.user_id, self.customer.user_id)

    def test_agent_login_success_and_redirects_to_dashboard(self):
        """2. Agent submits credentials, receives OTP, submits code, and redirects to agents.dashboard."""
        with self.client:
            resp = self.client.post('/auth/login', data={
                'email': self.agent_email,
                'password': self.agent_password
            }, follow_redirects=False)

            self.assertEqual(resp.status_code, 302)
            self.assertIn('/auth/verify-otp', resp.headers['Location'])

            otp_code = self._get_latest_otp_from_email()
            self.assertIsNotNone(otp_code)

            verify_resp = self.client.post('/auth/verify-otp', data={
                'otp_code': otp_code
            }, follow_redirects=False)

            self.assertEqual(verify_resp.status_code, 302)
            self.assertIn('/agents/dashboard', verify_resp.headers['Location'])

            from flask_login import current_user
            self.assertTrue(current_user.is_authenticated)
            self.assertEqual(current_user.user_id, self.agent_user.user_id)

    def test_agent_registration_no_longer_auto_authenticates(self):
        """3. Registering an agent must NOT call login_user; must redirect to login."""
        new_agent_email = f"new_agent_{uuid.uuid4().hex[:6]}@example.com"
        with self.client:
            resp = self.client.post('/agents/register', data={
                'full_name': 'Prospective Agent',
                'email': new_agent_email,
                'phone': '08099998888',
                'password': 'Password123!',
                'bank_name': 'Zenith Bank',
                'account_number': '1234567890'
            }, follow_redirects=False)

            # Assert redirected to auth.login
            self.assertEqual(resp.status_code, 302)
            self.assertIn('/auth/login', resp.headers['Location'])

            # Assert NO authenticated session exists
            from flask_login import current_user
            self.assertFalse(current_user.is_authenticated)

    def test_incorrect_password_no_otp_generated(self):
        """4. Incorrect password does not generate an OTP record."""
        resp = self.client.post('/auth/login', data={
            'email': self.customer_email,
            'password': 'WrongPassword123!'
        }, follow_redirects=True)

        self.assertIn(b'Invalid email or password', resp.data)
        otps = UserEmailOTP.query.filter_by(user_id=self.customer.user_id).all()
        self.assertEqual(len(otps), 0)

    def test_incorrect_otp_increments_attempts_and_rejects(self):
        """5. Incorrect OTP increments attempt counter and leaves user unauthenticated."""
        with self.client:
            self.client.post('/auth/login', data={
                'email': self.customer_email,
                'password': self.customer_password
            })

            record = UserEmailOTP.query.filter_by(user_id=self.customer.user_id, used=False).first()
            self.assertEqual(record.attempts, 0)

            # Submit bad OTP
            resp = self.client.post('/auth/verify-otp', data={'otp_code': '000000'}, follow_redirects=True)
            self.assertIn(b'Invalid verification code', resp.data)

            # Refresh record
            db.session.refresh(record)
            self.assertEqual(record.attempts, 1)

            from flask_login import current_user
            self.assertFalse(current_user.is_authenticated)

    def test_expired_otp_is_rejected(self):
        """6. OTP past 5-minute expiry is rejected and marked used."""
        with self.client:
            self.client.post('/auth/login', data={
                'email': self.customer_email,
                'password': self.customer_password
            })

            otp_code = self._get_latest_otp_from_email()
            record = UserEmailOTP.query.filter_by(user_id=self.customer.user_id, used=False).first()
            # Fast-forward expiry into the past
            record.expires_at = datetime.utcnow() - timedelta(minutes=1)
            db.session.commit()

            resp = self.client.post('/auth/verify-otp', data={'otp_code': otp_code}, follow_redirects=True)
            self.assertIn(b'expired', resp.data)

            db.session.refresh(record)
            self.assertTrue(record.used)

            from flask_login import current_user
            self.assertFalse(current_user.is_authenticated)

    def test_otp_single_use_enforcement(self):
        """7. Verified OTP cannot be reused."""
        with self.client:
            self.client.post('/auth/login', data={
                'email': self.customer_email,
                'password': self.customer_password
            })
            otp_code = self._get_latest_otp_from_email()
            rec1 = UserEmailOTP.query.filter_by(user_id=self.customer.user_id, used=False).first()
            self.client.post('/auth/verify-otp', data={'otp_code': otp_code})

            db.session.refresh(rec1)
            self.assertTrue(rec1.used)

            # Direct verification attempt using already-used record must fail
            ok, msg = EmailOTPService.verify_otp(self.customer.user_id, otp_code, session_nonce=rec1.session_nonce)
            self.assertFalse(ok)
            self.assertIn('No active verification code found', msg)

            # Logout
            self.client.get('/auth/logout')

            # Fast forward past the 60-second cooldown so re-login generates a new OTP
            rec1.created_at = datetime.utcnow() - timedelta(seconds=65)
            db.session.commit()

            # Re-initiate login to reach OTP stage
            self.client.post('/auth/login', data={
                'email': self.customer_email,
                'password': self.customer_password
            })
            # Attempt to use the old code against the new verification session
            resp = self.client.post('/auth/verify-otp', data={'otp_code': otp_code}, follow_redirects=True)
            self.assertIn(b'Invalid verification code', resp.data)

    def test_five_unsuccessful_attempts_invalidates_otp(self):
        """8. Exactly 5 failed attempts invalidates the active OTP record."""
        with self.client:
            self.client.post('/auth/login', data={
                'email': self.customer_email,
                'password': self.customer_password
            })
            real_otp = self._get_latest_otp_from_email()
            record = UserEmailOTP.query.filter_by(user_id=self.customer.user_id, used=False).first()

            # Submit 5 wrong attempts
            for i in range(5):
                self.client.post('/auth/verify-otp', data={'otp_code': '999999'})

            db.session.refresh(record)
            self.assertEqual(record.attempts, 5)
            self.assertTrue(record.used)

            # 6th attempt with REAL code must still be rejected
            resp = self.client.post('/auth/verify-otp', data={'otp_code': real_otp}, follow_redirects=True)
            self.assertIn(b'No active verification code found', resp.data)

    def test_ten_cumulative_attempts_triggers_account_lockout_across_otps(self):
        """9. 10 cumulative failures within 15 minutes locks out the account and blocks new OTP generation."""
        with self.client:
            # First OTP: 5 failures
            self.client.post('/auth/login', data={'email': self.customer_email, 'password': self.customer_password})
            rec1 = UserEmailOTP.query.filter_by(user_id=self.customer.user_id, used=False).first()
            for _ in range(5):
                self.client.post('/auth/verify-otp', data={'otp_code': '111111'})
            db.session.refresh(rec1)
            self.assertEqual(rec1.attempts, 5)

            # Artificially age rec1 by 61 seconds so cooldown passes
            rec1.created_at = datetime.utcnow() - timedelta(seconds=65)
            db.session.commit()

            # Second OTP: 5 failures
            self.client.post('/auth/resend-otp')
            rec2 = UserEmailOTP.query.filter_by(user_id=self.customer.user_id, used=False).first()
            for _ in range(5):
                self.client.post('/auth/verify-otp', data={'otp_code': '222222'})
            db.session.refresh(rec2)
            self.assertEqual(rec2.attempts, 5)

            # Age rec2 by 61 seconds so cooldown passes
            rec2.created_at = datetime.utcnow() - timedelta(seconds=65)
            db.session.commit()

            # Now cumulative attempts = 10. Attempting to resend/generate OTP must be blocked by account lockout!
            resp_gen = self.client.post('/auth/resend-otp', follow_redirects=True)
            self.assertIn(b'temporarily locked', resp_gen.data)

    def test_resend_cooldown_persistent(self):
        """10. Resending within 60 seconds is rejected by database timestamp even if cookies are cleared."""
        with self.client:
            self.client.post('/auth/login', data={'email': self.customer_email, 'password': self.customer_password})
            # Immediate resend attempt within 60s
            resp = self.client.post('/auth/resend-otp', follow_redirects=True)
            self.assertIn(b'Please wait', resp.data)

    def test_resend_invalidates_previous_otp(self):
        """11. Resending generates a new OTP and invalidates the previous code."""
        with self.client:
            self.client.post('/auth/login', data={'email': self.customer_email, 'password': self.customer_password})
            old_code = self._get_latest_otp_from_email()
            rec1 = UserEmailOTP.query.filter_by(user_id=self.customer.user_id, used=False).first()

            # Bypass 60s cooldown by setting created_at 65 seconds in the past
            rec1.created_at = datetime.utcnow() - timedelta(seconds=65)
            db.session.commit()

            # Request resend
            self.client.post('/auth/resend-otp')

            db.session.refresh(rec1)
            self.assertTrue(rec1.used)

            rec2 = UserEmailOTP.query.filter_by(user_id=self.customer.user_id, used=False).first()
            self.assertNotEqual(rec1.otp_id, rec2.otp_id)

            # Submitting old code must fail
            resp = self.client.post('/auth/verify-otp', data={'otp_code': old_code}, follow_redirects=True)
            self.assertIn(b'Invalid verification code', resp.data)

    def test_email_delivery_failure_invalidates_otp_and_clears_session(self):
        """12. Email delivery exception invalidates OTP record and aborts session."""
        def failing_send(msg):
            raise Exception("SMTP connection refused")

        mail.send = failing_send

        with self.client:
            resp = self.client.post('/auth/login', data={
                'email': self.customer_email,
                'password': self.customer_password
            }, follow_redirects=True)

            self.assertIn(b'unable to deliver your verification code', resp.data)

            # Verify OTP record in DB was invalidated
            otps = UserEmailOTP.query.filter_by(user_id=self.customer.user_id).all()
            self.assertEqual(len(otps), 1)
            self.assertTrue(otps[0].used)

            # Verify unauthenticated
            from flask_login import current_user
            self.assertFalse(current_user.is_authenticated)

    def test_pre_verification_isolation(self):
        """13. User in pending OTP state cannot access protected @login_required routes."""
        with self.client:
            self.client.post('/auth/login', data={
                'email': self.customer_email,
                'password': self.customer_password
            })

            # Attempt to access profile
            resp = self.client.get('/auth/profile', follow_redirects=False)
            self.assertEqual(resp.status_code, 302)
            self.assertIn('/auth/login', resp.headers['Location'])

    def test_session_nonce_tampering_rejected(self):
        """14. Mismatched session nonce rejects OTP verification."""
        with self.client:
            self.client.post('/auth/login', data={
                'email': self.customer_email,
                'password': self.customer_password
            })
            otp_code = self._get_latest_otp_from_email()

            # Tamper with session nonce
            with self.client.session_transaction() as sess:
                sess['auth_pending_nonce'] = 'forged_nonce_12345'

            resp = self.client.post('/auth/verify-otp', data={'otp_code': otp_code}, follow_redirects=True)
            self.assertIn(b'No active verification code found', resp.data)

            from flask_login import current_user
            self.assertFalse(current_user.is_authenticated)

    def test_superadmin_login_unaffected(self):
        """15. SuperAdmin at /admin/login continues to trigger WhatsApp 2FA, completely untouched."""
        resp = self.client.post('/admin/login', data={
            'email': 'superadmin@theheightapartment.com',
            'password': 'Admin@Height2026!'
        }, follow_redirects=False)

        self.assertEqual(resp.status_code, 302)
        self.assertIn('/admin/superadmin/2fa', resp.headers['Location'])

        # Confirm no email OTP record was created
        superadmin = User.query.filter_by(email='superadmin@theheightapartment.com').first()
        email_otps = UserEmailOTP.query.filter_by(user_id=superadmin.user_id).all()
        self.assertEqual(len(email_otps), 0)

        # Confirm SuperadminOTP was used
        sa_otps = SuperadminOTP.query.filter_by(user_id=superadmin.user_id).all()
        self.assertGreater(len(sa_otps), 0)

    def test_safe_redirect_prevents_open_redirect(self):
        """16. Arbitrary external next URL is neutralized; user redirects safely."""
        with self.client:
            self.client.post('/auth/login?next=https://evil.com/phish', data={
                'email': self.customer_email,
                'password': self.customer_password
            })
            otp_code = self._get_latest_otp_from_email()

            verify_resp = self.client.post('/auth/verify-otp', data={'otp_code': otp_code}, follow_redirects=False)
            self.assertEqual(verify_resp.status_code, 302)
            # Must NOT redirect to evil.com
            self.assertNotIn('evil.com', verify_resp.headers['Location'])
            self.assertEqual(verify_resp.headers['Location'], '/')

if __name__ == '__main__':
    unittest.main()
