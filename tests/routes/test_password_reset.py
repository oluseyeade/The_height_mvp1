import hashlib
import os
import re
import time
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from itsdangerous import URLSafeTimedSerializer

from app import create_app
from app.extensions import db, mail
from app.models import EmailLog, User, UserEmailOTP
from app.seed import seed_database
from app.services import EmailService, PasswordResetService, UserService
from tests.conftest import clean_test_db


class TestPasswordResetWorkflow(unittest.TestCase):
    """
    Focused automated tests for the Forgot Password & Password Reset workflow.
    Uses strictly mocked SMTP / test accounts only — zero live emails sent.
    """

    def setUp(self):
        os.environ['TEST_DATABASE_URL'] = 'sqlite:///:memory:'
        self.app = create_app('testing')
        self.app.config['SECRET_KEY'] = 'test-password-reset-secret-key-256bit'
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['MAIL_SERVER'] = 'smtppro.zoho.com'
        self.app.config['MAIL_PORT'] = 465
        self.app.config['MAIL_USE_SSL'] = True
        self.app.config['MAIL_USE_TLS'] = False
        self.app.config['MAIL_USERNAME'] = 'info@theheightapartments.com'
        self.app.config['MAIL_PASSWORD'] = 'mock-zoho-reset-test-pw'
        self.app.config['MAIL_SENDER_NAME'] = 'The Height Apartments'
        self.app.config['MAIL_DEFAULT_SENDER'] = ('The Height Apartments', 'info@theheightapartments.com')
        self.app.config['MAIL_SUPPRESS_SEND'] = True
        mail.init_app(self.app)

        self.ctx = self.app.app_context()
        self.ctx.push()
        clean_test_db()
        db.create_all()
        seed_database(self.app)

        self.client = self.app.test_client()
        self.user_service = UserService()

        self.customer, _ = self.user_service.register_user(
            full_name='Chidi Guest',
            email='Chidi.Guest@Example.com',
            phone='08010002000',
            password='OldPassword123!',
            role_name='Customer'
        )
        self.agent_user, _ = self.user_service.register_user(
            full_name='Ngozi Agent',
            email='ngozi.agent@example.com',
            phone='08010002001',
            password='AgentOldPass123!',
            role_name='Agent'
        )
        self.inactive_user, _ = self.user_service.register_user(
            full_name='Suspended Guest',
            email='suspended.guest@example.com',
            phone='08010002002',
            password='SuspendedPass123!',
            role_name='Customer'
        )
        self.inactive_user.status = 'suspended'
        db.session.commit()

        self.admin_user = User.query.filter_by(email='admin@theheightapartment.com').first()
        self.superadmin_user = User.query.filter_by(email='superadmin@theheightapartment.com').first()

    def tearDown(self):
        clean_test_db()
        self.ctx.pop()

    def _extract_reset_url(self, text_body):
        match = re.search(r'(https?://[^\s]+/auth/reset-password/[^\s]+)', text_body)
        self.assertIsNotNone(match, "Reset URL was not found in email body.")
        return match.group(1)

    def _extract_token_from_url(self, reset_url):
        return reset_url.rsplit('/auth/reset-password/', 1)[1]

    # =========================================================================
    # 1. LOGIN ENTRY POINT & FORM ACCESSIBILITY
    # =========================================================================

    def test_login_page_links_to_forgot_password_and_page_is_public(self):
        r_login = self.client.get('/auth/login')
        self.assertEqual(r_login.status_code, 200)
        self.assertIn(b'href="/auth/forgot-password"', r_login.data)
        self.assertNotIn(b'href="#" class="small text-gold text-decoration-none">Forgot password?</a>', r_login.data)

        r_forgot = self.client.get('/auth/forgot-password')
        self.assertEqual(r_forgot.status_code, 200)
        self.assertIn(b'Forgot Password', r_forgot.data)

    # =========================================================================
    # 2. REGISTERED EMAIL, CASE-INSENSITIVE LOOKUP, EMAIL GENERATION & REDACTION
    # =========================================================================

    def test_registered_customer_case_insensitive_reset_request_and_email_redaction(self):
        captured = []
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            resp = self.client.post(
                '/auth/forgot-password',
                data={'email': '  chidi.guest@example.com  '},
                follow_redirects=True
            )

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'If an account matching that email address exists', resp.data)
        self.assertEqual(len(captured), 1)

        sent_msg = captured[0]
        self.assertEqual(sent_msg.sender, 'The Height Apartments <info@theheightapartments.com>')
        self.assertEqual(sent_msg.recipients, ['Chidi.Guest@Example.com'])
        self.assertEqual(sent_msg.subject, EmailService.PASSWORD_RESET_SUBJECT)
        self.assertIn('info@theheightapartments.com', sent_msg.html)

        reset_url = self._extract_reset_url(sent_msg.body)
        token = self._extract_token_from_url(reset_url)
        self.assertIn(reset_url, sent_msg.html)

        # CRITICAL: Signed reset token & reset URL MUST NEVER be written to EmailLog
        log = EmailLog.query.filter_by(recipient='Chidi.Guest@Example.com').order_by(EmailLog.email_id.desc()).first()
        self.assertIsNotNone(log)
        self.assertEqual(log.status, 'sent')
        self.assertEqual(log.body, EmailService.REDACTED_LOG_PLACEHOLDER)
        self.assertNotIn(token, log.body)
        self.assertNotIn('/auth/reset-password/', log.body)

    def test_production_https_scheme_applied_to_reset_url(self):
        self.app.debug = False
        self.app.testing = False
        self.app.config['PREFERRED_URL_SCHEME'] = 'https'

        captured = []
        try:
            with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
                resp = self.client.post(
                    '/auth/forgot-password',
                    data={'email': 'ngozi.agent@example.com'},
                    headers={'Host': 'theheightapartments.com'}
                )
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(len(captured), 1)
            reset_url = self._extract_reset_url(captured[0].body)
            self.assertTrue(reset_url.startswith('https://theheightapartments.com/auth/reset-password/'))
        finally:
            self.app.testing = True

    # =========================================================================
    # 3. ACCOUNT-ENUMERATION PROTECTION & RESTRICTED ACCOUNT BOUNDARIES
    # =========================================================================

    def test_unknown_inactive_and_admin_accounts_return_generic_response_without_sending_email(self):
        non_eligible_emails = [
            'nonexistent.user@example.com',
            'suspended.guest@example.com',
            self.admin_user.email,
            self.superadmin_user.email,
        ]
        captured = []
        for target_email in non_eligible_emails:
            with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
                resp = self.client.post(
                    '/auth/forgot-password',
                    data={'email': target_email},
                    follow_redirects=True
                )
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b'If an account matching that email address exists', resp.data)

        self.assertEqual(len(captured), 0, "No reset email should be sent for unknown, inactive, or admin accounts.")

    def test_rate_limit_reuses_emaillog_without_exposing_account_status(self):
        captured = []
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            r1 = self.client.post('/auth/forgot-password', data={'email': 'ngozi.agent@example.com'})
            # Immediate repeat within 60-second cooldown should be silently throttled
            r2 = self.client.post('/auth/forgot-password', data={'email': 'ngozi.agent@example.com'}, follow_redirects=True)

        self.assertEqual(r1.status_code, 302)
        self.assertEqual(r2.status_code, 200)
        self.assertIn(b'If an account matching that email address exists', r2.data)
        self.assertEqual(len(captured), 1)

    # =========================================================================
    # 4. TOKEN SECURITY: VALID, INVALID, TAMPERED, EXPIRED & SINGLE-USE
    # =========================================================================

    def test_invalid_tampered_and_expired_tokens_are_rejected_on_get_and_post(self):
        valid_token = PasswordResetService.generate_token(self.customer)
        tampered_token = valid_token[:-4] + ('AAAA' if not valid_token.endswith('AAAA') else 'BBBB')

        # Invalid & tampered tokens rejected on GET and POST
        for bad_tok in ('not-a-valid-token', tampered_token):
            r_get = self.client.get(f'/auth/reset-password/{bad_tok}', follow_redirects=True)
            self.assertEqual(r_get.status_code, 200)
            self.assertIn(b'invalid or has already been used', r_get.data)

            r_post = self.client.post(
                f'/auth/reset-password/{bad_tok}',
                data={'password': 'NewPassword123!', 'confirm_password': 'NewPassword123!'},
                follow_redirects=True
            )
            self.assertEqual(r_post.status_code, 200)
            self.assertIn(b'invalid or has already been used', r_post.data)

        # Wrong-salt token rejected
        wrong_salt_tok = URLSafeTimedSerializer(self.app.config['SECRET_KEY']).dumps(
            {'uid': self.customer.user_id, 'ph': '0' * 16},
            salt='wrong-salt'
        )
        u_ws, code_ws, _ = PasswordResetService.verify_token(wrong_salt_tok)
        self.assertIsNone(u_ws)
        self.assertEqual(code_ws, 'invalid')

        # Expired token rejected cleanly (itsdangerous uses whole-second timestamps: age > max_age)
        self.app.config['PASSWORD_RESET_TOKEN_MAX_AGE'] = 1
        expiring_token = PasswordResetService.generate_token(self.customer)
        time.sleep(2.1)

        u_exp, code_exp, _ = PasswordResetService.verify_token(expiring_token)
        self.assertIsNone(u_exp)
        self.assertEqual(code_exp, 'expired')

        r_exp = self.client.get(f'/auth/reset-password/{expiring_token}', follow_redirects=True)
        self.assertEqual(r_exp.status_code, 200)
        self.assertIn(b'expired', r_exp.data.lower())

        # Password remains unchanged after all rejected attempts
        refreshed = User.query.get(self.customer.user_id)
        self.assertTrue(refreshed.check_password('OldPassword123!'))

    # =========================================================================
    # 5. END-TO-END PASSWORD REPLACEMENT, HASHING, SINGLE-USE & NORMAL OTP LOGIN
    # =========================================================================

    def test_full_password_reset_flow_single_use_invalidation_and_normal_otp_login(self):
        # Step 1: Request reset
        captured = []
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            self.client.post('/auth/forgot-password', data={'email': 'Chidi.Guest@Example.com'})
        self.assertEqual(len(captured), 1)
        reset_url = self._extract_reset_url(captured[0].body)
        token = self._extract_token_from_url(reset_url)
        reset_path = f'/auth/reset-password/{token}'

        # Step 2: Open reset link -> renders reset page
        r_form = self.client.get(reset_path)
        self.assertEqual(r_form.status_code, 200)
        self.assertIn(b'Create New Password', r_form.data)

        # Step 3: Validation rejects short password & mismatched confirmation
        r_short = self.client.post(reset_path, data={'password': '123', 'confirm_password': '123'})
        self.assertEqual(r_short.status_code, 200)
        self.assertIn(b'at least 6 characters', r_short.data)

        r_mismatch = self.client.post(reset_path, data={'password': 'NewPassword123!', 'confirm_password': 'DifferentPassword!'})
        self.assertEqual(r_mismatch.status_code, 200)
        self.assertIn(b'Passwords must match', r_mismatch.data)

        # Step 4: Submit valid new password
        old_hash = User.query.get(self.customer.user_id).password_hash
        r_update = self.client.post(
            reset_path,
            data={'password': 'BrandNewPassword456!', 'confirm_password': 'BrandNewPassword456!'},
            follow_redirects=False
        )
        self.assertEqual(r_update.status_code, 302)
        self.assertIn('/auth/login', r_update.location)

        # Verify hashed storage (never plaintext) & no auto-login
        updated_user = User.query.get(self.customer.user_id)
        self.assertNotEqual(updated_user.password_hash, old_hash)
        self.assertNotEqual(updated_user.password_hash, 'BrandNewPassword456!')
        self.assertTrue(updated_user.check_password('BrandNewPassword456!'))
        self.assertFalse(updated_user.check_password('OldPassword123!'))

        with self.client.session_transaction() as sess:
            self.assertNotIn('_user_id', sess)

        # Step 5: Token is immediately invalidated after password replacement (single-use)
        r_reuse_get = self.client.get(reset_path, follow_redirects=True)
        self.assertEqual(r_reuse_get.status_code, 200)
        self.assertIn(b'invalid or has already been used', r_reuse_get.data)

        r_reuse_post = self.client.post(
            reset_path,
            data={'password': 'HijackPassword789!', 'confirm_password': 'HijackPassword789!'},
            follow_redirects=True
        )
        self.assertEqual(r_reuse_post.status_code, 200)
        self.assertIn(b'invalid or has already been used', r_reuse_post.data)
        self.assertTrue(User.query.get(self.customer.user_id).check_password('BrandNewPassword456!'))

        # Step 6: Old password fails login
        r_old_login = self.client.post(
            '/auth/login',
            data={'email': 'Chidi.Guest@Example.com', 'password': 'OldPassword123!'},
            follow_redirects=True
        )
        self.assertIn(b'Invalid email or password', r_old_login.data)

        # Step 7: New password succeeds and triggers normal Email OTP authentication
        otp_captured = []
        with patch.object(mail, 'send', side_effect=lambda m: otp_captured.append(m)):
            r_new_login = self.client.post(
                '/auth/login',
                data={'email': 'Chidi.Guest@Example.com', 'password': 'BrandNewPassword456!'},
                follow_redirects=False
            )
        self.assertEqual(r_new_login.status_code, 302)
        self.assertIn('/auth/verify-otp', r_new_login.location)
        self.assertEqual(len(otp_captured), 1)

        otp_match = re.search(r'(\d{6})', otp_captured[0].body)
        self.assertIsNotNone(otp_match)
        otp_code = otp_match.group(1)

        r_otp_verify = self.client.post(
            '/auth/verify-otp',
            data={'otp_code': otp_code},
            follow_redirects=False
        )
        self.assertEqual(r_otp_verify.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get('_user_id'), str(self.customer.user_id))

    def test_csrf_protection_enforced_on_forgot_and_reset_forms(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        token = PasswordResetService.generate_token(self.customer)

        captured = []
        with patch.object(mail, 'send', side_effect=lambda m: captured.append(m)):
            # POST without CSRF token must be rejected (global CSRF handler redirects with danger flash)
            r_forgot_no_csrf = self.client.post(
                '/auth/forgot-password',
                data={'email': 'Chidi.Guest@Example.com'},
                follow_redirects=False
            )
            r_reset_no_csrf = self.client.post(
                f'/auth/reset-password/{token}',
                data={'password': 'CsrfBypassAttempt1!', 'confirm_password': 'CsrfBypassAttempt1!'},
                follow_redirects=False
            )

        self.assertIn(r_forgot_no_csrf.status_code, (302, 400))
        self.assertIn(r_reset_no_csrf.status_code, (302, 400))
        self.assertEqual(len(captured), 0)
        self.assertTrue(User.query.get(self.customer.user_id).check_password('OldPassword123!'))

    # =========================================================================
    # 6. PHASE 5 SECURITY CORRECTIONS: OTP ISOLATION, FULL SHA-256 & LOG PRIVACY
    # =========================================================================

    def test_password_reset_preserves_unrelated_active_otp_sessions(self):
        # Create an active, unexpired OTP record representing another device's login session
        from app.services import EmailOTPService
        with patch.object(mail, 'send'):
            otp_rec, sent_ok, _ = EmailOTPService.generate_otp(
                user_id=self.customer.user_id,
                session_nonce='other-device-nonce-123'
            )
        self.assertTrue(sent_ok)
        self.assertIsNotNone(otp_rec)
        self.assertFalse(otp_rec.used)

        # Complete password reset via HTTP route
        token = PasswordResetService.generate_token(self.customer)
        resp = self.client.post(
            f'/auth/reset-password/{token}',
            data={'password': 'IsolatedResetPass99!', 'confirm_password': 'IsolatedResetPass99!'},
            follow_redirects=False
        )
        self.assertEqual(resp.status_code, 302)
        self.assertIn('/auth/login', resp.location)

        # Unrelated active OTP record MUST remain unused (used=False)
        refreshed_otp = UserEmailOTP.query.get(otp_rec.otp_id)
        self.assertIsNotNone(refreshed_otp)
        self.assertFalse(refreshed_otp.used)
        self.assertIsNone(refreshed_otp.used_at)

        # Password-reset token MUST still be invalidated via SHA-256 password_hash fingerprint
        u_after, code_after, _ = PasswordResetService.verify_token(token)
        self.assertIsNone(u_after)
        self.assertEqual(code_after, 'invalid')

    def test_full_sha256_fingerprint_and_prior_token_invalidation(self):
        expected_fp = hashlib.sha256(self.customer.password_hash.encode('utf-8')).hexdigest()
        actual_fp = PasswordResetService._password_fingerprint(self.customer.password_hash)
        self.assertEqual(len(actual_fp), 64)
        self.assertEqual(actual_fp, expected_fp)

        token_1 = PasswordResetService.generate_token(self.customer)
        token_2 = PasswordResetService.generate_token(self.customer)
        self.assertLessEqual(len(token_1), 512)
        self.assertLessEqual(len(token_2), 512)

        # Both tokens are valid prior to password reset
        u1, c1, _ = PasswordResetService.verify_token(token_1)
        u2, c2, _ = PasswordResetService.verify_token(token_2)
        self.assertEqual(c1, 'valid')
        self.assertEqual(c2, 'valid')
        self.assertEqual(u1.user_id, self.customer.user_id)
        self.assertEqual(u2.user_id, self.customer.user_id)

        # Resetting password invalidates ALL previously issued tokens atomically
        ok, _ = PasswordResetService.reset_password(self.customer, 'FullDigestPass789!')
        self.assertTrue(ok)
        self.assertEqual(PasswordResetService.verify_token(token_1)[1], 'invalid')
        self.assertEqual(PasswordResetService.verify_token(token_2)[1], 'invalid')

    def test_forgot_password_exception_logs_only_type_and_user_id_never_token_or_url(self):
        leaked_sentinel = 'SENSITIVE-RAW-EXCEPTION-PAYLOAD'
        secret_pw = self.app.config['MAIL_PASSWORD']
        captured_urls = []

        def _exploding_send(user, reset_url, expires_minutes=30):
            captured_urls.append(reset_url)
            raise RuntimeError(f"{leaked_sentinel} url={reset_url} pw={secret_pw}")

        with patch.object(EmailService, 'send_password_reset_email', side_effect=_exploding_send):
            with self.assertLogs(self.app.logger, level='WARNING') as warn_logs:
                resp = self.client.post(
                    '/auth/forgot-password',
                    data={'email': 'Chidi.Guest@Example.com'},
                    follow_redirects=True
                )

        # Generic non-enumerating response preserved
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'If an account matching that email address exists', resp.data)
        self.assertEqual(len(captured_urls), 1)
        leaked_url = captured_urls[0]
        leaked_token = self._extract_token_from_url(leaked_url)

        joined_logs = '\n'.join(warn_logs.output)
        self.assertIn('RuntimeError', joined_logs)
        self.assertIn(f'user_id={self.customer.user_id}', joined_logs)
        self.assertNotIn(leaked_sentinel, joined_logs)
        self.assertNotIn(leaked_url, joined_logs)
        self.assertNotIn(leaked_token, joined_logs)
        self.assertNotIn(secret_pw, joined_logs)


if __name__ == '__main__':
    unittest.main()
