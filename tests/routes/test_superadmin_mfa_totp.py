import os
import re
import sys
import time
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

import pyotp
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, inspect, text

from app import create_app
from app.extensions import db
from app.models import (
    Role,
    User,
    Admin,
    SuperAdmin,
    SuperadminOTP,
    SuperadminTOTPCredential,
    SuperadminRecoveryCode,
    AuditLog,
    SuperAdminActionLog,
    EmailLog,
)
from app.services import Superadmin2FAService, SuperadminTOTPService


APPROVED_EMAIL = 'wolajide@icloud.com'


class TestSuperAdminThreeLayerMFA(unittest.TestCase):
    def setUp(self):
        self.app = create_app('testing')
        self.test_fernet_key = Fernet.generate_key().decode('utf-8')
        self.app.config['SUPERADMIN_2FA_EMAIL'] = APPROVED_EMAIL
        self.app.config['APPROVED_SUPERADMIN_2FA_EMAIL'] = APPROVED_EMAIL
        self.app.config['SUPERADMIN_TOTP_ENCRYPTION_KEY'] = self.test_fernet_key
        self.app.config['SUPERADMIN_TOTP_ISSUER'] = 'The Height Apartments'
        self.app.config['SUPERADMIN_TOTP_VALID_WINDOW'] = 1
        self.app.config['WTF_CSRF_ENABLED'] = False

        self.ctx = self.app.app_context()
        self.ctx.push()
        db.drop_all()
        db.create_all()

        self.r_super = Role(role_name='SuperAdmin', description='Super', hierarchy_level=4, can_override=True)
        self.r_admin = Role(role_name='Admin', description='Admin', hierarchy_level=3, can_override=False)
        self.r_cust = Role(role_name='Customer', description='Cust', hierarchy_level=1, can_override=False)
        db.session.add_all([self.r_super, self.r_admin, self.r_cust])
        db.session.flush()

        self.superadmin = User(
            full_name='Primary Super Admin',
            email='primary.super@theheight.test',
            phone='+2348000000000',
            role_id=self.r_super.role_id,
            status='active',
        )
        self.superadmin.set_password('SuperStrongPass2026!')

        self.second_superadmin = User(
            full_name='Secondary Super Admin',
            email='secondary.super@theheight.test',
            phone='+2348000000009',
            role_id=self.r_super.role_id,
            status='active',
        )
        self.second_superadmin.set_password('SecondSuperPass2026!')

        self.inactive_superadmin = User(
            full_name='Suspended Super Admin',
            email='suspended.super@theheight.test',
            phone='+2348000000008',
            role_id=self.r_super.role_id,
            status='suspended',
        )
        self.inactive_superadmin.set_password('SuperStrongPass2026!')

        self.customer = User(
            full_name='Regular Customer',
            email='guest@theheight.test',
            phone='+2348000000002',
            role_id=self.r_cust.role_id,
            status='active',
        )
        self.customer.set_password('CustomerPass2026!')

        db.session.add_all([self.superadmin, self.second_superadmin, self.inactive_superadmin, self.customer])
        db.session.flush()
        db.session.add_all([
            SuperAdmin(user_id=self.superadmin.user_id),
            SuperAdmin(user_id=self.second_superadmin.user_id),
            SuperAdmin(user_id=self.inactive_superadmin.user_id),
        ])
        db.session.commit()

        self.client = self.app.test_client()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _capture_email_send(self):
        captured = []

        def _fake_send(recipient, subject, text_body, html_body=None, redact_log_body=False):
            m = re.search(r'\b(\d{6})\b', text_body or '')
            captured.append({
                'recipient': recipient,
                'subject': subject,
                'text_body': text_body,
                'html_body': html_body,
                'redact_log_body': redact_log_body,
                'otp': m.group(1) if m else None,
            })
            return True, 'Email sent successfully.'

        return captured, _fake_send

    def _login_stage1_and_stage2(self, email, password):
        captured, fake_send = self._capture_email_send()
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            r1 = self.client.post('/admin/login', data={'email': email, 'password': password}, follow_redirects=False)
        self.assertEqual(r1.status_code, 302)
        self.assertIn('/admin/superadmin/2fa', r1.headers['Location'])
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]['recipient'], APPROVED_EMAIL)
        self.assertTrue(captured[0]['redact_log_body'])

        with self.client.session_transaction() as sess:
            self.assertNotIn('_user_id', sess)

        r2 = self.client.post(
            '/admin/superadmin/2fa/verify',
            data={'otp_code': captured[0]['otp']},
            follow_redirects=False,
        )
        self.assertEqual(r2.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertNotIn('_user_id', sess)
        return r2, captured[0]

    def _enrol_superadmin_full_flow(self, user, password):
        r2, sent = self._login_stage1_and_stage2(user.email, password)
        self.assertIn('/admin/superadmin/totp/enrol', r2.headers['Location'])

        r_enrol = self.client.get('/admin/superadmin/totp/enrol')
        self.assertEqual(r_enrol.status_code, 200)
        self.assertIn('no-store', r_enrol.headers.get('Cache-Control', ''))
        self.assertEqual(r_enrol.headers.get('Pragma'), 'no-cache')
        self.assertEqual(r_enrol.headers.get('Expires'), '0')

        html = r_enrol.get_data(as_text=True)
        self.assertIn('data:image/png;base64,', html)
        key_match = re.search(r'<code[^>]*>([A-Z2-7]{32})</code>', html)
        self.assertIsNotNone(key_match, 'Expected 32-char Base32 manual setup key in enrolment page')
        manual_secret = key_match.group(1)

        # Secret MUST be stored encrypted at rest, never plaintext
        cred = SuperadminTOTPCredential.query.filter_by(user_id=user.user_id).first()
        self.assertIsNotNone(cred)
        self.assertFalse(cred.is_enrolled)
        self.assertIsNotNone(cred.pending_encrypted_secret)
        self.assertNotIn(manual_secret, cred.pending_encrypted_secret)
        self.assertIsNone(cred.encrypted_secret)

        # Session cookie MUST NOT contain raw secret
        with self.client.session_transaction() as sess:
            self.assertNotIn(manual_secret, str(dict(sess)))

        code = pyotp.TOTP(manual_secret).now()
        r_confirm = self.client.post(
            '/admin/superadmin/totp/enrol/confirm',
            data={'totp_code': code},
            follow_redirects=False,
        )
        self.assertEqual(r_confirm.status_code, 200)
        self.assertIn('no-store', r_confirm.headers.get('Cache-Control', ''))
        confirm_html = r_confirm.get_data(as_text=True)
        recovery_codes = re.findall(r'\b[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}\b', confirm_html)
        self.assertEqual(len(recovery_codes), 8)

        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get('_user_id'), str(user.user_id))
            self.assertNotIn('2fa_pending_user_id', sess)
            self.assertNotIn('2fa_totp_challenge', sess)

        return manual_secret, recovery_codes, sent['otp']

    # ------------------------------------------------------------------
    # 1. PASSWORD & EMAIL OTP TESTS
    # ------------------------------------------------------------------
    def test_01_password_failures_inactive_and_non_superadmin_rejected(self):
        captured, fake_send = self._capture_email_send()
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            # Wrong password for Super Admin
            r_bad = self.client.post('/admin/login', data={'email': self.superadmin.email, 'password': 'WrongPassword!'})
            self.assertEqual(r_bad.status_code, 200)
            self.assertEqual(len(captured), 0)
            self.assertIsNotNone(AuditLog.query.filter_by(action='SUPERADMIN_PASSWORD_FAILED', user_id=self.superadmin.user_id).first())

            # Inactive Super Admin
            r_susp = self.client.post('/admin/login', data={'email': self.inactive_superadmin.email, 'password': 'SuperStrongPass2026!'})
            self.assertEqual(r_susp.status_code, 200)
            self.assertEqual(len(captured), 0)
            self.assertIsNotNone(AuditLog.query.filter_by(action='ADMIN_LOGIN_DENIED', user_id=self.inactive_superadmin.user_id).first())

            # Non-Super Admin (Customer)
            r_cust = self.client.post('/admin/login', data={'email': self.customer.email, 'password': 'CustomerPass2026!'})
            self.assertEqual(r_cust.status_code, 200)
            self.assertEqual(len(captured), 0)

        self.assertEqual(SuperadminOTP.query.count(), 0)

    def test_02_exclusive_approved_email_restriction_and_fail_closed(self):
        captured, fake_send = self._capture_email_send()

        # Missing SUPERADMIN_2FA_EMAIL -> fails closed
        self.app.config['SUPERADMIN_2FA_EMAIL'] = ''
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            r_miss = self.client.post('/admin/login', data={'email': self.superadmin.email, 'password': 'SuperStrongPass2026!'})
        self.assertEqual(r_miss.status_code, 200)
        self.assertEqual(len(captured), 0)
        self.assertEqual(SuperadminOTP.query.count(), 0)

        # Mismatched email (even User.email or typo variant) -> fails closed
        for bad_dest in [self.superadmin.email, 'woleolajide@icloud.com', 'other@example.com']:
            self.app.config['SUPERADMIN_2FA_EMAIL'] = bad_dest
            with patch('app.services.EmailService.send_email', side_effect=fake_send):
                r_bad = self.client.post('/admin/login', data={'email': self.superadmin.email, 'password': 'SuperStrongPass2026!'})
            self.assertEqual(r_bad.status_code, 200)
            self.assertEqual(len(captured), 0)
            with self.client.session_transaction() as sess:
                self.assertNotIn('2fa_pending_user_id', sess)
                self.assertNotIn('_user_id', sess)

        # Approved email -> sent ONLY to wolajide@icloud.com, NEVER User.email
        self.app.config['SUPERADMIN_2FA_EMAIL'] = APPROVED_EMAIL
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            r_ok = self.client.post('/admin/login', data={'email': self.superadmin.email, 'password': 'SuperStrongPass2026!'}, follow_redirects=False)
        self.assertEqual(r_ok.status_code, 302)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]['recipient'], APPROVED_EMAIL)
        self.assertNotEqual(captured[0]['recipient'], self.superadmin.email)
        self.assertTrue(captured[0]['redact_log_body'])

    def test_03_delivery_failure_invalidates_otp_and_blocks_progression(self):
        with patch('app.services.EmailService.send_email', return_value=(False, 'SMTP rejected')):
            r = self.client.post('/admin/login', data={'email': self.superadmin.email, 'password': 'SuperStrongPass2026!'}, follow_redirects=False)
        self.assertEqual(r.status_code, 200)
        body = r.get_data(as_text=True)
        self.assertNotIn('code has been sent', body.lower())
        with self.client.session_transaction() as sess:
            self.assertNotIn('2fa_pending_user_id', sess)
            self.assertNotIn('_user_id', sess)

        otp_row = SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).first()
        self.assertIsNotNone(otp_row)
        self.assertTrue(otp_row.used, 'Failed dispatch must immediately invalidate OTP')
        self.assertIsNotNone(AuditLog.query.filter_by(action='SUPERADMIN_EMAIL_OTP_FAILED', user_id=self.superadmin.user_id).first())

    def test_04_email_otp_expiry_reuse_attempts_nonce_and_rate_limits(self):
        captured, fake_send = self._capture_email_send()
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            otp_rec, ok, _ = Superadmin2FAService.generate_otp(self.superadmin.user_id, client_ip='203.0.113.10', session_nonce='nonce-A')
        self.assertTrue(ok)
        code_a = captured[-1]['otp']

        # Session nonce mismatch rejected
        v_bad_nonce, _ = Superadmin2FAService.verify_otp(self.superadmin.user_id, code_a, session_nonce='nonce-WRONG')
        self.assertFalse(v_bad_nonce)

        # Resend cooldown (<60s) blocked server-side
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            _, ok_cd, msg_cd = Superadmin2FAService.generate_otp(self.superadmin.user_id, client_ip='203.0.113.10', session_nonce='nonce-B')
        self.assertFalse(ok_cd)
        self.assertIn('wait', msg_cd.lower())

        # Expired OTP rejected
        otp_rec.expires_at = datetime.utcnow() - timedelta(seconds=1)
        otp_rec.created_at = datetime.utcnow() - timedelta(minutes=2)
        db.session.commit()
        v_exp, _ = Superadmin2FAService.verify_otp(self.superadmin.user_id, code_a, session_nonce='nonce-A')
        self.assertFalse(v_exp)

        # Fresh OTP: 5 incorrect attempts invalidates OTP
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            otp2, ok2, _ = Superadmin2FAService.generate_otp(self.superadmin.user_id, client_ip='203.0.113.10', session_nonce='nonce-C')
        self.assertTrue(ok2)
        code_c = captured[-1]['otp']
        wrong_code = '000000' if code_c != '000000' else '999999'
        for _ in range(5):
            ok_try, _ = Superadmin2FAService.verify_otp(self.superadmin.user_id, wrong_code, session_nonce='nonce-C')
            self.assertFalse(ok_try)
        db.session.refresh(otp2)
        self.assertTrue(otp2.used)
        # Even correct code fails after invalidation
        ok_after, _ = Superadmin2FAService.verify_otp(self.superadmin.user_id, code_c, session_nonce='nonce-C')
        self.assertFalse(ok_after)

        # Valid OTP cannot be reused
        otp2.created_at = datetime.utcnow() - timedelta(minutes=2)
        db.session.commit()
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            otp3, ok3, _ = Superadmin2FAService.generate_otp(self.superadmin.user_id, client_ip='203.0.113.10', session_nonce='nonce-D')
        self.assertTrue(ok3)
        code_d = captured[-1]['otp']
        ok_first, _ = Superadmin2FAService.verify_otp(self.superadmin.user_id, code_d, session_nonce='nonce-D')
        self.assertTrue(ok_first)
        ok_reuse, _ = Superadmin2FAService.verify_otp(self.superadmin.user_id, code_d, session_nonce='nonce-D')
        self.assertFalse(ok_reuse)

        # Account 15-minute dispatch limit (5 max)
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        now = datetime.utcnow()
        for i in range(5):
            db.session.add(SuperadminOTP(
                user_id=self.superadmin.user_id,
                session_nonce=f'n-{i}',
                otp_hash='h',
                ip_address='203.0.113.11',
                expires_at=now + timedelta(minutes=5),
                attempts=0,
                used=True,
                created_at=now - timedelta(minutes=2 + i),
            ))
        db.session.commit()
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            _, ok_acct_lim, _ = Superadmin2FAService.generate_otp(self.superadmin.user_id, client_ip='203.0.113.12', session_nonce='n-6')
        self.assertFalse(ok_acct_lim)

        # IP 15-minute dispatch limit (10 max across accounts)
        for i in range(10):
            db.session.add(SuperadminOTP(
                user_id=self.superadmin.user_id,
                session_nonce=f'ip-{i}',
                otp_hash='h',
                ip_address='198.51.100.77',
                expires_at=now + timedelta(minutes=5),
                attempts=0,
                used=True,
                created_at=now - timedelta(minutes=2),
            ))
        db.session.commit()
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            _, ok_ip_lim, _ = Superadmin2FAService.generate_otp(self.second_superadmin.user_id, client_ip='198.51.100.77', session_nonce='ip-11')
        self.assertFalse(ok_ip_lim)

    # ------------------------------------------------------------------
    # 2. GOOGLE AUTHENTICATOR TOTP, ENROLMENT, REPLAY & LOCKOUT TESTS
    # ------------------------------------------------------------------
    def test_05_enrolment_mandatory_for_all_superadmins_and_incomplete_enrol_blocks_access(self):
        # Cannot confirm enrolment with invalid TOTP -> stays unenrolled, no dashboard access
        r2, _ = self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')
        self.assertIn('/admin/superadmin/totp/enrol', r2.headers['Location'])
        r_page = self.client.get('/admin/superadmin/totp/enrol')
        self.assertEqual(r_page.status_code, 200)

        r_bad_confirm = self.client.post('/admin/superadmin/totp/enrol/confirm', data={'totp_code': '000000'}, follow_redirects=False)
        self.assertEqual(r_bad_confirm.status_code, 302)
        self.assertIn('/admin/superadmin/totp/enrol', r_bad_confirm.headers['Location'])
        self.assertFalse(SuperadminTOTPService.is_enrolled(self.superadmin.user_id))

        # Direct dashboard access MUST be blocked
        r_dash = self.client.get('/superadmin/', follow_redirects=False)
        self.assertEqual(r_dash.status_code, 302)
        self.assertIn('/auth/login', r_dash.headers['Location'])

        # Pending enrolment expires after 10 minutes
        cred = SuperadminTOTPCredential.query.filter_by(user_id=self.superadmin.user_id).first()
        cred.pending_secret_created_at = datetime.utcnow() - timedelta(minutes=11)
        db.session.commit()
        ok_exp, msg_exp, _ = SuperadminTOTPService.confirm_enrolment(self.superadmin.user_id, '123456')
        self.assertFalse(ok_exp)
        self.assertIn('expired', msg_exp.lower())

        # Clear earlier OTP cooldown from subtest above before full enrolment flow
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()

        # Complete full enrolment for primary Super Admin
        secret1, codes1, _ = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')
        self.assertTrue(SuperadminTOTPService.is_enrolled(self.superadmin.user_id))
        self.assertEqual(self.client.get('/superadmin/').status_code, 200)

        # Secondary Super Admin MUST ALSO enrol independently (mandatory for EVERY Super Admin)
        self.client.get('/auth/logout')
        secret2, codes2, _ = self._enrol_superadmin_full_flow(self.second_superadmin, 'SecondSuperPass2026!')
        self.assertNotEqual(secret1, secret2)
        self.assertEqual(len(codes2), 8)
        self.assertTrue(SuperadminTOTPService.is_enrolled(self.second_superadmin.user_id))

    def test_06_totp_verification_window_replay_lockout_and_encryption_fail_closed(self):
        secret, _, _ = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')
        totp = pyotp.TOTP(secret, digits=6, interval=30)

        # Set a deterministic future time window strictly past enrolment counter
        base_ts = int(time.time()) + 300
        # ±30s accepted (valid_window=1)
        prev_code = totp.at(base_ts - 30)
        ok_prev, _ = SuperadminTOTPService.verify_totp(self.superadmin.user_id, prev_code, consume_challenge=False, for_time=base_ts)
        self.assertTrue(ok_prev)

        # Immediate replay of exact same code MUST be rejected
        ok_replay, msg_replay = SuperadminTOTPService.verify_totp(self.superadmin.user_id, prev_code, consume_challenge=False, for_time=base_ts)
        self.assertFalse(ok_replay)
        self.assertIn('already been used', msg_replay.lower())

        # Next 30s counter accepted
        cur_code = totp.at(base_ts)
        ok_cur, _ = SuperadminTOTPService.verify_totp(self.superadmin.user_id, cur_code, consume_challenge=False, for_time=base_ts)
        self.assertTrue(ok_cur)

        # Simulated concurrent replay (same counter submitted a second time) rejected
        ok_conc, _ = SuperadminTOTPService.verify_totp(self.superadmin.user_id, cur_code, consume_challenge=False, for_time=base_ts)
        self.assertFalse(ok_conc)

        # Expired window (±90s) rejected
        old_code = totp.at(base_ts - 90)
        ok_old, _ = SuperadminTOTPService.verify_totp(self.superadmin.user_id, old_code, consume_challenge=False, for_time=base_ts + 90)
        self.assertFalse(ok_old)

        # Missing or invalid encryption key fails closed
        self.app.config['SUPERADMIN_TOTP_ENCRYPTION_KEY'] = ''
        ok_nokey, _ = SuperadminTOTPService.verify_totp(self.superadmin.user_id, totp.at(base_ts + 120), consume_challenge=False, for_time=base_ts + 120)
        self.assertFalse(ok_nokey)
        self.app.config['SUPERADMIN_TOTP_ENCRYPTION_KEY'] = 'not-a-valid-fernet-key'
        ok_badkey, _ = SuperadminTOTPService.verify_totp(self.superadmin.user_id, totp.at(base_ts + 120), consume_challenge=False, for_time=base_ts + 120)
        self.assertFalse(ok_badkey)
        self.app.config['SUPERADMIN_TOTP_ENCRYPTION_KEY'] = self.test_fernet_key

        # 5 consecutive failures trigger 15-minute lockout
        cred = SuperadminTOTPCredential.query.filter_by(user_id=self.superadmin.user_id).first()
        cred.failed_attempts = 0
        cred.locked_until = None
        db.session.commit()
        for _ in range(5):
            ok_fail, _ = SuperadminTOTPService.verify_totp(self.superadmin.user_id, '000001', consume_challenge=False, for_time=base_ts + 150)
            self.assertFalse(ok_fail)
        db.session.refresh(cred)
        self.assertIsNotNone(cred.locked_until)
        self.assertGreater(cred.locked_until, datetime.utcnow() + timedelta(minutes=10))

        # Even a valid future TOTP is blocked while locked out
        ok_locked, msg_locked = SuperadminTOTPService.verify_totp(self.superadmin.user_id, totp.at(base_ts + 180), consume_challenge=False, for_time=base_ts + 180)
        self.assertFalse(ok_locked)
        self.assertIn('locked', msg_locked.lower())

    # ------------------------------------------------------------------
    # 3. RECOVERY CODES, BOUNDARIES, REPLACEMENT & AUDIT SANITIZATION
    # ------------------------------------------------------------------
    def test_07_recovery_codes_single_use_and_stage_bypass_blocked(self):
        secret, recovery_codes, email_otp = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')

        # Verify DB stores ONLY salted scrypt hashes, NEVER plaintext codes
        rows = SuperadminRecoveryCode.query.filter_by(user_id=self.superadmin.user_id).all()
        self.assertEqual(len(rows), 8)
        for row in rows:
            self.assertTrue(row.code_hash.startswith('scrypt:'))
            for plain in recovery_codes:
                self.assertNotIn(plain.replace('-', ''), row.code_hash)

        # Log out and attempt direct bypass of Stage 3 / dashboard
        self.client.get('/auth/logout')
        self.assertEqual(self.client.get('/superadmin/', follow_redirects=False).status_code, 302)
        self.assertEqual(self.client.get('/admin/superadmin/totp/verify', follow_redirects=False).status_code, 302)
        self.assertEqual(self.client.post('/admin/superadmin/totp/recovery', data={'recovery_code': recovery_codes[0]}, follow_redirects=False).status_code, 302)

        # Forged session stage without valid server-side DB challenge MUST fail closed
        with self.client.session_transaction() as sess:
            sess['2fa_pending_user_id'] = self.superadmin.user_id
            sess['2fa_pending_time'] = datetime.utcnow().timestamp()
            sess['2fa_pending_stage'] = 'totp_verify'
            sess['2fa_totp_challenge'] = 'forged-challenge-value'
        r_forged = self.client.post('/admin/superadmin/totp/recovery', data={'recovery_code': recovery_codes[0]}, follow_redirects=False)
        self.assertEqual(r_forged.status_code, 302)
        self.assertIn('/admin/login', r_forged.headers['Location'])

        # Legitimate Password + Email OTP -> Recovery code succeeds ONCE
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()
        r2, _ = self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')
        self.assertIn('/admin/superadmin/totp/verify', r2.headers['Location'])

        r_rec = self.client.post('/admin/superadmin/totp/recovery', data={'recovery_code': recovery_codes[0]}, follow_redirects=False)
        self.assertEqual(r_rec.status_code, 302)
        self.assertIn('/superadmin/', r_rec.headers['Location'])
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get('_user_id'), str(self.superadmin.user_id))

        # Reusing the same recovery code MUST fail
        self.client.get('/auth/logout')
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()
        self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')
        r_rec_reuse = self.client.post('/admin/superadmin/totp/recovery', data={'recovery_code': recovery_codes[0]}, follow_redirects=False)
        self.assertEqual(r_rec_reuse.status_code, 302)
        self.assertIn('/admin/superadmin/totp/recovery', r_rec_reuse.headers['Location'])
        with self.client.session_transaction() as sess:
            self.assertNotIn('_user_id', sess)

        # Audit log sanitization: NO secrets, OTPs, TOTP secrets, recovery codes, or encryption keys
        all_audit_text = ' '.join((a.description or '') for a in AuditLog.query.all())
        all_sa_text = ' '.join((a.reason or '') for a in SuperAdminActionLog.query.all())
        combined = all_audit_text + ' ' + all_sa_text
        self.assertNotIn(secret, combined)
        self.assertNotIn(self.test_fernet_key, combined)
        self.assertNotIn(email_otp, combined)
        self.assertNotIn('otpauth://', combined)
        self.assertNotIn('SuperStrongPass2026!', combined)
        for rc in recovery_codes:
            self.assertNotIn(rc, combined)
            self.assertNotIn(rc.replace('-', ''), combined)
        self.assertIsNotNone(AuditLog.query.filter_by(action='SUPERADMIN_TOTP_ENROL_OK').first())
        self.assertIsNotNone(AuditLog.query.filter_by(action='SUPERADMIN_RECOVERY_CODE_USED').first())
        self.assertIsNotNone(SuperAdminActionLog.query.filter_by(action_type='SUPERADMIN_RECOVERY_CODE_USED').first())

    def test_08_authenticated_recovery_regeneration_and_authenticator_replacement(self):
        old_secret, old_codes, _ = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')

        # Regenerate recovery codes requires fresh password + fresh email OTP + current TOTP/recovery
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()
        captured, fake_send = self._capture_email_send()
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            r_req = self.client.post('/superadmin/security/mfa/request-otp', data={'current_password': 'SuperStrongPass2026!'}, follow_redirects=False)
        self.assertEqual(r_req.status_code, 302)
        self.assertEqual(captured[-1]['recipient'], APPROVED_EMAIL)

        r_regen = self.client.post(
            '/superadmin/security/mfa/recovery-codes/regenerate',
            data={
                'current_password': 'SuperStrongPass2026!',
                'email_otp': captured[-1]['otp'],
                'current_recovery_code': old_codes[1],
            },
            follow_redirects=False,
        )
        self.assertEqual(r_regen.status_code, 200)
        new_codes = re.findall(r'\b[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}\b', r_regen.get_data(as_text=True))
        self.assertEqual(len(new_codes), 8)

        # Old unused recovery codes MUST now be invalidated
        ok_old_rc, _ = SuperadminTOTPService.verify_recovery_code(self.superadmin.user_id, old_codes[2], consume_challenge=False)
        self.assertFalse(ok_old_rc)

        # Authenticator replacement flow
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            self.client.post('/superadmin/security/mfa/request-otp', data={'current_password': 'SuperStrongPass2026!'})

        r_rep_start = self.client.post(
            '/superadmin/security/mfa/replace/start',
            data={
                'current_password': 'SuperStrongPass2026!',
                'email_otp': captured[-1]['otp'],
                'current_recovery_code': new_codes[0],
            },
        )
        self.assertEqual(r_rep_start.status_code, 200)
        m_new = re.search(r'<code[^>]*>([A-Z2-7]{32})</code>', r_rep_start.get_data(as_text=True))
        self.assertIsNotNone(m_new)
        new_secret = m_new.group(1)
        self.assertNotEqual(new_secret, old_secret)

        r_rep_confirm = self.client.post(
            '/superadmin/security/mfa/replace/confirm',
            data={'new_totp_code': pyotp.TOTP(new_secret).now()},
        )
        self.assertEqual(r_rep_confirm.status_code, 200)
        self.assertIsNotNone(AuditLog.query.filter_by(action='SUPERADMIN_TOTP_REPLACED').first())
        self.assertIsNotNone(SuperAdminActionLog.query.filter_by(action_type='SUPERADMIN_TOTP_REPLACED').first())

    # ------------------------------------------------------------------
    # 4. ISOLATED ADDITIVE MIGRATION TEST (NO ACTIVE DB TOUCHED)
    # ------------------------------------------------------------------
    def test_09_isolated_migration_upgrade_and_nondestructive_downgrade(self):
        import importlib.util
        from alembic.migration import MigrationContext
        from alembic.operations import Operations

        mig_path = os.path.abspath(os.path.join(
            os.path.dirname(__file__),
            '../../migrations/versions/d4e5f6a7b8c9_add_superadmin_totp_mfa.py',
        ))
        spec = importlib.util.spec_from_file_location('mig_totp_mfa', mig_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as tmpdir:
            iso_db = os.path.join(tmpdir, 'isolated_mig.db')
            eng = create_engine(f'sqlite:///{iso_db}')
            with eng.begin() as conn:
                conn.execute(text('CREATE TABLE users (user_id INTEGER PRIMARY KEY)'))
                conn.execute(text(
                    'CREATE TABLE superadmin_otps ('
                    'otp_id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, '
                    'otp_hash VARCHAR(255) NOT NULL, expires_at DATETIME NOT NULL, '
                    'attempts INTEGER NOT NULL, used BOOLEAN NOT NULL, created_at DATETIME NOT NULL)'
                ))
                mc = MigrationContext.configure(conn)
                with Operations.context(mc):
                    mod.upgrade()
                    # Re-running upgrade must be idempotent
                    mod.upgrade()

                insp = inspect(conn)
                self.assertTrue(insp.has_table('superadmin_totp_credentials'))
                self.assertTrue(insp.has_table('superadmin_recovery_codes'))
                otp_cols = {c['name'] for c in insp.get_columns('superadmin_otps')}
                self.assertIn('session_nonce', otp_cols)
                self.assertIn('ip_address', otp_cols)

                # Non-destructive downgrade must preserve authenticator tables
                with Operations.context(mc):
                    mod.downgrade()
                insp_after = inspect(conn)
                self.assertTrue(insp_after.has_table('superadmin_totp_credentials'))
                self.assertTrue(insp_after.has_table('superadmin_recovery_codes'))

                # MEDIUM-03: verify single unique index on user_id (no duplicate UniqueConstraint)
                uqs = insp_after.get_unique_constraints('superadmin_totp_credentials')
                self.assertEqual(len(uqs), 0)
                idxs = [i for i in insp_after.get_indexes('superadmin_totp_credentials') if i['name'] == 'ix_superadmin_totp_credentials_user_id']
                self.assertEqual(len(idxs), 1)
                self.assertTrue(idxs[0]['unique'])

            eng.dispose()

            # MEDIUM-03: partial schema must raise RuntimeError rather than silently succeeding
            partial_db = os.path.join(tmpdir, 'partial_mig.db')
            eng2 = create_engine(f'sqlite:///{partial_db}')
            with eng2.begin() as conn2:
                conn2.execute(text('CREATE TABLE users (user_id INTEGER PRIMARY KEY)'))
                conn2.execute(text('CREATE TABLE superadmin_totp_credentials (credential_id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL)'))
                mc2 = MigrationContext.configure(conn2)
                with Operations.context(mc2):
                    with self.assertRaises(RuntimeError):
                        mod.upgrade()
            eng2.dispose()

    # ------------------------------------------------------------------
    # 5. PHASE 3 HARDENING TESTS (CSRF, ROUTE-LEVEL, LOCKOUT, FIXATION,
    #    ATOMIC CHALLENGE, AUDIT FAIL-CLOSED, REAUTH, RBAC & LOW-01/HIGH-03)
    # ------------------------------------------------------------------
    def test_10_csrf_enforcement_on_all_mfa_and_management_endpoints(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            csrf_client = self.app.test_client()
            ajax_headers = {'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json'}

            # Unauthenticated / pending MFA POST routes without CSRF token must return 400 (AJAX)
            for path, payload in [
                ('/admin/superadmin/2fa/verify', {'otp_code': '123456'}),
                ('/admin/superadmin/totp/enrol/confirm', {'totp_code': '123456'}),
                ('/admin/superadmin/totp/verify', {'totp_code': '123456'}),
                ('/admin/superadmin/totp/recovery', {'recovery_code': 'AAAA-BBBB-CCCC'}),
                ('/superadmin/security/mfa/request-otp', {'current_password': 'SuperStrongPass2026!'}),
                ('/superadmin/security/mfa/replace/start', {'current_password': 'x', 'email_otp': '123456', 'current_totp': '123456'}),
                ('/superadmin/security/mfa/replace/confirm', {'new_totp_code': '123456'}),
                ('/superadmin/security/mfa/recovery-codes/regenerate', {'current_password': 'x', 'email_otp': '123456', 'current_totp': '123456'}),
            ]:
                resp = csrf_client.post(path, data=payload, headers=ajax_headers, follow_redirects=False)
                self.assertEqual(resp.status_code, 400, f'Expected CSRF 400 on {path}, got {resp.status_code}')
                self.assertIn('csrf', resp.get_data(as_text=True).lower())
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False

    def test_11_route_level_totp_verify_establishes_session_and_rejects_replay(self):
        secret, _, _ = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')
        self.client.get('/auth/logout')
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()

        # Advance through Stage 1 & Stage 2 to /admin/superadmin/totp/verify
        r2, _ = self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')
        self.assertIn('/admin/superadmin/totp/verify', r2.headers['Location'])
        with self.client.session_transaction() as sess:
            self.assertNotIn('_user_id', sess)

        # Step back last_accepted_counter by 1 so the real current 30s TOTP code is fresh
        # (avoids patching global time.time which shifts Flask's itsdangerous cookie timestamp)
        cred = SuperadminTOTPCredential.query.filter_by(user_id=self.superadmin.user_id).first()
        cred.last_accepted_counter = int(cred.last_accepted_counter) - 1
        db.session.commit()

        code = pyotp.TOTP(secret, digits=6, interval=30).now()
        r_ok = self.client.post('/admin/superadmin/totp/verify', data={'totp_code': code}, follow_redirects=False)
        self.assertEqual(r_ok.status_code, 302)
        self.assertIn('/superadmin/', r_ok.headers['Location'])
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get('_user_id'), str(self.superadmin.user_id))

        # Log out, re-complete Stage 1+2, and attempt to replay the exact same TOTP code via route
        self.client.get('/auth/logout')
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()
        self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')

        r_replay = self.client.post('/admin/superadmin/totp/verify', data={'totp_code': code}, follow_redirects=False)
        self.assertEqual(r_replay.status_code, 302)
        self.assertIn('/admin/superadmin/totp/verify', r_replay.headers['Location'])
        with self.client.session_transaction() as sess:
            self.assertNotIn('_user_id', sess)

    def test_12_expired_server_side_mfa_challenge_rejected(self):
        secret, _, _ = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')
        self.client.get('/auth/logout')
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()

        self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')
        with self.client.session_transaction() as sess:
            raw_chal = sess.get('2fa_totp_challenge')
        self.assertIsNotNone(raw_chal)

        # Force server-side DB challenge expiry
        cred = SuperadminTOTPCredential.query.filter_by(user_id=self.superadmin.user_id).first()
        cred.mfa_challenge_expires_at = datetime.utcnow() - timedelta(seconds=1)
        db.session.commit()

        fixed_ts = int(time.time()) + 180
        code = pyotp.TOTP(secret, digits=6, interval=30).at(fixed_ts)

        # Atomic service check rejects expired challenge
        ok_svc, _ = SuperadminTOTPService.verify_totp(
            self.superadmin.user_id,
            code,
            for_time=fixed_ts,
            raw_challenge=raw_chal,
            challenge_purpose='login',
            require_challenge=True,
        )
        self.assertFalse(ok_svc)

        # Route rejects expired challenge and clears pending session
        with patch('time.time', return_value=fixed_ts):
            r_exp = self.client.post('/admin/superadmin/totp/verify', data={'totp_code': code}, follow_redirects=False)
        self.assertEqual(r_exp.status_code, 302)
        self.assertIn('/admin/login', r_exp.headers['Location'])
        with self.client.session_transaction() as sess:
            self.assertNotIn('_user_id', sess)
            self.assertNotIn('2fa_totp_challenge', sess)

    def test_13_recovery_code_five_failures_trigger_lockout(self):
        _, recovery_codes, _ = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')
        cred = SuperadminTOTPCredential.query.filter_by(user_id=self.superadmin.user_id).first()
        cred.failed_attempts = 0
        cred.locked_until = None
        db.session.commit()

        for _ in range(5):
            ok_bad, _ = SuperadminTOTPService.verify_recovery_code(
                self.superadmin.user_id,
                'ZZZZ-YYYY-XXXX',
                consume_challenge=False,
            )
            self.assertFalse(ok_bad)

        db.session.refresh(cred)
        self.assertIsNotNone(cred.locked_until)
        self.assertGreater(cred.locked_until, datetime.utcnow() + timedelta(minutes=10))

        # Valid unused recovery code MUST be blocked while lockout is active
        ok_valid_while_locked, msg_locked = SuperadminTOTPService.verify_recovery_code(
            self.superadmin.user_id,
            recovery_codes[0],
            consume_challenge=False,
        )
        self.assertFalse(ok_valid_while_locked)
        self.assertIn('locked', msg_locked.lower())

    def test_14_unauthenticated_and_ordinary_admin_denied_on_mfa_management_and_delete_guard(self):
        # Unauthenticated denied on all /superadmin/security/mfa* routes
        for method, path in [
            ('GET', '/superadmin/security/mfa'),
            ('POST', '/superadmin/security/mfa/request-otp'),
            ('POST', '/superadmin/security/mfa/replace/start'),
            ('POST', '/superadmin/security/mfa/replace/confirm'),
            ('POST', '/superadmin/security/mfa/recovery-codes/regenerate'),
        ]:
            resp = self.client.open(path, method=method, follow_redirects=False)
            self.assertEqual(resp.status_code, 302, f'Expected unauth redirect on {method} {path}')
            self.assertIn('/auth/login', resp.headers['Location'])

        # Ordinary active Admin denied on /superadmin/security/mfa*
        ord_admin = User(
            full_name='Ordinary Admin',
            email='ord.admin@theheight.test',
            phone='+2348000000055',
            role_id=self.r_admin.role_id,
            status='active',
        )
        ord_admin.set_password('AdminPass2026!')
        db.session.add(ord_admin)
        db.session.flush()
        db.session.add(Admin(user_id=ord_admin.user_id, is_active=True))
        db.session.commit()

        r_adm_login = self.client.post('/admin/login', data={'email': ord_admin.email, 'password': 'AdminPass2026!'}, follow_redirects=False)
        self.assertEqual(r_adm_login.status_code, 302)
        self.assertTrue(r_adm_login.headers['Location'].endswith('/admin/'))

        for method, path in [
            ('GET', '/superadmin/security/mfa'),
            ('POST', '/superadmin/security/mfa/request-otp'),
            ('POST', '/superadmin/security/mfa/replace/start'),
            ('POST', '/superadmin/security/mfa/replace/confirm'),
            ('POST', '/superadmin/security/mfa/recovery-codes/regenerate'),
        ]:
            resp = self.client.open(path, method=method, headers={'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json'})
            self.assertEqual(resp.status_code, 403, f'Expected 403 for ordinary Admin on {method} {path}')

        # MEDIUM-04: deleting an ordinary Admin who has a SuperadminTOTPCredential row returns controlled 409
        db.session.add(SuperadminTOTPCredential(user_id=ord_admin.user_id, is_enrolled=False, failed_attempts=0))
        db.session.commit()
        self.client.get('/auth/logout')
        self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')

        r_del = self.client.post(
            f'/superadmin/admins/{ord_admin.user_id}/delete',
            headers={'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json'},
        )
        self.assertEqual(r_del.status_code, 409)
        self.assertIsNotNone(User.query.get(ord_admin.user_id))

    def test_15_audit_persistence_failure_fails_closed_and_logs_critical(self):
        # 1. Enrolment confirmation fails closed when durable audit returns False
        SuperadminTOTPService.start_enrolment(self.superadmin.user_id, self.superadmin.email)
        cred = SuperadminTOTPCredential.query.filter_by(user_id=self.superadmin.user_id).first()
        secret = SuperadminTOTPService.decrypt_secret(cred.pending_encrypted_secret)
        code = pyotp.TOTP(secret).now()
        with patch('app.services.AuditService.record_durable_audit_event', return_value=False):
            with self.assertLogs(self.app.logger.name, level='CRITICAL') as cm:
                ok_enrol, msg_enrol, codes = SuperadminTOTPService.confirm_enrolment(self.superadmin.user_id, code)
        self.assertFalse(ok_enrol)
        self.assertIsNone(codes)
        self.assertIn('audit', msg_enrol.lower())
        self.assertTrue(any('CRITICAL' in line or 'SUPERADMIN_TOTP_ENROL_OK' in line for line in cm.output))

        # 2. Recovery code usage fails closed when SuperAdminActionLog returns False
        rc_rows = SuperadminRecoveryCode.query.filter_by(user_id=self.superadmin.user_id, used=False).all()
        self.assertEqual(len(rc_rows), 8)
        ok_regen, _, fresh_codes = SuperadminTOTPService.regenerate_recovery_codes(self.superadmin.user_id)
        self.assertTrue(ok_regen)

        with patch('app.services.AuditService.record_superadmin_action_log', return_value=False):
            with self.assertLogs(self.app.logger.name, level='CRITICAL') as cm_rc:
                ok_rc, msg_rc = SuperadminTOTPService.verify_recovery_code(
                    self.superadmin.user_id,
                    fresh_codes[0],
                    consume_challenge=False,
                )
        self.assertFalse(ok_rc)
        self.assertIn('audit', msg_rc.lower())
        self.assertTrue(any('SUPERADMIN_RECOVERY_CODE_USED' in line for line in cm_rc.output))

        # 3. Recovery code regeneration fails closed when durable audit returns False
        with patch('app.services.AuditService.record_durable_audit_event', return_value=False):
            with self.assertLogs(self.app.logger.name, level='CRITICAL') as cm_reg:
                ok_reg_fail, _, reg_codes = SuperadminTOTPService.regenerate_recovery_codes(self.superadmin.user_id)
        self.assertFalse(ok_reg_fail)
        self.assertIsNone(reg_codes)
        self.assertTrue(any('SUPERADMIN_RECOVERY_REGENERATED' in line for line in cm_reg.output))

    def test_16_empty_totp_and_recovery_input_does_not_consume_fresh_email_otp(self):
        _, recovery_codes, _ = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()

        captured, fake_send = self._capture_email_send()
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            r_req = self.client.post('/superadmin/security/mfa/request-otp', data={'current_password': 'SuperStrongPass2026!'}, follow_redirects=False)
        self.assertEqual(r_req.status_code, 302)
        fresh_otp = captured[-1]['otp']

        # Submit empty current_totp AND empty current_recovery_code
        r_empty = self.client.post(
            '/superadmin/security/mfa/recovery-codes/regenerate',
            data={
                'current_password': 'SuperStrongPass2026!',
                'email_otp': fresh_otp,
                'current_totp': '',
                'current_recovery_code': '',
            },
            follow_redirects=False,
        )
        self.assertEqual(r_empty.status_code, 302)

        # Fresh Email OTP and sa_mfa_mgmt_nonce MUST remain intact and unused!
        otp_row = SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).order_by(SuperadminOTP.otp_id.desc()).first()
        self.assertFalse(otp_row.used, 'Empty TOTP/recovery input must not consume the fresh email OTP')
        with self.client.session_transaction() as sess:
            self.assertIsNotNone(sess.get('sa_mfa_mgmt_nonce'))

        # Subsequent valid submission using the SAME fresh Email OTP succeeds immediately
        r_ok = self.client.post(
            '/superadmin/security/mfa/recovery-codes/regenerate',
            data={
                'current_password': 'SuperStrongPass2026!',
                'email_otp': fresh_otp,
                'current_recovery_code': recovery_codes[0],
            },
            follow_redirects=False,
        )
        self.assertEqual(r_ok.status_code, 200)

    def test_17_session_fixation_purges_pre_auth_values_on_all_three_stage3_paths(self):
        # Path 1: TOTP enrolment confirmation
        r2, _ = self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')
        self.assertIn('/admin/superadmin/totp/enrol', r2.headers['Location'])
        r_enrol = self.client.get('/admin/superadmin/totp/enrol')
        secret = re.search(r'<code[^>]*>([A-Z2-7]{32})</code>', r_enrol.get_data(as_text=True)).group(1)

        with self.client.session_transaction() as sess:
            sess['pre_auth_sentinel'] = 'attacker-planted'
            sess['sa_mfa_mgmt_nonce'] = 'stale-nonce'
            sess['sa_mfa_replace_challenge'] = 'stale-chal'

        r_c = self.client.post('/admin/superadmin/totp/enrol/confirm', data={'totp_code': pyotp.TOTP(secret).now()})
        self.assertEqual(r_c.status_code, 200)
        recovery_codes = re.findall(r'\b[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}\b', r_c.get_data(as_text=True))
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get('_user_id'), str(self.superadmin.user_id))
            self.assertNotIn('pre_auth_sentinel', sess)
            self.assertNotIn('sa_mfa_mgmt_nonce', sess)
            self.assertNotIn('sa_mfa_replace_challenge', sess)

        # Path 2: TOTP verification
        self.client.get('/auth/logout')
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()
        self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')
        with self.client.session_transaction() as sess:
            sess['pre_auth_sentinel'] = 'attacker-planted-2'
            sess['sa_mfa_mgmt_nonce'] = 'stale-nonce-2'

        # Step back last_accepted_counter by 1 so the real current 30s TOTP code is fresh
        cred = SuperadminTOTPCredential.query.filter_by(user_id=self.superadmin.user_id).first()
        cred.last_accepted_counter = int(cred.last_accepted_counter) - 1
        db.session.commit()

        r_v = self.client.post('/admin/superadmin/totp/verify', data={'totp_code': pyotp.TOTP(secret).now()}, follow_redirects=False)
        self.assertEqual(r_v.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get('_user_id'), str(self.superadmin.user_id))
            self.assertNotIn('pre_auth_sentinel', sess)
            self.assertNotIn('sa_mfa_mgmt_nonce', sess)

        # Path 3: Recovery-code verification
        self.client.get('/auth/logout')
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()
        self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')
        with self.client.session_transaction() as sess:
            sess['pre_auth_sentinel'] = 'attacker-planted-3'
            sess['sa_mfa_replace_challenge'] = 'stale-chal-3'

        r_r = self.client.post('/admin/superadmin/totp/recovery', data={'recovery_code': recovery_codes[0]}, follow_redirects=False)
        self.assertEqual(r_r.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get('_user_id'), str(self.superadmin.user_id))
            self.assertNotIn('pre_auth_sentinel', sess)
            self.assertNotIn('sa_mfa_replace_challenge', sess)

    def test_18_atomic_challenge_single_consumption_and_high03_low01_guards(self):
        from config import _parse_totp_valid_window

        # HIGH-02: Once a Stage 2 challenge is consumed by TOTP, the exact same challenge
        # CANNOT also be redeemed via recovery code (or vice versa)
        secret, recovery_codes, _ = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')
        raw_chal = SuperadminTOTPService.issue_mfa_challenge(self.superadmin.user_id, purpose='login')
        self.assertIsNotNone(raw_chal)

        fixed_ts = int(time.time()) + 300
        ok1, _ = SuperadminTOTPService.verify_totp(
            self.superadmin.user_id,
            pyotp.TOTP(secret).at(fixed_ts),
            for_time=fixed_ts,
            consume_challenge=True,
            raw_challenge=raw_chal,
            challenge_purpose='login',
            require_challenge=True,
        )
        self.assertTrue(ok1)

        # Second attempt with the exact same challenge + a valid unused recovery code MUST fail
        ok2, msg2 = SuperadminTOTPService.verify_recovery_code(
            self.superadmin.user_id,
            recovery_codes[0],
            consume_challenge=True,
            raw_challenge=raw_chal,
            challenge_purpose='login',
            require_challenge=True,
        )
        self.assertFalse(ok2)
        self.assertIn('challenge', msg2.lower())

        # Wrong purpose ('replace' challenge submitted for 'login') MUST fail atomically
        rep_chal = SuperadminTOTPService.issue_mfa_challenge(self.superadmin.user_id, purpose='replace')
        ok_wrong_purpose, _ = SuperadminTOTPService.verify_totp(
            self.superadmin.user_id,
            pyotp.TOTP(secret).at(fixed_ts + 30),
            for_time=fixed_ts + 30,
            consume_challenge=True,
            raw_challenge=rep_chal,
            challenge_purpose='login',
            require_challenge=True,
        )
        self.assertFalse(ok_wrong_purpose)

        # LOW-01: Safe window parsing and strict 0..1 clamping (never wider than ±30s)
        self.assertEqual(_parse_totp_valid_window('invalid'), 1)
        self.assertEqual(_parse_totp_valid_window(''), 1)
        self.assertEqual(_parse_totp_valid_window('5'), 1)
        self.assertEqual(_parse_totp_valid_window('-3'), 0)
        self.assertEqual(_parse_totp_valid_window('0'), 0)
        self.app.config['SUPERADMIN_TOTP_VALID_WINDOW'] = '99'
        self.assertEqual(SuperadminTOTPService._valid_window(), 1)
        self.app.config['SUPERADMIN_TOTP_VALID_WINDOW'] = 'not-a-number'
        self.assertEqual(SuperadminTOTPService._valid_window(), 1)
        self.app.config['SUPERADMIN_TOTP_VALID_WINDOW'] = 1

        # HIGH-03: 127.0.0.1 is NOT exempted from IP rate limit when TESTING=False
        now = datetime.utcnow()
        for i in range(10):
            db.session.add(SuperadminOTP(
                user_id=self.superadmin.user_id,
                session_nonce=f'prod-ip-{i}',
                otp_hash='h',
                ip_address='127.0.0.1',
                expires_at=now + timedelta(minutes=5),
                attempts=0,
                used=True,
                created_at=now - timedelta(minutes=2),
            ))
        db.session.commit()
        self.app.config['TESTING'] = False
        try:
            ok_prod_ip, reason_code, _ = Superadmin2FAService.check_rate_limits(self.second_superadmin.user_id, client_ip='127.0.0.1')
            self.assertFalse(ok_prod_ip)
            self.assertEqual(reason_code, 'ip_rate_limit')
        finally:
            self.app.config['TESTING'] = True

    # ------------------------------------------------------------------
    # 4. PHASE 6C: FRONTEND DOUBLE-SUBMIT GUARD & COOLDOWN SESSION PRESERVATION
    # ------------------------------------------------------------------
    def test_19_frontend_double_submit_guard_and_pageshow_reset(self):
        import json
        import shutil
        import subprocess

        r_login = self.client.get('/admin/login')
        self.assertEqual(r_login.status_code, 200)
        html = r_login.get_data(as_text=True)

        # Extract the exact Global Loading & Double-Submission Prevention script from rendered base.html
        m_script = re.search(
            r'<!-- Global Loading & Double-Submission Prevention Script -->\s*<script>(.*?)</script>',
            html,
            re.S,
        )
        self.assertIsNotNone(m_script, 'Expected global double-submission guard script in rendered /admin/login')
        guard_script = m_script.group(1)
        self.assertIn('dataset.submitting', guard_script)
        self.assertIn('__theHeightSubmitGuardInitialized', guard_script)
        self.assertIn('pageshow', guard_script)

        node_bin = shutil.which('node')
        self.assertIsNotNone(node_bin, 'Node.js is required to execute the frontend double-submit guard test')

        harness_js = r"""
const vm = require('vm');
const scriptSrc = process.argv[1];

function makeClassList(initial) {
  const set = new Set(initial || []);
  return {
    add: (c) => set.add(c),
    remove: (c) => set.delete(c),
    contains: (c) => set.has(c),
  };
}

function makeEmitter() {
  const map = {};
  return {
    addEventListener(type, fn) {
      if (!map[type]) map[type] = [];
      map[type].push(fn);
    },
    dispatch(type, evt) {
      const e = Object.assign({
        type,
        defaultPrevented: false,
        stoppedImmediate: false,
        preventDefault() { this.defaultPrevented = true; },
        stopImmediatePropagation() { this.stoppedImmediate = true; },
      }, evt || {});
      for (const fn of (map[type] || [])) {
        fn(e);
        if (e.stoppedImmediate) break;
      }
      return e;
    },
    listenerCount(type) {
      return (map[type] || []).length;
    },
  };
}

function makeButton(opts) {
  return {
    type: opts.type || 'submit',
    name: opts.name || '',
    value: opts.value || '',
    disabled: Boolean(opts.disabled),
    dataset: {},
    style: { pointerEvents: '', opacity: '' },
  };
}

function makeForm(opts) {
  const em = makeEmitter();
  const attrs = Object.assign({ method: 'POST', action: '/admin/login', id: '', enctype: '' }, opts.attrs || {});
  const buttons = opts.buttons || [makeButton({ type: 'submit' })];
  const proxies = [];
  const form = {
    action: attrs.action,
    dataset: Object.assign({}, opts.dataset || {}),
    checkValidity: () => (opts.valid !== undefined ? opts.valid : true),
    getAttribute: (k) => (k in attrs ? attrs[k] : null),
    addEventListener: em.addEventListener,
    dispatch: em.dispatch,
    listenerCount: em.listenerCount,
    appendChild(el) {
      el.parentNode = form;
      proxies.push(el);
    },
    removeChild(el) {
      const idx = proxies.indexOf(el);
      if (idx >= 0) proxies.splice(idx, 1);
    },
    querySelectorAll(sel) {
      if (sel.indexOf('data-submit-guard-proxy') !== -1) return proxies.slice();
      return buttons;
    },
    _buttons: buttons,
    _proxies: proxies,
  };
  return form;
}

const overlay = { classList: makeClassList(['d-none']) };
const titleEl = { textContent: '' };
const subEl = { textContent: '' };

const loginForm = makeForm({
  attrs: { method: 'POST', action: '/admin/login' },
  buttons: [
    makeButton({ type: 'submit' }),
    makeButton({ type: 'submit', disabled: true }), // already disabled before submit
  ],
});
const getForm = makeForm({ attrs: { method: 'GET', action: '/apartments' } });
const invalidPostForm = makeForm({ attrs: { method: 'POST', action: '/admin/login' }, valid: false });
const namedActionForm = makeForm({
  attrs: { method: 'POST', action: '/admin/action' },
  buttons: [makeButton({ type: 'submit', name: 'decision', value: 'approve' })],
});

const allForms = [loginForm, getForm, invalidPostForm, namedActionForm];
const winEm = makeEmitter();
const docEm = makeEmitter();

const windowObj = {
  addEventListener: winEm.addEventListener,
  dispatch: winEm.dispatch,
};
const documentObj = {
  addEventListener: docEm.addEventListener,
  dispatch: docEm.dispatch,
  querySelectorAll: (sel) => (sel === 'form' ? allForms : []),
  getElementById: (id) => {
    if (id === 'globalLoadingOverlay') return overlay;
    if (id === 'globalLoadingTitle') return titleEl;
    if (id === 'globalLoadingSubtitle') return subEl;
    return null;
  },
  createElement: () => ({
    attrs: {},
    setAttribute(k, v) { this.attrs[k] = v; },
  }),
};

const ctx = vm.createContext({ window: windowObj, document: documentObj });
vm.runInContext(scriptSrc, ctx);
// Running the script twice MUST NOT register duplicate listeners
vm.runInContext(scriptSrc, ctx);
docEm.dispatch('DOMContentLoaded');

// 1. First valid POST submission is allowed
const sub1 = loginForm.dispatch('submit');
const stateAfterFirst = {
  allowed: !sub1.defaultPrevented,
  submittingFlag: loginForm.dataset.submitting,
  btn0Disabled: loginForm._buttons[0].disabled,
  btn0MarkedByGuard: loginForm._buttons[0].dataset.disabledBySubmitGuard,
  btn1RemainsUntouchedByGuard: loginForm._buttons[1].dataset.disabledBySubmitGuard === undefined,
  overlayVisible: !overlay.classList.contains('d-none'),
  title: titleEl.textContent,
  submitListenerCount: loginForm.listenerCount('submit'),
};

// 2. Duplicate click/submission is blocked
const sub2 = loginForm.dispatch('submit');
const duplicateBlocked = sub2.defaultPrevented && sub2.stoppedImmediate;

// 3. Repeated Enter-key submission is blocked while in flight
const keyEnter = loginForm.dispatch('keydown', { key: 'Enter', keyCode: 13 });
const enterBlocked = keyEnter.defaultPrevented && keyEnter.stoppedImmediate;

// 4. Browser pageshow (bfcache restoration) resets submission state cleanly
winEm.dispatch('pageshow', { persisted: true });
const stateAfterPageshow = {
  submittingCleared: loginForm.dataset.submitting === undefined,
  btn0Reenabled: loginForm._buttons[0].disabled === false,
  btn1StillDisabled: loginForm._buttons[1].disabled === true,
  overlayHidden: overlay.classList.contains('d-none'),
};

// Fresh submission after pageshow restoration is allowed again
const subAfterRestore = loginForm.dispatch('submit');

// Unrelated GET form and invalid POST form are NOT locked
const getRes = getForm.dispatch('submit');
const invRes = invalidPostForm.dispatch('submit');

// Named submitter retains payload via hidden proxy and cleans up on pageshow
const namedBtn = namedActionForm._buttons[0];
const namedRes = namedActionForm.dispatch('submit', { submitter: namedBtn });
const proxyCountBefore = namedActionForm._proxies.length;
const proxyName = proxyCountBefore ? namedActionForm._proxies[0].name : null;
const proxyVal = proxyCountBefore ? namedActionForm._proxies[0].value : null;
winEm.dispatch('pageshow', { persisted: true });
const proxyCountAfter = namedActionForm._proxies.length;

console.log(JSON.stringify({
  stateAfterFirst,
  duplicateBlocked,
  enterBlocked,
  stateAfterPageshow,
  allowedAfterRestore: !subAfterRestore.defaultPrevented,
  getNotLocked: !getRes.defaultPrevented && getForm.dataset.submitting === undefined,
  invalidNotLocked: !invRes.defaultPrevented && invalidPostForm.dataset.submitting === undefined,
  namedSubmitterPreserved: !namedRes.defaultPrevented && proxyCountBefore === 1 && proxyName === 'decision' && proxyVal === 'approve' && proxyCountAfter === 0,
}));
"""

        proc = subprocess.run(
            [node_bin, '-e', harness_js, guard_script],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        res = json.loads(proc.stdout.strip())

        self.assertTrue(res['stateAfterFirst']['allowed'])
        self.assertEqual(res['stateAfterFirst']['submittingFlag'], '1')
        self.assertTrue(res['stateAfterFirst']['btn0Disabled'])
        self.assertEqual(res['stateAfterFirst']['btn0MarkedByGuard'], '1')
        self.assertTrue(res['stateAfterFirst']['btn1RemainsUntouchedByGuard'])
        self.assertTrue(res['stateAfterFirst']['overlayVisible'])
        self.assertEqual(res['stateAfterFirst']['title'], 'Authenticating')
        self.assertEqual(res['stateAfterFirst']['submitListenerCount'], 1)

        self.assertTrue(res['duplicateBlocked'])
        self.assertTrue(res['enterBlocked'])

        self.assertTrue(res['stateAfterPageshow']['submittingCleared'])
        self.assertTrue(res['stateAfterPageshow']['btn0Reenabled'])
        self.assertTrue(res['stateAfterPageshow']['btn1StillDisabled'])
        self.assertTrue(res['stateAfterPageshow']['overlayHidden'])
        self.assertTrue(res['allowedAfterRestore'])
        self.assertTrue(res['getNotLocked'])
        self.assertTrue(res['invalidNotLocked'])
        self.assertTrue(res['namedSubmitterPreserved'])

    def test_20_cooldown_preserves_only_valid_same_user_pending_session(self):
        captured, fake_send = self._capture_email_send()

        # First valid Stage 1 login dispatches OTP #1 and sets a valid email_otp pending session
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            r1 = self.client.post(
                '/admin/login',
                data={'email': self.superadmin.email, 'password': 'SuperStrongPass2026!'},
                follow_redirects=False,
            )
        self.assertEqual(r1.status_code, 302)
        self.assertIn('/admin/superadmin/2fa', r1.headers['Location'])
        self.assertEqual(len(captured), 1)
        self.assertEqual(SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).count(), 1)

        with self.client.session_transaction() as sess:
            orig_uid = sess.get('2fa_pending_user_id')
            orig_time = sess.get('2fa_pending_time')
            orig_nonce = sess.get('2fa_pending_nonce')
            orig_stage = sess.get('2fa_pending_stage')
        self.assertEqual(orig_uid, self.superadmin.user_id)
        self.assertEqual(orig_stage, 'email_otp')
        self.assertTrue(orig_nonce)

        # (5 & 8) Immediate duplicate POST /admin/login within 60s cooldown:
        # - Preserves the exact same valid email_otp session (uid, time, nonce, stage)
        # - Does NOT generate or send another OTP
        # - Logs SUPERADMIN_MFA_RATE_LIMITED and redirects back to /admin/superadmin/2fa
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            r_dup = self.client.post(
                '/admin/login',
                data={'email': self.superadmin.email, 'password': 'SuperStrongPass2026!'},
                follow_redirects=False,
            )
        self.assertEqual(r_dup.status_code, 302)
        self.assertIn('/admin/superadmin/2fa', r_dup.headers['Location'])
        self.assertEqual(len(captured), 1, 'Cooldown MUST NOT dispatch another email OTP')
        self.assertEqual(SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).count(), 1, 'Cooldown MUST NOT create another OTP row')
        self.assertIsNotNone(
            AuditLog.query.filter_by(action='SUPERADMIN_MFA_RATE_LIMITED', user_id=self.superadmin.user_id).first()
        )

        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get('2fa_pending_user_id'), orig_uid)
            self.assertEqual(sess.get('2fa_pending_time'), orig_time)
            self.assertEqual(sess.get('2fa_pending_nonce'), orig_nonce)
            self.assertEqual(sess.get('2fa_pending_stage'), 'email_otp')
            self.assertNotIn('_user_id', sess)

        # Confirm the preserved pending session can still complete Stage 2 with the original OTP
        r_verify = self.client.post(
            '/admin/superadmin/2fa/verify',
            data={'otp_code': captured[0]['otp']},
            follow_redirects=False,
        )
        self.assertEqual(r_verify.status_code, 302)
        self.assertIn('/admin/superadmin/totp/enrol', r_verify.headers['Location'])

        # (6) Cooldown WITHOUT a valid pending session MUST NOT create or preserve an invalid session
        # Reset fresh OTP within cooldown window for primary Super Admin
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            otp_live, ok_live, _ = Superadmin2FAService.generate_otp(
                self.superadmin.user_id,
                client_ip='127.0.0.1',
                session_nonce='real-live-nonce-1',
            )
        self.assertTrue(ok_live)
        sent_count_baseline = len(captured)
        otp_count_baseline = SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).count()

        invalid_session_cases = [
            # Case A: No pending session at all
            {},
            # Case B: Expired pending timestamp (> 600s old)
            {
                '2fa_pending_user_id': self.superadmin.user_id,
                '2fa_pending_time': datetime.utcnow().timestamp() - 700,
                '2fa_pending_nonce': 'real-live-nonce-1',
                '2fa_pending_stage': 'email_otp',
            },
            # Case C: Malformed pending timestamp
            {
                '2fa_pending_user_id': self.superadmin.user_id,
                '2fa_pending_time': 'not-a-timestamp',
                '2fa_pending_nonce': 'real-live-nonce-1',
                '2fa_pending_stage': 'email_otp',
            },
            # Case D: Wrong stage ('totp_verify' instead of 'email_otp')
            {
                '2fa_pending_user_id': self.superadmin.user_id,
                '2fa_pending_time': datetime.utcnow().timestamp(),
                '2fa_pending_nonce': 'real-live-nonce-1',
                '2fa_pending_stage': 'totp_verify',
            },
            # Case E: Forged / non-matching session nonce
            {
                '2fa_pending_user_id': self.superadmin.user_id,
                '2fa_pending_time': datetime.utcnow().timestamp(),
                '2fa_pending_nonce': 'forged-wrong-nonce',
                '2fa_pending_stage': 'email_otp',
            },
        ]

        for bad_sess in invalid_session_cases:
            c_case = self.app.test_client()
            with c_case.session_transaction() as sess:
                sess.clear()
                for k, v in bad_sess.items():
                    sess[k] = v
            with patch('app.services.EmailService.send_email', side_effect=fake_send):
                r_bad = c_case.post(
                    '/admin/login',
                    data={'email': self.superadmin.email, 'password': 'SuperStrongPass2026!'},
                    follow_redirects=False,
                )
            self.assertEqual(r_bad.status_code, 200)
            self.assertEqual(len(captured), sent_count_baseline)
            self.assertEqual(SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).count(), otp_count_baseline)
            with c_case.session_transaction() as sess:
                self.assertNotIn('2fa_pending_user_id', sess)
                self.assertNotIn('2fa_pending_nonce', sess)
                self.assertNotIn('2fa_pending_stage', sess)
                self.assertNotIn('_user_id', sess)

        # (7) A DIFFERENT Super Admin's valid pending session MUST NOT be preserved on cooldown
        c_other = self.app.test_client()
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            r_sec = c_other.post(
                '/admin/login',
                data={'email': self.second_superadmin.email, 'password': 'SecondSuperPass2026!'},
                follow_redirects=False,
            )
        self.assertEqual(r_sec.status_code, 302)
        sent_after_sec = len(captured)
        with c_other.session_transaction() as sess:
            self.assertEqual(sess.get('2fa_pending_user_id'), self.second_superadmin.user_id)

        # Now primary Super Admin (in cooldown) logs in on the SAME browser client holding second_superadmin's session
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            r_cross = c_other.post(
                '/admin/login',
                data={'email': self.superadmin.email, 'password': 'SuperStrongPass2026!'},
                follow_redirects=False,
            )
        self.assertEqual(r_cross.status_code, 200)
        self.assertEqual(len(captured), sent_after_sec, 'Cooldown must not send email for mismatched-user session')
        with c_other.session_transaction() as sess:
            self.assertNotIn('2fa_pending_user_id', sess)
            self.assertNotIn('2fa_pending_nonce', sess)
            self.assertNotIn('2fa_pending_stage', sess)
            self.assertNotIn('_user_id', sess)

    # ------------------------------------------------------------------
    # 7. SIX-HOUR ABSOLUTE SUPERADMIN SESSION EXPIRY TESTS
    # ------------------------------------------------------------------
    def test_26_superadmin_six_hour_expiry_boundary_and_fail_closed_timestamps(self):
        from flask import g
        from app import SUPERADMIN_SESSION_LIFETIME_SECONDS, SUPERADMIN_AUTH_AT_SESSION_KEY

        self.assertEqual(SUPERADMIN_SESSION_LIFETIME_SECONDS, 21600)

        secret, _, _ = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')
        self.assertTrue(bool(secret))

        with self.client.session_transaction() as sess:
            auth_at = sess.get(SUPERADMIN_AUTH_AT_SESSION_KEY)
            self.assertEqual(sess.get('_user_id'), str(self.superadmin.user_id))
        self.assertIsInstance(auth_at, (int, float))
        self.assertGreater(auth_at, 0)

        # Before 6 hours (1 second before boundary) -> allowed (uses real time.time patching too)
        with patch('time.time', return_value=auth_at + 21599):
            r_before = self.client.get('/superadmin/', follow_redirects=False)
            self.assertEqual(r_before.status_code, 200)

        # Exactly at 6 hours -> expired, session invalidated, redirected to admin_login
        with patch('time.time', return_value=auth_at + 21600):
            r_exact = self.client.get('/superadmin/', follow_redirects=False)
            self.assertEqual(r_exact.status_code, 302)
            self.assertIn('/admin/login', r_exact.headers['Location'])
            self.assertNotIn('/auth/login', r_exact.headers['Location'])

        with self.client.session_transaction() as sess:
            self.assertNotIn('_user_id', sess)
            self.assertNotIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)

        # Subsequent request after expiry to another protected SuperAdmin route stays denied
        r_after = self.client.get('/superadmin/admins', follow_redirects=False)
        self.assertEqual(r_after.status_code, 302)

        # Test > 6 hours (auth_at + 21601) explicitly on a valid session
        g.pop('_login_user', None)
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.superadmin.user_id)
            sess['_fresh'] = True
            sess[SUPERADMIN_AUTH_AT_SESSION_KEY] = auth_at
        with patch('time.time', return_value=auth_at + 21601):
            r_past = self.client.get('/superadmin/admins', follow_redirects=False)
            self.assertEqual(r_past.status_code, 302)
            self.assertIn('/admin/login', r_past.headers['Location'])

        # Fail closed on missing, invalid, boolean, non-positive, and future timestamps
        bad_timestamps = [
            ('missing', None, True),
            ('invalid_str', 'not-a-timestamp', False),
            ('bool_true', True, False),
            ('zero', 0, False),
            ('negative', -500, False),
            ('future', time.time() + 120, False),
        ]
        for label, bad_val, omit_key in bad_timestamps:
            g.pop('_login_user', None)
            c_bad = self.app.test_client()
            with c_bad.session_transaction() as sess:
                sess.clear()
                sess['_user_id'] = str(self.superadmin.user_id)
                sess['_fresh'] = True
                if not omit_key:
                    sess[SUPERADMIN_AUTH_AT_SESSION_KEY] = bad_val
            r_bad = c_bad.get('/superadmin/', follow_redirects=False)
            self.assertEqual(r_bad.status_code, 302, f'Expected fail-closed redirect for {label}')
            self.assertIn('/admin/login', r_bad.headers['Location'])
            with c_bad.session_transaction() as sess:
                self.assertNotIn('_user_id', sess, f'Session must clear for {label}')
                self.assertNotIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)

        # Status change (suspended) or role downgrade mid-session MUST NOT bypass expiry guard
        g.pop('_login_user', None)
        c_susp = self.app.test_client()
        with c_susp.session_transaction() as sess:
            sess.clear()
            sess['_user_id'] = str(self.superadmin.user_id)
            sess['_fresh'] = True
            sess[SUPERADMIN_AUTH_AT_SESSION_KEY] = auth_at
        self.superadmin.status = 'suspended'
        db.session.commit()
        try:
            with patch('app._get_superadmin_session_now', return_value=auth_at + 21600):
                r_susp_exp = c_susp.get('/superadmin/', follow_redirects=False)
                self.assertEqual(r_susp_exp.status_code, 302)
                self.assertIn('/admin/login', r_susp_exp.headers['Location'])
            with c_susp.session_transaction() as sess:
                self.assertNotIn('_user_id', sess)
        finally:
            self.superadmin.status = 'active'
            db.session.commit()

        # Role downgrade mid-session with superadmin_auth_at immediately revokes session
        g.pop('_login_user', None)
        c_downgrade = self.app.test_client()
        with c_downgrade.session_transaction() as sess:
            sess.clear()
            sess['_user_id'] = str(self.superadmin.user_id)
            sess['_fresh'] = True
            sess[SUPERADMIN_AUTH_AT_SESSION_KEY] = auth_at
        self.superadmin.role_id = self.r_cust.role_id
        db.session.commit()
        try:
            with patch('app._get_superadmin_session_now', return_value=auth_at + 60):
                r_down = c_downgrade.get('/auth/profile', follow_redirects=False)
                self.assertEqual(r_down.status_code, 302)
                self.assertIn('/admin/login', r_down.headers['Location'])
            with c_downgrade.session_transaction() as sess:
                self.assertNotIn('_user_id', sess)
        finally:
            self.superadmin.role_id = self.r_super.role_id
            db.session.commit()

    def test_27_superadmin_activity_ajax_tabs_and_reauth_never_extend_deadline(self):
        from flask import g
        from app import SUPERADMIN_AUTH_AT_SESSION_KEY

        secret, _, _ = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')
        self.client.get('/auth/logout')
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        cred = SuperadminTOTPCredential.query.filter_by(user_id=self.superadmin.user_id).first()
        cred.last_accepted_counter = int(cred.last_accepted_counter) - 1
        db.session.commit()

        # Stage 1 -> Stage 2 -> Stage 3 TOTP verify
        self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')
        code = pyotp.TOTP(secret, digits=6, interval=30).now()
        r_verify = self.client.post('/admin/superadmin/totp/verify', data={'totp_code': code}, follow_redirects=False)
        self.assertEqual(r_verify.status_code, 302)
        cookie_obj = self.client.get_cookie('session')
        self.assertIsNotNone(cookie_obj)
        captured_cookie = cookie_obj.value
        self.assertTrue(bool(captured_cookie))

        with self.client.session_transaction() as sess:
            initial_auth_at = sess.get(SUPERADMIN_AUTH_AT_SESSION_KEY)
        self.assertIsInstance(initial_auth_at, (int, float))

        # 1. Repeated dashboard and admin page requests at +1h and +3h must not reset timestamp
        for offset in (3600, 10800):
            with patch('app._get_superadmin_session_now', return_value=initial_auth_at + offset):
                self.assertEqual(self.client.get('/superadmin/').status_code, 200)
                self.assertEqual(self.client.get('/superadmin/admins').status_code, 200)
                self.assertEqual(self.client.get('/admin/').status_code, 200)
            with self.client.session_transaction() as sess:
                self.assertEqual(sess.get(SUPERADMIN_AUTH_AT_SESSION_KEY), initial_auth_at)

        # 2. AJAX activity and second tab client sharing the session cookie must not reset timestamp
        tab2_client = self.app.test_client()
        tab2_client.set_cookie('session', captured_cookie)
        with patch('app._get_superadmin_session_now', return_value=initial_auth_at + 14400):
            r_ajax_ok = self.client.get(
                '/superadmin/',
                headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'},
                follow_redirects=False,
            )
            self.assertEqual(r_ajax_ok.status_code, 200)
            g.pop('_login_user', None)
            r_tab2_ok = tab2_client.get('/superadmin/security/mfa', follow_redirects=False)
            self.assertEqual(r_tab2_ok.status_code, 200)
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get(SUPERADMIN_AUTH_AT_SESSION_KEY), initial_auth_at)

        # 3. In-session MFA re-verification (/superadmin/security/mfa/recovery-codes/regenerate) must NOT reset deadline
        captured_reauth, fake_send = self._capture_email_send()

        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        cred = SuperadminTOTPCredential.query.filter_by(user_id=self.superadmin.user_id).first()
        cred.last_accepted_counter = int(cred.last_accepted_counter) - 1
        db.session.commit()

        g.pop('_login_user', None)
        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            r_req_otp = self.client.post(
                '/superadmin/security/mfa/request-otp',
                data={'current_password': 'SuperStrongPass2026!'},
                follow_redirects=False,
            )
        self.assertEqual(r_req_otp.status_code, 302)
        self.assertEqual(len(captured_reauth), 1)

        reauth_ts = initial_auth_at + 18000
        reauth_totp = pyotp.TOTP(secret, digits=6, interval=30).now()
        with patch('app._get_superadmin_session_now', return_value=reauth_ts):
            r_regen = self.client.post(
                '/superadmin/security/mfa/recovery-codes/regenerate',
                data={
                    'current_password': 'SuperStrongPass2026!',
                    'email_otp': captured_reauth[0]['otp'],
                    'current_totp': reauth_totp,
                },
                follow_redirects=False,
            )
        self.assertEqual(r_regen.status_code, 200)
        with self.client.session_transaction() as sess:
            self.assertEqual(
                sess.get(SUPERADMIN_AUTH_AT_SESSION_KEY),
                initial_auth_at,
                'In-session MFA management re-verification must not extend the 6-hour deadline',
            )

        # 4. At initial_auth_at + 21600, all tabs and captured pre-expiry cookie expire
        with patch('app._get_superadmin_session_now', return_value=initial_auth_at + 21600):
            r_exp_main = self.client.get('/superadmin/', follow_redirects=False)
            self.assertEqual(r_exp_main.status_code, 302)
            self.assertIn('/admin/login', r_exp_main.headers['Location'])

            g.pop('_login_user', None)
            replay_client = self.app.test_client()
            replay_client.set_cookie('session', captured_cookie)
            r_exp_replay = replay_client.get('/superadmin/', follow_redirects=False)
            self.assertEqual(r_exp_replay.status_code, 302)
            self.assertIn('/admin/login', r_exp_replay.headers['Location'])

    def test_28_superadmin_expiry_browser_ajax_logout_and_fresh_relogin(self):
        from flask import g
        from app import SUPERADMIN_AUTH_AT_SESSION_KEY

        secret, _, _ = self._enrol_superadmin_full_flow(self.superadmin, 'SuperStrongPass2026!')
        with self.client.session_transaction() as sess:
            auth_at = sess.get(SUPERADMIN_AUTH_AT_SESSION_KEY)
        self.assertIsNotNone(auth_at)

        # AJAX request after expiry -> HTTP 401 with JSON message & redirect to admin_panel.admin_login
        with patch('app._get_superadmin_session_now', return_value=auth_at + 21600):
            r_ajax = self.client.get(
                '/superadmin/admins',
                headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'},
                follow_redirects=False,
            )
            self.assertEqual(r_ajax.status_code, 401)
            payload = r_ajax.get_json()
            self.assertIsNotNone(payload)
            self.assertFalse(payload.get('success'))
            self.assertIn('expired', payload.get('message', '').lower())
            self.assertIn('/admin/login', payload.get('redirect', ''))

        # Browser GET to /admin/login when carrying an expired cookie must render 200 without redirect loop
        g.pop('_login_user', None)
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.superadmin.user_id)
            sess['_fresh'] = True
            sess[SUPERADMIN_AUTH_AT_SESSION_KEY] = auth_at
        with patch('app._get_superadmin_session_now', return_value=auth_at + 21605):
            r_login_get = self.client.get('/admin/login', follow_redirects=False)
            self.assertEqual(r_login_get.status_code, 200)

        # Expired SuperAdmin hitting /auth/logout must cleanly redirect without loop
        g.pop('_login_user', None)
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.superadmin.user_id)
            sess['_fresh'] = True
            sess[SUPERADMIN_AUTH_AT_SESSION_KEY] = auth_at
        with patch('app._get_superadmin_session_now', return_value=auth_at + 21605):
            r_logout_exp = self.client.get('/auth/logout', follow_redirects=False)
            self.assertEqual(r_logout_exp.status_code, 302)
            self.assertIn('/admin/login', r_logout_exp.headers['Location'])

        # Fresh full SuperAdmin MFA re-login issues a brand-new 6-hour deadline
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        cred = SuperadminTOTPCredential.query.filter_by(user_id=self.superadmin.user_id).first()
        cred.last_accepted_counter = int(cred.last_accepted_counter) - 1
        db.session.commit()

        self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')
        new_code = pyotp.TOTP(secret, digits=6, interval=30).now()
        with patch('app._get_superadmin_session_now', return_value=auth_at + 22000):
            r_relogin = self.client.post('/admin/superadmin/totp/verify', data={'totp_code': new_code}, follow_redirects=False)
            self.assertEqual(r_relogin.status_code, 302)
            self.assertIn('/superadmin/', r_relogin.headers['Location'])
        with self.client.session_transaction() as sess:
            new_auth_at = sess.get(SUPERADMIN_AUTH_AT_SESSION_KEY)
            self.assertEqual(new_auth_at, auth_at + 22000)

        # Accessible again under the fresh 6-hour period (e.g. +5h into new session)
        with patch('app._get_superadmin_session_now', return_value=new_auth_at + 18000):
            self.assertEqual(self.client.get('/superadmin/').status_code, 200)

        # Explicit logout removes superadmin_auth_at
        r_out = self.client.get('/auth/logout', follow_redirects=False)
        self.assertEqual(r_out.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertNotIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)
            self.assertNotIn('_user_id', sess)

    def test_29_all_three_stage3_auth_pathways_stamp_and_failed_auth_does_not(self):
        from app import SUPERADMIN_AUTH_AT_SESSION_KEY

        # Failed Stage 1 password check does not stamp
        r_bad_pw = self.client.post(
            '/admin/login',
            data={'email': self.superadmin.email, 'password': 'WrongPassword!'},
            follow_redirects=False,
        )
        self.assertEqual(r_bad_pw.status_code, 200)
        with self.client.session_transaction() as sess:
            self.assertNotIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)
            self.assertNotIn('_user_id', sess)

        # Stage 1 -> Stage 2 -> Stage 3a: Enrol Confirm
        captured, fake_send = self._capture_email_send()

        with patch('app.services.EmailService.send_email', side_effect=fake_send):
            r1 = self.client.post('/admin/login', data={'email': self.superadmin.email, 'password': 'SuperStrongPass2026!'}, follow_redirects=False)
        self.assertEqual(r1.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertNotIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess, 'Stage 1 must not stamp superadmin_auth_at')

        r2 = self.client.post('/admin/superadmin/2fa/verify', data={'otp_code': captured[-1]['otp']}, follow_redirects=False)
        self.assertEqual(r2.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertNotIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess, 'Stage 2 Email OTP must not stamp superadmin_auth_at')

        r_enrol_page = self.client.get('/admin/superadmin/totp/enrol')
        key_match = re.search(r'<code[^>]*>([A-Z2-7]{32})</code>', r_enrol_page.get_data(as_text=True))
        secret = key_match.group(1)

        # Failed TOTP enrolment confirmation does not stamp
        r_bad_enrol = self.client.post('/admin/superadmin/totp/enrol/confirm', data={'totp_code': '000000'}, follow_redirects=False)
        self.assertEqual(r_bad_enrol.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertNotIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)
            self.assertNotIn('_user_id', sess)

        # Valid Enrol Confirm stamps superadmin_auth_at
        enrol_code = pyotp.TOTP(secret).now()
        r_enrol_ok = self.client.post('/admin/superadmin/totp/enrol/confirm', data={'totp_code': enrol_code}, follow_redirects=False)
        self.assertEqual(r_enrol_ok.status_code, 200)
        recovery_codes = re.findall(r'\b[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}\b', r_enrol_ok.get_data(as_text=True))
        self.assertEqual(len(recovery_codes), 8)
        with self.client.session_transaction() as sess:
            self.assertIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)
            self.assertEqual(sess.get('_user_id'), str(self.superadmin.user_id))

        # Logout & Stage 3b: Recovery Authentication
        self.client.get('/auth/logout')
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        db.session.commit()
        self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')

        # Failed recovery does not stamp
        r_bad_rec = self.client.post('/admin/superadmin/totp/recovery', data={'recovery_code': 'AAAA-BBBB-CCCC'}, follow_redirects=False)
        self.assertEqual(r_bad_rec.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertNotIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)
            self.assertNotIn('_user_id', sess)

        # Valid recovery stamps superadmin_auth_at
        r_rec_ok = self.client.post('/admin/superadmin/totp/recovery', data={'recovery_code': recovery_codes[0]}, follow_redirects=False)
        self.assertEqual(r_rec_ok.status_code, 302)
        self.assertIn('/superadmin/', r_rec_ok.headers['Location'])
        with self.client.session_transaction() as sess:
            self.assertIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)
            self.assertEqual(sess.get('_user_id'), str(self.superadmin.user_id))

        # Logout & Stage 3c: TOTP Verify
        self.client.get('/auth/logout')
        SuperadminOTP.query.filter_by(user_id=self.superadmin.user_id).delete()
        cred = SuperadminTOTPCredential.query.filter_by(user_id=self.superadmin.user_id).first()
        cred.last_accepted_counter = int(cred.last_accepted_counter) - 1
        db.session.commit()
        self._login_stage1_and_stage2(self.superadmin.email, 'SuperStrongPass2026!')

        r_totp_ok = self.client.post(
            '/admin/superadmin/totp/verify',
            data={'totp_code': pyotp.TOTP(secret).now()},
            follow_redirects=False,
        )
        self.assertEqual(r_totp_ok.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)
            self.assertEqual(sess.get('_user_id'), str(self.superadmin.user_id))

    def test_30_customer_agent_and_ordinary_admin_sessions_unaffected_beyond_six_hours(self):
        from flask import g
        from app import SUPERADMIN_AUTH_AT_SESSION_KEY
        from app.models import Agent

        r_agent = Role(role_name='Agent', hierarchy_level=2, can_override=False)
        db.session.add(r_agent)
        db.session.flush()

        agent_user = User(
            full_name='Standard Agent',
            email='agent.isolation@theheight.test',
            phone='+2348000000077',
            role_id=r_agent.role_id,
            status='active',
        )
        agent_user.set_password('AgentPass2026!')

        ord_admin = User(
            full_name='Standard Admin',
            email='admin.isolation@theheight.test',
            phone='+2348000000088',
            role_id=self.r_admin.role_id,
            status='active',
        )
        ord_admin.set_password('AdminPass2026!')
        db.session.add_all([agent_user, ord_admin])
        db.session.flush()
        db.session.add(Agent(user_id=agent_user.user_id, agent_code='THAGT99', status='active'))
        db.session.add(Admin(user_id=ord_admin.user_id, is_active=True))
        db.session.commit()

        base_ts = time.time()

        # 1. Customer session survives > 6 hours (7 hours)
        g.pop('_login_user', None)
        c_cust = self.app.test_client()
        with c_cust.session_transaction() as sess:
            sess.clear()
            sess['_user_id'] = str(self.customer.user_id)
            sess['_fresh'] = True
        with patch('app._get_superadmin_session_now', return_value=base_ts + 25200):
            r_c = c_cust.get('/auth/profile', follow_redirects=False)
            self.assertEqual(r_c.status_code, 200)
            with c_cust.session_transaction() as sess:
                self.assertNotIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)

        # 2. Agent session survives > 6 hours (7 hours)
        g.pop('_login_user', None)
        c_agent = self.app.test_client()
        with c_agent.session_transaction() as sess:
            sess.clear()
            sess['_user_id'] = str(agent_user.user_id)
            sess['_fresh'] = True
        with patch('app._get_superadmin_session_now', return_value=base_ts + 25200):
            r_ag = c_agent.get('/agents/dashboard', follow_redirects=False)
            self.assertEqual(r_ag.status_code, 200)
            with c_agent.session_transaction() as sess:
                self.assertNotIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)

        # 3. Ordinary Admin login via /admin/login does NOT stamp superadmin_auth_at and survives > 6 hours
        g.pop('_login_user', None)
        c_adm = self.app.test_client()
        r_adm_login = c_adm.post(
            '/admin/login',
            data={'email': ord_admin.email, 'password': 'AdminPass2026!'},
            follow_redirects=False,
        )
        self.assertEqual(r_adm_login.status_code, 302)
        self.assertTrue(r_adm_login.headers['Location'].endswith('/admin/'))
        with c_adm.session_transaction() as sess:
            self.assertNotIn(SUPERADMIN_AUTH_AT_SESSION_KEY, sess)

        with patch('app._get_superadmin_session_now', return_value=base_ts + 25200):
            r_adm_dash = c_adm.get('/admin/', follow_redirects=False)
            self.assertEqual(r_adm_dash.status_code, 200)


if __name__ == '__main__':
    unittest.main()
