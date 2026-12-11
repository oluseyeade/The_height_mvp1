import io
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from PIL import Image as PILImage

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from app.extensions import db
from app.models import (
    Admin,
    Apartment,
    AuditLog,
    Booking,
    Category,
    CorporateEnquiry,
    Payment,
    Receipt,
    Role,
    SuperAdmin,
    User,
)
from app.services import BookingService, PaymentService


class Batch1SecurityControlsTestCase(unittest.TestCase):
    """
    Regression suite for Batch 1 Critical Security and Data Protection Remediation:
      - SEC-01: Receipt & Booking Ownership / Role Authorisation & Non-Disclosure
      - SEC-02: Private, Validated Bank-Transfer Proof Storage & Authorised Retrieval
      - SEC-03: Git & Docker Ignore Protections for SQL Backups & Sensitive Files
    """

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix='tha_batch1_sec_')
        self.private_root = os.path.join(self.tmp_dir, 'private_uploads')
        os.makedirs(self.private_root, exist_ok=True)
        self._legacy_files_to_cleanup = []

        self.app = create_app('testing')
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['PRIVATE_MEDIA_ROOT'] = self.private_root
        self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = False
        self.app.config['MAIL_SUPPRESS_SEND'] = True

        self.ctx = self.app.app_context()
        self.ctx.push()
        db.drop_all()
        db.create_all()

        self.client = self.app.test_client()
        self.booking_service = BookingService()
        self.payment_service = PaymentService()

        # Roles
        self.r_super = Role(role_name='SuperAdmin', hierarchy_level=4, can_override=True)
        self.r_admin = Role(role_name='Admin', hierarchy_level=3, can_override=False)
        self.r_cust = Role(role_name='Customer', hierarchy_level=1, can_override=False)
        db.session.add_all([self.r_super, self.r_admin, self.r_cust])
        db.session.flush()

        # Users
        self.superadmin = self._make_user('Super Admin', 'super@batch1.test', self.r_super.role_id)
        db.session.add(SuperAdmin(user_id=self.superadmin.user_id))

        self.admin_ok = self._make_user('Active Finance Admin', 'admin_ok@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(
            user_id=self.admin_ok.user_id,
            can_manage_bookings=True,
            can_manage_payments=True,
            is_active=True
        ))

        self.admin_no_pay = self._make_user('No-Payment Admin', 'admin_nopay@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(
            user_id=self.admin_no_pay.user_id,
            can_manage_bookings=True,
            can_manage_payments=False,
            is_active=True
        ))

        self.admin_inactive = self._make_user('Inactive Admin', 'admin_off@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(
            user_id=self.admin_inactive.user_id,
            can_manage_bookings=True,
            can_manage_payments=True,
            is_active=False
        ))

        self.admin_suspended = self._make_user('Suspended Admin', 'admin_susp@batch1.test', self.r_admin.role_id, status='suspended')
        db.session.add(Admin(
            user_id=self.admin_suspended.user_id,
            can_manage_bookings=True,
            can_manage_payments=True,
            is_active=True
        ))

        self.cust_a = self._make_user('Customer Alpha', 'alpha@batch1.test', self.r_cust.role_id)
        self.cust_b = self._make_user('Customer Beta', 'beta@batch1.test', self.r_cust.role_id)

        # Property / Apartment
        cat = Category(name='2-Bedrooms', is_active=True)
        db.session.add(cat)
        db.session.flush()
        self.apt = Apartment(
            category_id=cat.category_id,
            title='Batch 1 Luxury Suite',
            description='Test luxury suite',
            price_per_night=120000.00,
            status='available'
        )
        db.session.add(self.apt)
        db.session.commit()

    def tearDown(self):
        for fp in self._legacy_files_to_cleanup:
            if os.path.isfile(fp):
                try:
                    os.remove(fp)
                except OSError:
                    pass
        db.session.remove()
        db.drop_all()
        self.ctx.pop()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _make_user(self, name, email, role_id, status='active'):
        u = User(full_name=name, email=email, phone='08010009999', role_id=role_id, status=status)
        u.set_password('StrongPass123!')
        db.session.add(u)
        db.session.flush()
        return u

    def _login(self, user):
        from flask import g
        g.pop('_login_user', None)
        with self.client.session_transaction() as sess:
            sess.clear()
            sess['_user_id'] = str(user.user_id)
            sess['_fresh'] = True
            if getattr(user, 'is_superadmin', False):
                from app import stamp_superadmin_auth_session
                stamp_superadmin_auth_session(sess)

    def _logout(self):
        from flask import g
        g.pop('_login_user', None)
        with self.client.session_transaction() as sess:
            sess.clear()

    def _make_png_bytes(self, fmt='PNG'):
        buf = io.BytesIO()
        PILImage.new('RGB', (24, 24), color=(30, 90, 160)).save(buf, format=fmt)
        return buf.getvalue()

    def _make_pdf_bytes(self):
        return b'%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< >>\n%%EOF\n'

    def _create_booking_with_receipt(self, owner, day_offset=5, guest_email_override=None, verified=True):
        today = datetime.utcnow().date()
        booking, _ = self.booking_service.create_booking(
            apartment_id=self.apt.apartment_id,
            check_in_date=today + timedelta(days=day_offset),
            check_out_date=today + timedelta(days=day_offset + 2),
            guest_name=owner.full_name,
            guest_email=owner.email,
            guest_phone=owner.phone,
            user_id=owner.user_id
        )
        if guest_email_override is not None:
            booking.guest_email = guest_email_override
        total = round(float(booking.final_amount) + float(booking.caution_fee), 2)
        if verified:
            booking.status = 'confirmed'
            booking.payment_status = 'VERIFIED'
        pay = Payment(
            booking_id=booking.booking_id,
            user_id=owner.user_id,
            amount=total,
            payment_method='paystack',
            transaction_ref=f'TXN-B1-{day_offset}',
            status='verified' if verified else 'pending',
            verification_status='verified' if verified else 'pending'
        )
        db.session.add(pay)
        db.session.flush()
        rcpt = None
        if verified:
            rcpt = Receipt(payment_id=pay.payment_id, receipt_number=f'RCP-B1-{day_offset:04d}')
            db.session.add(rcpt)
        db.session.commit()
        return booking, pay, rcpt

    # =========================================================================
    # 1. SEC-01: UNAUTHENTICATED ACCESS DENIAL & NON-DISCLOSURE
    # =========================================================================

    def test_01_unauthenticated_denied_on_all_booking_and_receipt_endpoints(self):
        booking, pay, rcpt = self._create_booking_with_receipt(self.cust_a, day_offset=5, verified=True)
        self._logout()

        # HTML routes redirect to login before disclosing record existence
        for path in [
            f'/receipts/{rcpt.receipt_number}',
            '/receipts/RCP-DOES-NOT-EXIST',
            f'/bookings/detail/{booking.booking_ref}',
            '/bookings/detail/THA-NONEXISTENT',
            f'/bookings/success/{booking.booking_ref}',
            f'/payments/{pay.payment_id}/proof',
            f'/admin/payments/{pay.payment_id}/proof',
        ]:
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 302, f'Expected 302 for anonymous GET {path}')
            self.assertIn('/auth/login', resp.headers['Location'])

        # AJAX / JSON endpoints return 401 without leaking booking existence
        r_sum_real = self.client.get(f'/bookings/api/summary/{booking.booking_ref}')
        r_sum_fake = self.client.get('/bookings/api/summary/THA-NONEXISTENT')
        self.assertEqual(r_sum_real.status_code, 401)
        self.assertEqual(r_sum_fake.status_code, 401)
        self.assertEqual(r_sum_real.get_json()['message'], r_sum_fake.get_json()['message'])

        r_init = self.client.post(
            f'/payments/paystack/initialize/{booking.booking_ref}',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_init.status_code, 401)

        r_post_det = self.client.post(
            f'/bookings/detail/{booking.booking_ref}',
            data={'payment_method': 'paystack'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_post_det.status_code, 401)

        # Durable security rejection audit logs were written
        self.assertGreaterEqual(AuditLog.query.filter_by(module='SECURITY').count(), 5)

    # =========================================================================
    # 2. SEC-01: CROSS-CUSTOMER IDOR DENIAL & IDENTICAL ERROR NON-DISCLOSURE
    # =========================================================================

    def test_02_cross_customer_idor_denied_with_uniform_non_disclosing_errors(self):
        # Include guest_email='' edge case that previously bypassed ownership check
        booking, _, rcpt = self._create_booking_with_receipt(
            self.cust_a, day_offset=10, guest_email_override='', verified=True
        )

        self._login(self.cust_b)

        # Receipt: Customer B vs real receipt and nonexistent receipt -> IDENTICAL 403 & body
        r_rcpt_real = self.client.get(f'/receipts/{rcpt.receipt_number}')
        r_rcpt_fake = self.client.get('/receipts/RCP-UNKNOWN-9999')
        self.assertEqual(r_rcpt_real.status_code, 403)
        self.assertEqual(r_rcpt_fake.status_code, 403)
        self.assertEqual(r_rcpt_real.get_data(as_text=True), r_rcpt_fake.get_data(as_text=True))
        self.assertNotIn(rcpt.receipt_number, r_rcpt_real.get_data(as_text=True))

        # Booking detail GET & POST
        r_det_real = self.client.get(f'/bookings/detail/{booking.booking_ref}')
        r_det_fake = self.client.get('/bookings/detail/THA-UNKNOWN99')
        self.assertEqual(r_det_real.status_code, 403)
        self.assertEqual(r_det_fake.status_code, 403)
        self.assertEqual(r_det_real.get_data(as_text=True), r_det_fake.get_data(as_text=True))

        r_det_post = self.client.post(
            f'/bookings/detail/{booking.booking_ref}',
            data={'payment_method': 'paystack'}
        )
        self.assertEqual(r_det_post.status_code, 403)

        # Booking success & summary & Paystack init
        self.assertEqual(self.client.get(f'/bookings/success/{booking.booking_ref}').status_code, 403)

        r_sum_real = self.client.get(f'/bookings/api/summary/{booking.booking_ref}')
        r_sum_fake = self.client.get('/bookings/api/summary/THA-UNKNOWN99')
        self.assertEqual(r_sum_real.status_code, 403)
        self.assertEqual(r_sum_fake.status_code, 403)
        self.assertEqual(r_sum_real.get_json(), r_sum_fake.get_json())

        r_init = self.client.post(
            f'/payments/paystack/initialize/{booking.booking_ref}',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_init.status_code, 403)

    def test_03_owning_customer_and_authorized_admins_can_access_records(self):
        booking, _, rcpt = self._create_booking_with_receipt(self.cust_a, day_offset=16, verified=True)

        # Customer A accesses own records
        self._login(self.cust_a)
        r_det = self.client.get(f'/bookings/detail/{booking.booking_ref}')
        self.assertEqual(r_det.status_code, 200)
        self.assertIn('no-store', r_det.headers.get('Cache-Control', ''))

        r_rcpt = self.client.get(f'/receipts/{rcpt.receipt_number}')
        self.assertEqual(r_rcpt.status_code, 200)
        self.assertIn(rcpt.receipt_number, r_rcpt.get_data(as_text=True))
        self.assertIn('no-store', r_rcpt.headers.get('Cache-Control', ''))

        r_suc = self.client.get(f'/bookings/success/{booking.booking_ref}')
        self.assertEqual(r_suc.status_code, 200)

        # Customer API summary must NOT expose internal agent_commission
        r_sum = self.client.get(f'/bookings/api/summary/{booking.booking_ref}')
        self.assertEqual(r_sum.status_code, 200)
        self.assertNotIn('agent_commission', r_sum.get_json())

        # Active Admin and SuperAdmin can access customer booking, receipt, and admin summary
        for admin_user in (self.admin_ok, self.superadmin):
            self._login(admin_user)
            self.assertEqual(self.client.get(f'/bookings/detail/{booking.booking_ref}').status_code, 200)
            self.assertEqual(self.client.get(f'/receipts/{rcpt.receipt_number}').status_code, 200)
            r_adm_sum = self.client.get(f'/bookings/api/summary/{booking.booking_ref}')
            self.assertEqual(r_adm_sum.status_code, 200)
            self.assertIn('agent_commission', r_adm_sum.get_json())

    # =========================================================================
    # 3. SEC-02: PRIVATE VALIDATED BANK-TRANSFER PROOF UPLOAD & RETRIEVAL
    # =========================================================================

    def test_04_valid_png_jpeg_and_pdf_proofs_stored_privately_and_enforced_by_rbac(self):
        # Test PNG upload through route as owning customer
        booking, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=22, verified=False)
        Payment.query.filter_by(booking_id=booking.booking_id).delete()
        db.session.commit()

        self._login(self.cust_a)
        png_bytes = self._make_png_bytes('PNG')
        resp = self.client.post(
            f'/bookings/detail/{booking.booking_ref}',
            data={
                'payment_method': 'bank_transfer',
                'payment_proof': (io.BytesIO(png_bytes), 'my_receipt.png', 'image/png'),
            },
            content_type='multipart/form-data'
        )
        self.assertEqual(resp.status_code, 302)

        pay = Payment.query.filter_by(booking_id=booking.booking_id, payment_method='bank_transfer').first()
        self.assertIsNotNone(pay)
        self.assertTrue(pay.payment_proof_path.startswith('private/payment_proofs/'))
        self.assertNotIn('uploads/', pay.payment_proof_path)

        disk_path = PaymentService.resolve_payment_proof_disk_path(pay.payment_proof_path)
        self.assertIsNotNone(disk_path)
        self.assertTrue(os.path.isfile(disk_path))
        self.assertTrue(os.path.realpath(disk_path).startswith(os.path.realpath(self.private_root)))

        # Not reachable via public /static/
        static_probe = self.client.get(f'/static/{pay.payment_proof_path}')
        self.assertEqual(static_probe.status_code, 404)

        # Customer A (owner) can retrieve via /payments/<id>/proof, denied on /admin/payments/<id>/proof
        r_own = self.client.get(f'/payments/{pay.payment_id}/proof')
        self.assertEqual(r_own.status_code, 200)
        self.assertEqual(r_own.headers.get('X-Content-Type-Options'), 'nosniff')
        self.assertIn('no-store', r_own.headers.get('Cache-Control', ''))
        self.assertEqual(r_own.headers.get('Content-Security-Policy'), "default-src 'none'")
        self.assertEqual(self.client.get(f'/admin/payments/{pay.payment_id}/proof').status_code, 403)

        # Customer B denied on BOTH endpoints (non-disclosing 403)
        self._login(self.cust_b)
        r_b_real = self.client.get(f'/payments/{pay.payment_id}/proof')
        r_b_fake = self.client.get('/payments/999999/proof')
        self.assertEqual(r_b_real.status_code, 403)
        self.assertEqual(r_b_fake.status_code, 403)
        self.assertEqual(r_b_real.get_data(as_text=True), r_b_fake.get_data(as_text=True))
        self.assertEqual(self.client.get(f'/admin/payments/{pay.payment_id}/proof').status_code, 403)

        # Unauthorized admins (can_manage_payments=False, inactive, suspended) ALL denied
        for denied_adm in (self.admin_no_pay, self.admin_inactive, self.admin_suspended):
            self._login(denied_adm)
            self.assertEqual(self.client.get(f'/admin/payments/{pay.payment_id}/proof').status_code, 403)
            self.assertEqual(self.client.get(f'/payments/{pay.payment_id}/proof').status_code, 403)

        # Authorized Finance Admin & SuperAdmin succeed and record VIEW_PAYMENT_PROOF durable audit event
        before_views = AuditLog.query.filter_by(action='VIEW_PAYMENT_PROOF').count()
        for ok_adm in (self.admin_ok, self.superadmin):
            self._login(ok_adm)
            r_adm = self.client.get(f'/admin/payments/{pay.payment_id}/proof')
            self.assertEqual(r_adm.status_code, 200)
            self.assertEqual(r_adm.headers.get('X-Content-Type-Options'), 'nosniff')
        after_views = AuditLog.query.filter_by(action='VIEW_PAYMENT_PROOF').count()
        self.assertEqual(after_views, before_views + 2)

        # Verify PDF and JPEG also pass validation cleanly
        for raw_bytes, fname, mime, expected_ext in [
            (self._make_pdf_bytes(), 'bank_slip.pdf', 'application/pdf', '.pdf'),
            (self._make_png_bytes('JPEG'), 'transfer.jpg', 'image/jpeg', '.jpg'),
        ]:
            from werkzeug.datastructures import FileStorage
            fs = FileStorage(stream=io.BytesIO(raw_bytes), filename=fname, content_type=mime)
            p_obj, msg = self.payment_service.process_bank_transfer_deposit(
                booking_id=booking.booking_id,
                amount=1.00,
                proof_file=fs,
                user_id=self.cust_a.user_id
            )
            self.assertIsNotNone(p_obj, f'Expected valid {fname} to succeed, got: {msg}')
            self.assertTrue(p_obj.payment_proof_path.endswith(expected_ext))

    def test_05_malicious_unsafe_and_invalid_proof_uploads_rejected(self):
        from werkzeug.datastructures import FileStorage
        booking, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=30, verified=False)
        Payment.query.filter_by(booking_id=booking.booking_id).delete()
        db.session.commit()

        valid_png = self._make_png_bytes('PNG')
        invalid_cases = [
            ('traversal_unix', FileStorage(io.BytesIO(valid_png), filename='../../evil.png', content_type='image/png')),
            ('traversal_win', FileStorage(io.BytesIO(valid_png), filename='..\\evil.png', content_type='image/png')),
            ('nested_path', FileStorage(io.BytesIO(valid_png), filename='sub/receipt.png', content_type='image/png')),
            ('html_extension', FileStorage(io.BytesIO(b'<h1>xss</h1>'), filename='proof.html', content_type='text/html')),
            ('svg_extension', FileStorage(io.BytesIO(b'<svg onload=alert(1)>'), filename='proof.svg', content_type='image/svg+xml')),
            ('php_extension', FileStorage(io.BytesIO(b'<?php phpinfo(); ?>'), filename='shell.php', content_type='application/x-php')),
            ('spoofed_mime', FileStorage(io.BytesIO(valid_png), filename='proof.png', content_type='text/html')),
            ('truncated_png', FileStorage(io.BytesIO(b'\x89PNG\r\n\x1a\nfakeproofdata'), filename='corrupt.png', content_type='image/png')),
            ('fake_pdf', FileStorage(io.BytesIO(b'<html>not really a pdf</html>'), filename='fake.pdf', content_type='application/pdf')),
            ('empty_file', FileStorage(io.BytesIO(b''), filename='empty.png', content_type='image/png')),
            ('oversized_file', FileStorage(io.BytesIO(b'A' * (8 * 1024 * 1024 + 10)), filename='huge.pdf', content_type='application/pdf')),
        ]

        for label, fs in invalid_cases:
            pay, msg = self.payment_service.process_bank_transfer_deposit(
                booking_id=booking.booking_id,
                amount=100000.00,
                proof_file=fs,
                user_id=self.cust_a.user_id
            )
            self.assertIsNone(pay, f'Expected invalid upload "{label}" to be rejected, but succeeded!')
            self.assertTrue(bool(msg))

        self.assertEqual(Payment.query.filter_by(booking_id=booking.booking_id).count(), 0)

    def test_06_legacy_static_evidence_remains_accessible_to_authorized_users_and_blocks_traversal(self):
        # Create a temporary legacy file under app/static/uploads/ to simulate pre-existing evidence
        uploads_dir = os.path.join(self.app.root_path, 'static', 'uploads')
        os.makedirs(uploads_dir, exist_ok=True)
        legacy_fname = 'proof_BATCH1_LEGACY_TEST.png'
        legacy_abs = os.path.join(uploads_dir, legacy_fname)
        png_bytes = self._make_png_bytes('PNG')
        with open(legacy_abs, 'wb') as f:
            f.write(png_bytes)
        self._legacy_files_to_cleanup.append(legacy_abs)

        booking, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=36, verified=False)
        legacy_pay = Payment(
            booking_id=booking.booking_id,
            user_id=self.cust_a.user_id,
            amount=float(booking.total_amount),
            payment_method='bank_transfer',
            transaction_ref='TXN-LEGACY-B1',
            payment_proof_path=f'uploads/{legacy_fname}',
            status='pending',
            verification_status='pending'
        )
        db.session.add(legacy_pay)
        db.session.commit()

        # Authorized Admin & owning Customer can retrieve legacy evidence seamlessly
        self._login(self.admin_ok)
        r_adm = self.client.get(f'/admin/payments/{legacy_pay.payment_id}/proof')
        self.assertEqual(r_adm.status_code, 200)
        self.assertEqual(r_adm.data, png_bytes)

        self._login(self.cust_a)
        r_cust = self.client.get(f'/payments/{legacy_pay.payment_id}/proof')
        self.assertEqual(r_cust.status_code, 200)
        self.assertEqual(r_cust.data, png_bytes)

        # Customer B is denied
        self._login(self.cust_b)
        self.assertEqual(self.client.get(f'/payments/{legacy_pay.payment_id}/proof').status_code, 403)

        # Path traversal stored in DB resolves to None
        for bad_path in [
            'uploads/../../config.py',
            'private/payment_proofs/../../.env',
            '/etc/passwd',
            'images/logo.png',
        ]:
            self.assertIsNone(PaymentService.resolve_payment_proof_disk_path(bad_path))

    def test_07_corporate_assigned_admin_isolation_on_payment_proof(self):
        other_admin = self._make_user('Assigned Admin', 'assigned_adm@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(user_id=other_admin.user_id, can_manage_bookings=True, can_manage_payments=True, is_active=True))
        db.session.flush()

        booking, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=42, verified=False)
        booking.source = 'corporate'
        enq = CorporateEnquiry(
            company_name='Acme Corp',
            contact_person='Jane Doe',
            phone='08011112222',
            email='jane@acme.test',
            check_in=booking.check_in,
            check_out=booking.check_out,
            booking_id=booking.booking_id,
            assigned_to=other_admin.user_id,
            status='converted'
        )
        db.session.add(enq)
        db.session.flush()

        from werkzeug.datastructures import FileStorage
        fs = FileStorage(io.BytesIO(self._make_png_bytes('PNG')), filename='corp_slip.png', content_type='image/png')
        rel, _, err = PaymentService.validate_and_save_payment_proof(fs, booking_ref=booking.booking_ref)
        self.assertIsNone(err)
        pay = Payment(
            booking_id=booking.booking_id,
            amount=float(booking.total_amount),
            payment_method='corporate_bank_transfer',
            transaction_ref='TXN-CORP-PROOF',
            payment_proof_path=rel,
            status='pending',
            verification_status='pending'
        )
        db.session.add(pay)
        db.session.commit()

        # Unassigned regular admin is denied; assigned admin and SuperAdmin succeed
        self._login(self.admin_ok)
        self.assertEqual(self.client.get(f'/admin/payments/{pay.payment_id}/proof').status_code, 403)

        self._login(other_admin)
        self.assertEqual(self.client.get(f'/admin/payments/{pay.payment_id}/proof').status_code, 200)

        self._login(self.superadmin)
        self.assertEqual(self.client.get(f'/admin/payments/{pay.payment_id}/proof').status_code, 200)

    # =========================================================================
    # 4. SEC-03: GIT & DOCKER PROTECTION RULES
    # =========================================================================

    def test_08_gitignore_and_dockerignore_protect_backups_sql_and_sensitive_files(self):
        with open(os.path.join(PROJECT_ROOT, '.gitignore'), encoding='utf-8') as f_git:
            gitignore = f_git.read()
        with open(os.path.join(PROJECT_ROOT, '.dockerignore'), encoding='utf-8') as f_doc:
            dockerignore = f_doc.read()

        for required_rule in ('backups/', '*.sql', '.env', '*.pem', '*.key', 'private_uploads/', 'instance/', '/h'):
            self.assertIn(required_rule, gitignore, f'.gitignore missing {required_rule}')
            self.assertIn(required_rule, dockerignore, f'.dockerignore missing {required_rule}')

        self.assertIn('tests/', dockerignore)
        # Ensure required runtime files are NOT ignored
        for must_remain in ('Dockerfile', 'config.py', 'gunicorn.conf.py', 'docker-entrypoint.sh', 'requirements.txt'):
            self.assertNotIn(must_remain, dockerignore)

    # =========================================================================
    # 5. REVISED BATCH 1: ADMIN PROFILE PROVISIONING & SUPERADMIN DELEGATION
    # =========================================================================

    def test_09_missing_admin_profile_fails_closed_and_idempotent_zero_default_provisioning(self):
        from app.models import SuperAdminActionLog
        from app.services import AdminPermissionService

        # Create an ordinary Admin user WITHOUT an Admin profile row
        unprovisioned_admin = self._make_user('No Profile Admin', 'noprof@batch1.test', self.r_admin.role_id)
        booking, _, rcpt = self._create_booking_with_receipt(self.cust_a, day_offset=50, verified=True)
        db.session.commit()

        # Missing Admin profile MUST fail closed (403) across booking, receipt, and proof
        self._login(unprovisioned_admin)
        self.assertEqual(self.client.get(f'/bookings/detail/{booking.booking_ref}').status_code, 403)
        self.assertEqual(self.client.get(f'/receipts/{rcpt.receipt_number}').status_code, 403)
        self.assertEqual(self.client.get(f'/bookings/api/summary/{booking.booking_ref}').status_code, 403)

        # Ordinary Admin cannot self-provision or modify permissions
        r_self_prov = self.client.post(
            f'/superadmin/admins/{unprovisioned_admin.user_id}/provision-profile',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_self_prov.status_code, 403)
        self.assertIsNone(Admin.query.filter_by(user_id=unprovisioned_admin.user_id).first())

        # SuperAdmin provisions missing Admin profile -> zero operational permissions by default
        self._login(self.superadmin)
        r_prov1 = self.client.post(
            f'/superadmin/admins/{unprovisioned_admin.user_id}/provision-profile',
            json={'reason': 'Safe onboarding baseline'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_prov1.status_code, 201)
        data1 = r_prov1.get_json()
        self.assertTrue(data1['success'])
        self.assertTrue(data1['created'])
        self.assertFalse(data1['permissions']['can_manage_bookings'])
        self.assertFalse(data1['permissions']['can_manage_payments'])
        self.assertFalse(data1['permissions']['can_manage_apartments'])
        self.assertFalse(data1['permissions']['can_manage_agents'])

        # Provisioning is strictly idempotent: second call does not duplicate profile
        r_prov2 = self.client.post(
            f'/superadmin/admins/{unprovisioned_admin.user_id}/provision-profile',
            json={'reason': 'Idempotency check'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_prov2.status_code, 200)
        self.assertFalse(r_prov2.get_json()['created'])
        self.assertEqual(Admin.query.filter_by(user_id=unprovisioned_admin.user_id).count(), 1)

        # Newly provisioned zero-permission Admin MUST STILL fail closed until explicit SuperAdmin grant
        self._login(unprovisioned_admin)
        self.assertEqual(self.client.get(f'/bookings/detail/{booking.booking_ref}').status_code, 403)
        self.assertEqual(self.client.get(f'/receipts/{rcpt.receipt_number}').status_code, 403)

        # Provisioning audit recorded under Authorising SuperAdmin
        prov_log = AuditLog.query.filter_by(action='ADMIN_PROFILE_PROVISIONED').first()
        self.assertIsNotNone(prov_log)
        self.assertEqual(prov_log.user_id, self.superadmin.user_id)
        self.assertIn(f'#{unprovisioned_admin.user_id}', prov_log.description)
        self.assertIsNotNone(
            SuperAdminActionLog.query.filter_by(
                superadmin_id=self.superadmin.user_id,
                target_admin_id=unprovisioned_admin.user_id,
                action_type='ADMIN_PROFILE_PROVISIONED'
            ).first()
        )

    def test_10_superadmin_delegation_immediate_revocation_no_self_approval_and_dual_audit_accountability(self):
        from werkzeug.datastructures import FileStorage
        from app.models import SuperAdminActionLog
        from app.services import AdminPermissionService

        # Start with an ordinary Admin who has NO Admin profile initially
        ops_admin = self._make_user('Delegated Ops Admin', 'ops_delegated@batch1.test', self.r_admin.role_id)
        booking, _, rcpt = self._create_booking_with_receipt(self.cust_a, day_offset=56, verified=True)
        fs = FileStorage(io.BytesIO(self._make_png_bytes('PNG')), filename='ops_slip.png', content_type='image/png')
        rel, _, err = PaymentService.validate_and_save_payment_proof(fs, booking_ref=booking.booking_ref)
        self.assertIsNone(err)
        proof_pay = Payment(
            booking_id=booking.booking_id,
            user_id=self.cust_a.user_id,
            amount=float(booking.total_amount),
            payment_method='bank_transfer',
            transaction_ref='TXN-DELEG-01',
            payment_proof_path=rel,
            status='pending',
            verification_status='pending'
        )
        db.session.add(proof_pay)
        db.session.commit()

        # 1. Admin cannot approve their own permissions
        self._login(ops_admin)
        r_self = self.client.post(
            f'/superadmin/admins/{ops_admin.user_id}/permissions',
            json={'can_manage_payments': True, 'can_manage_bookings': True, 'reason': 'Self grant attempt'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_self.status_code, 403)
        self.assertIsNotNone(AuditLog.query.filter_by(user_id=ops_admin.user_id, action='ADMIN_PERMISSION_DENIED').first())

        # 2. SuperAdmin grants ONLY can_manage_payments (not can_manage_bookings!)
        #    Even though ops_admin originally had no profile, delegation safely provisions & grants!
        self._login(self.superadmin)
        r_grant = self.client.post(
            f'/superadmin/admins/{ops_admin.user_id}/permissions',
            json={'can_manage_payments': True, 'reason': 'Approved for Finance Proof Review'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_grant.status_code, 200)
        self.assertTrue(r_grant.get_json()['success'])
        self.assertTrue(r_grant.get_json()['permissions']['can_manage_payments'])
        self.assertFalse(r_grant.get_json()['permissions']['can_manage_bookings'])

        # SuperAdmin privileges remain separate: targeting SuperAdmin is rejected
        _, ok_sa, _ = AdminPermissionService.update_admin_permissions(
            target_user_id=self.superadmin.user_id,
            authorising_user=self.superadmin,
            permissions_map={'can_manage_payments': False}
        )
        self.assertFalse(ok_sa)

        # 3. Acting Admin can NOW access payment proof & receipt, but STILL denied booking detail (bookings perm not granted!)
        self._login(ops_admin)
        self.assertEqual(self.client.get(f'/admin/payments/{proof_pay.payment_id}/proof').status_code, 200)
        self.assertEqual(self.client.get(f'/receipts/{rcpt.receipt_number}').status_code, 200)
        self.assertEqual(self.client.get(f'/bookings/detail/{booking.booking_ref}').status_code, 403)

        # 4. Verify dual accountability: Authorising SuperAdmin vs Acting Admin
        grant_audit = AuditLog.query.filter_by(action='GRANT_ADMIN_PERMISSION').order_by(AuditLog.log_id.desc()).first()
        self.assertIsNotNone(grant_audit)
        self.assertEqual(grant_audit.user_id, self.superadmin.user_id)  # Authorising officer
        self.assertIn(f'Target Admin #{ops_admin.user_id}', grant_audit.description)
        self.assertIn('can_manage_payments: False->True', grant_audit.description)
        self.assertIn('Approved for Finance Proof Review', grant_audit.description)

        proof_audit = AuditLog.query.filter_by(action='VIEW_PAYMENT_PROOF').order_by(AuditLog.log_id.desc()).first()
        self.assertIsNotNone(proof_audit)
        self.assertEqual(proof_audit.user_id, ops_admin.user_id)  # Acting officer — NOT SuperAdmin!
        self.assertNotEqual(proof_audit.user_id, self.superadmin.user_id)
        self.assertIn('permission=can_manage_payments', proof_audit.description)

        receipt_audit = AuditLog.query.filter_by(action='VIEW_RECEIPT').order_by(AuditLog.log_id.desc()).first()
        self.assertIsNotNone(receipt_audit)
        self.assertEqual(receipt_audit.user_id, ops_admin.user_id)  # Acting officer

        # 5. SuperAdmin revokes can_manage_payments -> takes effect IMMEDIATELY, historical audit preserved
        self._login(self.superadmin)
        r_revoke = self.client.post(
            f'/superadmin/admins/{ops_admin.user_id}/permissions',
            json={'can_manage_payments': False, 'reason': 'Rotation ended'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_revoke.status_code, 200)
        self.assertFalse(r_revoke.get_json()['permissions']['can_manage_payments'])

        self._login(ops_admin)
        self.assertEqual(self.client.get(f'/admin/payments/{proof_pay.payment_id}/proof').status_code, 403)
        self.assertEqual(self.client.get(f'/payments/{proof_pay.payment_id}/proof').status_code, 403)
        self.assertEqual(self.client.get(f'/receipts/{rcpt.receipt_number}').status_code, 403)

        # Historical acting-officer audit events remain intact after revocation
        self.assertEqual(AuditLog.query.filter_by(user_id=ops_admin.user_id, action='VIEW_PAYMENT_PROOF').count(), 1)
        self.assertEqual(AuditLog.query.filter_by(user_id=ops_admin.user_id, action='VIEW_RECEIPT').count(), 1)
        revoke_sa_log = SuperAdminActionLog.query.filter_by(
            superadmin_id=self.superadmin.user_id,
            target_admin_id=ops_admin.user_id,
            action_type='REVOKE_ADMIN_PERMISSION'
        ).first()
        self.assertIsNotNone(revoke_sa_log)
        self.assertIn('Rotation ended', revoke_sa_log.reason)

    # =========================================================================
    # 6. B1-DEF-01: CORPORATE ASSIGNMENT ISOLATION ACROSS ALL ROUTES
    # =========================================================================

    def test_11_corporate_assignment_isolation_enforced_across_all_booking_receipt_and_proof_routes(self):
        from werkzeug.datastructures import FileStorage
        from app.models import CorporateAuditLog

        assigned_admin = self._make_user('Assigned Corp Admin', 'corp_assigned@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(
            user_id=assigned_admin.user_id,
            can_manage_bookings=True,
            can_manage_payments=True,
            is_active=True
        ))
        db.session.flush()

        booking, pay, rcpt = self._create_booking_with_receipt(self.cust_a, day_offset=64, verified=True)
        booking.source = 'corporate'
        fs = FileStorage(io.BytesIO(self._make_png_bytes('PNG')), filename='corp_full.png', content_type='image/png')
        rel, _, err = PaymentService.validate_and_save_payment_proof(fs, booking_ref=booking.booking_ref)
        self.assertIsNone(err)
        pay.payment_proof_path = rel

        enq = CorporateEnquiry(
            company_name='Global Energy Ltd',
            contact_person='Mary Corp',
            phone='08022223333',
            email='mary@globalenergy.test',
            check_in=booking.check_in,
            check_out=booking.check_out,
            booking_id=booking.booking_id,
            assigned_to=assigned_admin.user_id,
            status='confirmed'
        )
        db.session.add(enq)
        db.session.commit()

        # Unassigned regular Admin (even with full bookings + payments permissions AND forged query claims)
        # MUST be denied 403 on EVERY retrieval endpoint (including /payments/<id>/proof!)
        self._login(self.admin_ok)
        for method, path in [
            ('GET', f'/admin/payments/{pay.payment_id}/proof?assigned_to={self.admin_ok.user_id}'),
            ('GET', f'/payments/{pay.payment_id}/proof?assigned_to={self.admin_ok.user_id}'),
            ('GET', f'/receipts/{rcpt.receipt_number}'),
            ('GET', f'/bookings/detail/{booking.booking_ref}'),
            ('GET', f'/bookings/api/summary/{booking.booking_ref}'),
            ('GET', f'/bookings/success/{booking.booking_ref}'),
            ('POST', f'/payments/paystack/initialize/{booking.booking_ref}'),
        ]:
            resp = self.client.open(path, method=method, headers={'Accept': 'application/json'})
            self.assertEqual(resp.status_code, 403, f'Expected unassigned Admin 403 on {method} {path}, got {resp.status_code}')

        # Verify durable corporate audit denials recorded
        self.assertGreaterEqual(CorporateAuditLog.query.filter_by(enquiry_id=enq.enquiry_id).count(), 6)

        # Assigned Admin, Owning Customer, and SuperAdmin retain authorised access
        for user_obj, check_admin_proof in [
            (assigned_admin, True),
            (self.superadmin, True),
            (self.cust_a, False),
        ]:
            self._login(user_obj)
            self.assertEqual(self.client.get(f'/payments/{pay.payment_id}/proof').status_code, 200)
            self.assertEqual(self.client.get(f'/receipts/{rcpt.receipt_number}').status_code, 200)
            self.assertEqual(self.client.get(f'/bookings/detail/{booking.booking_ref}').status_code, 200)
            self.assertEqual(self.client.get(f'/bookings/api/summary/{booking.booking_ref}').status_code, 200)
            self.assertEqual(self.client.get(f'/bookings/success/{booking.booking_ref}').status_code, 200)
            if check_admin_proof:
                self.assertEqual(self.client.get(f'/admin/payments/{pay.payment_id}/proof').status_code, 200)

    # =========================================================================
    # 7. B1-DEF-03: STORAGE OUTAGE 503 vs MISSING 404 & PDF ATTACHMENT HEADER
    # =========================================================================

    def test_12_proof_storage_outage_503_vs_missing_404_and_pdf_attachment_headers(self):
        from unittest.mock import patch
        from werkzeug.datastructures import FileStorage

        booking, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=72, verified=False)
        fs_pdf = FileStorage(io.BytesIO(self._make_pdf_bytes()), filename='wire_receipt.pdf', content_type='application/pdf')
        pay_pdf, err = self.payment_service.process_bank_transfer_deposit(
            booking_id=booking.booking_id,
            amount=float(booking.total_amount),
            proof_file=fs_pdf,
            user_id=self.cust_a.user_id
        )
        self.assertIsNotNone(pay_pdf, f'PDF upload failed: {err}')

        # 1. PDF proof served as attachment with strict security headers on both routes
        self._login(self.admin_ok)
        r_pdf_adm = self.client.get(f'/admin/payments/{pay_pdf.payment_id}/proof')
        self.assertEqual(r_pdf_adm.status_code, 200)
        self.assertTrue(r_pdf_adm.headers.get('Content-Disposition', '').startswith('attachment;'))
        self.assertEqual(r_pdf_adm.headers.get('X-Content-Type-Options'), 'nosniff')
        self.assertEqual(r_pdf_adm.headers.get('Content-Security-Policy'), "default-src 'none'")
        self.assertIn('no-store', r_pdf_adm.headers.get('Cache-Control', ''))

        self._login(self.cust_a)
        r_pdf_cust = self.client.get(f'/payments/{pay_pdf.payment_id}/proof')
        self.assertEqual(r_pdf_cust.status_code, 200)
        self.assertTrue(r_pdf_cust.headers.get('Content-Disposition', '').startswith('attachment;'))

        # 2. When REQUIRE_PERSISTENT_MEDIA_VOLUME=True and volume is unavailable -> HTTP 503 (never 404 or fallback)
        self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = True
        try:
            with patch(
                'app.services.ApartmentService.verify_persistent_media_storage',
                return_value=(False, 'volume_not_mounted')
            ):
                self._login(self.admin_ok)
                r_503_adm = self.client.get(f'/admin/payments/{pay_pdf.payment_id}/proof')
                self.assertEqual(r_503_adm.status_code, 503)
                self.assertIn('no-store', r_503_adm.headers.get('Cache-Control', ''))

                self._login(self.cust_a)
                r_503_cust = self.client.get(f'/payments/{pay_pdf.payment_id}/proof')
                self.assertEqual(r_503_cust.status_code, 503)

            # 3. When storage IS healthy but evidence file is genuinely missing -> HTTP 404
            missing_pay = Payment(
                booking_id=booking.booking_id,
                user_id=self.cust_a.user_id,
                amount=float(booking.total_amount),
                payment_method='bank_transfer',
                transaction_ref='TXN-MISSING-FILE',
                payment_proof_path='private/payment_proofs/does_not_exist_999.pdf',
                status='pending',
                verification_status='pending'
            )
            db.session.add(missing_pay)
            db.session.commit()

            with patch(
                'app.services.ApartmentService.verify_persistent_media_storage',
                return_value=(True, 'ready')
            ):
                self._login(self.admin_ok)
                self.assertEqual(self.client.get(f'/admin/payments/{missing_pay.payment_id}/proof').status_code, 404)
                self._login(self.cust_a)
                self.assertEqual(self.client.get(f'/payments/{missing_pay.payment_id}/proof').status_code, 404)
        finally:
            self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = False

    # =========================================================================
    # 8. B1-DEF-05: AUTHENTICATION & REGISTRATION `next` CONTINUATION + OTP
    # =========================================================================

    def test_13_auth_login_and_registration_preserve_safe_next_through_otp_and_reject_unsafe_redirects(self):
        from unittest.mock import patch

        # A. Existing user (valid RFC email domain for WTForms Email validator):
        #    unauthenticated booking access -> login?next=... -> OTP -> returns to booking detail
        existing_cust = self._make_user('Existing Flow Guest', 'existing.flow@example.com', self.r_cust.role_id)
        booking, _, _ = self._create_booking_with_receipt(existing_cust, day_offset=80, verified=False)
        target_path = f'/bookings/detail/{booking.booking_ref}'
        self._logout()

        r_unauth = self.client.get(target_path)
        self.assertEqual(r_unauth.status_code, 302)
        self.assertIn('/auth/login', r_unauth.headers['Location'])
        self.assertIn(booking.booking_ref, r_unauth.headers['Location'])

        captured_otps = []
        def _fake_send_otp(recipient, subject, text_body, html_body=None, redact_log_body=False):
            import re
            m = re.search(r'\b(\d{6})\b', text_body or '')
            if m:
                captured_otps.append(m.group(1))
            return True, 'sent'

        with patch('app.services.EmailService.send_email', side_effect=_fake_send_otp):
            r_login_post = self.client.post(
                f'/auth/login?next={target_path}',
                data={'email': existing_cust.email, 'password': 'StrongPass123!'}
            )
            self.assertEqual(r_login_post.status_code, 302)
            self.assertIn('/auth/verify-otp', r_login_post.headers['Location'])
            self.assertEqual(len(captured_otps), 1)

            r_otp = self.client.post(
                '/auth/verify-otp',
                data={'otp_code': captured_otps[-1]}
            )
            self.assertEqual(r_otp.status_code, 302)
            self.assertTrue(r_otp.headers['Location'].endswith(target_path))

            # Following redirect lands cleanly on customer's booking detail page
            r_dest = self.client.get(target_path)
            self.assertEqual(r_dest.status_code, 200)

        # B. New guest registration -> preserves safe next -> login -> OTP -> booking detail
        self._logout()
        today = datetime.utcnow().date()
        guest_email = 'newguest.flow@example.com'
        guest_booking, _ = self.booking_service.create_booking(
            apartment_id=self.apt.apartment_id,
            check_in_date=today + timedelta(days=86),
            check_out_date=today + timedelta(days=88),
            guest_name='New Flow Guest',
            guest_email=guest_email,
            guest_phone='08055556666',
            user_id=None
        )
        guest_target = f'/bookings/detail/{guest_booking.booking_ref}'

        r_reg_get = self.client.get(f'/auth/register?next={guest_target}')
        self.assertEqual(r_reg_get.status_code, 200)
        self.assertIn(guest_target, r_reg_get.get_data(as_text=True))

        with patch('app.services.EmailService.send_email', side_effect=_fake_send_otp):
            r_reg_post = self.client.post(
                f'/auth/register?next={guest_target}',
                data={
                    'full_name': 'New Flow Guest',
                    'email': guest_email,
                    'phone': '08055556666',
                    'password': 'NewGuestPass123!',
                    'confirm_password': 'NewGuestPass123!',
                    'next': guest_target
                }
            )
            self.assertEqual(r_reg_post.status_code, 302)
            self.assertIn('/auth/login', r_reg_post.headers['Location'])
            self.assertIn(guest_booking.booking_ref, r_reg_post.headers['Location'])

            # Now log in with the preserved next URL and complete OTP
            r_login2 = self.client.post(
                r_reg_post.headers['Location'],
                data={'email': guest_email, 'password': 'NewGuestPass123!'}
            )
            self.assertEqual(r_login2.status_code, 302)
            self.assertIn('/auth/verify-otp', r_login2.headers['Location'])

            r_otp2 = self.client.post(
                '/auth/verify-otp',
                data={'otp_code': captured_otps[-1]}
            )
            self.assertEqual(r_otp2.status_code, 302)
            self.assertTrue(r_otp2.headers['Location'].endswith(guest_target))

            # New user can now access their unlinked guest booking via email match
            self.assertEqual(self.client.get(guest_target).status_code, 200)

        # C. Unsafe redirects (external, protocol-relative, backslash, scheme) are strictly rejected
        self._logout()
        from app.routes.auth import is_safe_redirect
        for idx, unsafe_next in enumerate([
            'https://evil.example/steal',
            'http://evil.example/steal',
            '//evil.example/steal',
            '/\\evil.example/steal',
            'javascript:alert(1)',
        ]):
            self.assertFalse(is_safe_redirect(unsafe_next), f'Expected unsafe redirect rejected: {unsafe_next}')
            r_reg_bad = self.client.get(f'/auth/register?next={unsafe_next}')
            self.assertEqual(r_reg_bad.status_code, 200)
            self.assertNotIn(f'value="{unsafe_next}"', r_reg_bad.get_data(as_text=True))

            probe_user = self._make_user(f'Unsafe Next User {idx}', f'unsafenext{idx}@example.com', self.r_cust.role_id)
            db.session.commit()
            with patch('app.services.EmailService.send_email', side_effect=_fake_send_otp):
                r_lbad = self.client.post(
                    '/auth/login',
                    data={'email': probe_user.email, 'password': 'StrongPass123!', 'next': unsafe_next}
                )
                self.assertEqual(r_lbad.status_code, 302)
                with self.client.session_transaction() as sess:
                    self.assertEqual(sess.get('auth_pending_next', ''), '')
            self._logout()

    # =========================================================================
    # 9. DEFECT 1: GRANULAR PERMISSION ENFORCEMENT ACROSS ALL ADMIN DOMAINS
    # =========================================================================

    def test_14_operational_admin_routes_enforce_granular_permissions_across_all_domains(self):
        from app.models import Inspection, Review
        from app.services import AdminPermissionService

        # Distinct admin personas: no profile, zero-permission active profile, and single-domain profiles
        no_prof_admin = self._make_user('No Profile Ops', 'noprof_d1@batch1.test', self.r_admin.role_id)
        zero_perm_admin = self._make_user('Zero Perm Ops', 'zeroperm_d1@batch1.test', self.r_admin.role_id)
        pay_only_admin = self._make_user('Pay Only Admin', 'payonly_d1@batch1.test', self.r_admin.role_id)
        book_only_admin = self._make_user('Book Only Admin', 'bookonly_d1@batch1.test', self.r_admin.role_id)
        apt_only_admin = self._make_user('Apt Only Admin', 'aptonly_d1@batch1.test', self.r_admin.role_id)
        agent_only_admin = self._make_user('Agent Only Admin', 'agentonly_d1@batch1.test', self.r_admin.role_id)
        db.session.add_all([
            Admin(user_id=zero_perm_admin.user_id, can_manage_bookings=False, can_manage_payments=False,
                  can_manage_apartments=False, can_manage_agents=False, is_active=True),
            Admin(user_id=pay_only_admin.user_id, can_manage_bookings=False, can_manage_payments=True,
                  can_manage_apartments=False, can_manage_agents=False, is_active=True),
            Admin(user_id=book_only_admin.user_id, can_manage_bookings=True, can_manage_payments=False,
                  can_manage_apartments=False, can_manage_agents=False, is_active=True),
            Admin(user_id=apt_only_admin.user_id, can_manage_bookings=False, can_manage_payments=False,
                  can_manage_apartments=True, can_manage_agents=False, is_active=True),
            Admin(user_id=agent_only_admin.user_id, can_manage_bookings=False, can_manage_payments=False,
                  can_manage_apartments=False, can_manage_agents=True, is_active=True),
        ])

        booking, pending_pay, _ = self._create_booking_with_receipt(self.cust_a, day_offset=95, verified=False)
        pending_pay.payment_method = 'bank_transfer'
        enq = CorporateEnquiry(
            company_name='Domain Test Corp',
            contact_person='Ayo Corp',
            phone='08033334444',
            email='ayo@domaincorp.test',
            check_in=booking.check_in,
            check_out=booking.check_out,
            status='new'
        )
        insp = Inspection(booking_id=booking.booking_id, inspector_id=self.admin_ok.user_id, approval_status='pending')
        rev = Review(booking_id=booking.booking_id, apartment_id=self.apt.apartment_id, user_id=self.cust_a.user_id,
                     rating=5, title='Great', comment='Clean suite', status='pending', is_public=False)
        db.session.add_all([enq, insp, rev])
        db.session.commit()

        json_hdr = {'Accept': 'application/json'}
        domain_routes = [
            ('POST', f'/admin/payments/{pending_pay.payment_id}/verify', None, pay_only_admin, book_only_admin),
            ('GET', '/admin/bookings', None, book_only_admin, pay_only_admin),
            ('GET', '/admin/bookings/export', None, book_only_admin, pay_only_admin),
            ('GET', '/admin/corporate', None, book_only_admin, pay_only_admin),
            ('POST', f'/admin/corporate/{enq.enquiry_id}/status', {'status': 'reviewed'}, book_only_admin, pay_only_admin),
            ('GET', '/admin/apartments/gallery', None, apt_only_admin, book_only_admin),
            ('GET', '/admin/agents', None, agent_only_admin, book_only_admin),
            ('GET', '/admin/commissions', None, agent_only_admin, book_only_admin),
            ('GET', '/admin/reviews', None, book_only_admin, agent_only_admin),
            ('GET', '/admin/inspections', None, book_only_admin, pay_only_admin),
            ('GET', f'/inspections/new/{booking.booking_ref}', None, book_only_admin, pay_only_admin),
        ]

        # 1. Missing profile, inactive profile, zero-permission profile, and wrong-domain admin MUST be denied 403
        for method, path, data, _, wrong_admin in domain_routes:
            for denied_user in (no_prof_admin, self.admin_inactive, zero_perm_admin, wrong_admin):
                self._login(denied_user)
                resp = self.client.open(path, method=method, data=data, headers=json_hdr)
                self.assertEqual(resp.status_code, 403, f'Expected 403 for {denied_user.email} on {method} {path}, got {resp.status_code}')

        # Verify state mutations were NOT executed by unauthorised admins
        self.assertEqual(Payment.query.get(pending_pay.payment_id).status, 'pending')
        self.assertEqual(CorporateEnquiry.query.get(enq.enquiry_id).status, 'new')
        self.assertEqual(float(Apartment.query.get(self.apt.apartment_id).price_per_night), 120000.00)

        # 1b. Price updates are strictly SuperAdmin-only (even apartment-permission Admin is 403 denied)
        for denied_price_user in (no_prof_admin, self.admin_inactive, zero_perm_admin, book_only_admin, apt_only_admin):
            self._login(denied_price_user)
            resp_price = self.client.post(
                f'/admin/apartments/{self.apt.apartment_id}/price',
                data={'price_per_night': '130000'},
                headers=json_hdr,
            )
            self.assertEqual(resp_price.status_code, 403)
        self.assertEqual(float(Apartment.query.get(self.apt.apartment_id).price_per_night), 120000.00)

        # 2. Multi-permission route: inspection approval (creates Refund) requires BOTH bookings AND payments
        self._login(book_only_admin)
        self.assertEqual(self.client.post(f'/admin/inspections/{insp.inspection_id}/approve', headers=json_hdr).status_code, 403)
        self.assertEqual(Inspection.query.get(insp.inspection_id).approval_status, 'pending')

        # 3. Authorised domain Admins & SuperAdmin succeed
        self._login(apt_only_admin)
        self.assertEqual(self.client.get('/admin/apartments/gallery').status_code, 200)

        self._login(self.superadmin)
        self.assertEqual(
            self.client.post(f'/admin/apartments/{self.apt.apartment_id}/price', data={'price_per_night': '125000'}).status_code,
            302
        )
        self.assertEqual(float(Apartment.query.get(self.apt.apartment_id).price_per_night), 125000.00)

        self._login(book_only_admin)
        self.assertEqual(self.client.get('/admin/bookings').status_code, 200)
        self.assertEqual(self.client.get('/admin/corporate').status_code, 200)
        self.assertEqual(self.client.get('/admin/reviews').status_code, 200)
        self.assertEqual(self.client.get('/admin/inspections').status_code, 200)

        self._login(agent_only_admin)
        self.assertEqual(self.client.get('/admin/agents').status_code, 200)
        self.assertEqual(self.client.get('/admin/commissions').status_code, 200)

        # 4. Revoking permission takes effect immediately on the very next request
        _, ok_rev, _ = AdminPermissionService.update_admin_permissions(
            target_user_id=book_only_admin.user_id,
            authorising_user=self.superadmin,
            permissions_map={'can_manage_bookings': False},
            reason='Immediate revocation test'
        )
        self.assertTrue(ok_rev)
        self._login(book_only_admin)
        self.assertEqual(self.client.get('/admin/bookings', headers=json_hdr).status_code, 403)
        self.assertEqual(self.client.get('/admin/corporate', headers=json_hdr).status_code, 403)

        # 5. SuperAdmin retains authorised access across domains
        self._login(self.superadmin)
        for path in ('/admin/bookings', '/admin/corporate', '/admin/agents', '/admin/commissions', '/admin/reviews', '/admin/inspections'):
            self.assertEqual(self.client.get(path).status_code, 200, f'SuperAdmin failed on {path}')

    # =========================================================================
    # 10. DEFECT 2: CORPORATE ASSIGNMENT ISOLATION IN ADMIN BOOKINGS ROUTES
    # =========================================================================

    def test_15_corporate_assignment_isolation_enforced_in_admin_bookings_list_export_and_status(self):
        from app.models import CorporateAuditLog

        assigned_admin = self._make_user('Assigned Booking Admin', 'corp_book_owner@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(
            user_id=assigned_admin.user_id,
            can_manage_bookings=True,
            can_manage_payments=True,
            is_active=True
        ))
        db.session.flush()

        # One regular booking + one corporate booking exclusively assigned to `assigned_admin`
        reg_booking, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=105, verified=True)
        corp_booking, _, _ = self._create_booking_with_receipt(self.cust_b, day_offset=110, verified=True)
        corp_booking.source = 'corporate'
        corp_booking.guest_email = 'secret.exec@isolatedcorp.test'
        enq = CorporateEnquiry(
            company_name='Isolated Corp Ltd',
            contact_person='Secret Exec',
            phone='08077778888',
            email='secret.exec@isolatedcorp.test',
            check_in=corp_booking.check_in,
            check_out=corp_booking.check_out,
            booking_id=corp_booking.booking_id,
            assigned_to=assigned_admin.user_id,
            status='confirmed'
        )
        db.session.add(enq)
        db.session.commit()

        # Unassigned Admin (even with full bookings + payments permissions)
        self._login(self.admin_ok)

        # 1. GET /admin/bookings filters out assigned corporate booking
        r_list = self.client.get('/admin/bookings')
        self.assertEqual(r_list.status_code, 200)
        list_html = r_list.get_data(as_text=True)
        self.assertIn(reg_booking.booking_ref, list_html)
        self.assertNotIn(corp_booking.booking_ref, list_html)
        self.assertNotIn('secret.exec@isolatedcorp.test', list_html)

        # 2. GET /admin/bookings/export filters out assigned corporate booking
        r_exp = self.client.get('/admin/bookings/export')
        self.assertEqual(r_exp.status_code, 200)
        csv_text = r_exp.get_data(as_text=True)
        self.assertIn(reg_booking.booking_ref, csv_text)
        self.assertNotIn(corp_booking.booking_ref, csv_text)
        self.assertNotIn('secret.exec@isolatedcorp.test', csv_text)

        # 3. POST /admin/bookings/<id>/status MUST deny cross-admin mutation and log durable audit
        r_stat = self.client.post(
            f'/admin/bookings/{corp_booking.booking_id}/status',
            data={'status': 'cancelled'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_stat.status_code, 403)
        self.assertEqual(Booking.query.get(corp_booking.booking_id).status, 'confirmed')
        self.assertIsNotNone(AuditLog.query.filter_by(action='UPDATE_BOOKING_STATUS_DENIED', user_id=self.admin_ok.user_id).first())
        self.assertIsNotNone(CorporateAuditLog.query.filter_by(enquiry_id=enq.enquiry_id, action='UPDATE_BOOKING_STATUS_DENIED').first())

        # 4. Assigned Admin CAN view, export, and update their assigned corporate booking
        self._login(assigned_admin)
        self.assertIn(corp_booking.booking_ref, self.client.get('/admin/bookings').get_data(as_text=True))
        self.assertIn(corp_booking.booking_ref, self.client.get('/admin/bookings/export').get_data(as_text=True))
        r_ok_stat = self.client.post(
            f'/admin/bookings/{corp_booking.booking_id}/status',
            data={'status': 'checked_in'}
        )
        self.assertEqual(r_ok_stat.status_code, 302)
        self.assertEqual(Booking.query.get(corp_booking.booking_id).status, 'checked_in')

        # 5. SuperAdmin retains full visibility across all bookings and exports
        self._login(self.superadmin)
        self.assertIn(corp_booking.booking_ref, self.client.get('/admin/bookings').get_data(as_text=True))
        self.assertIn(corp_booking.booking_ref, self.client.get('/admin/bookings/export').get_data(as_text=True))

    # =========================================================================
    # 11. DEFECT 3: POST /bookings/detail/<ref> REQUIRES PAYMENT PERMISSION
    # =========================================================================

    def test_16_booking_detail_post_requires_payment_permission_for_admins_and_preserves_customer_flow(self):
        from unittest.mock import patch

        booking, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=118, verified=False)
        Payment.query.filter_by(booking_id=booking.booking_id).delete()
        db.session.commit()

        # 1. Admin with can_manage_bookings=True ONLY (can_manage_payments=False)
        self._login(self.admin_no_pay)
        self.assertEqual(self.client.get(f'/bookings/detail/{booking.booking_ref}').status_code, 200)

        with patch('app.services.PaymentService.initialize_paystack_payment') as mock_paystack:
            r_ps = self.client.post(
                f'/bookings/detail/{booking.booking_ref}',
                data={'payment_method': 'paystack'},
                headers={'Accept': 'application/json'}
            )
            self.assertEqual(r_ps.status_code, 403)
            mock_paystack.assert_not_called()

        r_bt = self.client.post(
            f'/bookings/detail/{booking.booking_ref}',
            data={
                'payment_method': 'bank_transfer',
                'payment_proof': (io.BytesIO(self._make_png_bytes('PNG')), 'denied.png', 'image/png'),
            },
            content_type='multipart/form-data'
        )
        self.assertEqual(r_bt.status_code, 403)
        self.assertEqual(Payment.query.filter_by(booking_id=booking.booking_id).count(), 0)
        self.assertIsNotNone(
            AuditLog.query.filter_by(action='BOOKING_PAYMENT_ACTION_DENIED', user_id=self.admin_no_pay.user_id).first()
        )

        # 2. Admin with BOTH bookings and payments permissions succeeds
        self._login(self.admin_ok)
        r_adm_ok = self.client.post(
            f'/bookings/detail/{booking.booking_ref}',
            data={
                'payment_method': 'bank_transfer',
                'payment_proof': (io.BytesIO(self._make_png_bytes('PNG')), 'adm_ok.png', 'image/png'),
            },
            content_type='multipart/form-data'
        )
        self.assertEqual(r_adm_ok.status_code, 302)
        self.assertEqual(Payment.query.filter_by(booking_id=booking.booking_id, payment_method='bank_transfer').count(), 1)

        # 3. Owning Customer payment upload workflow remains completely functional
        booking_c, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=124, verified=False)
        Payment.query.filter_by(booking_id=booking_c.booking_id).delete()
        db.session.commit()
        self._login(self.cust_a)
        r_cust_ok = self.client.post(
            f'/bookings/detail/{booking_c.booking_ref}',
            data={
                'payment_method': 'bank_transfer',
                'payment_proof': (io.BytesIO(self._make_png_bytes('PNG')), 'cust_ok.png', 'image/png'),
            },
            content_type='multipart/form-data'
        )
        self.assertEqual(r_cust_ok.status_code, 302)
        self.assertEqual(Payment.query.filter_by(booking_id=booking_c.booking_id, payment_method='bank_transfer').count(), 1)

    # =========================================================================
    # 12. DEFECT 4: FAIL-CLOSED SENSITIVE READS & ATOMIC PERMISSION AUDITS
    # =========================================================================

    def test_17_sensitive_reads_and_permission_changes_fail_closed_when_audit_persistence_fails(self):
        from unittest.mock import patch
        from werkzeug.datastructures import FileStorage
        from app.services import AdminPermissionService

        booking, pay, rcpt = self._create_booking_with_receipt(self.cust_a, day_offset=132, verified=True)
        fs = FileStorage(io.BytesIO(self._make_png_bytes('PNG')), filename='audit_fail_proof.png', content_type='image/png')
        rel, _, err = PaymentService.validate_and_save_payment_proof(fs, booking_ref=booking.booking_ref)
        self.assertIsNone(err)
        pay.payment_proof_path = rel
        db.session.commit()

        # 1. When durable audit persistence fails, sensitive Admin reads MUST return 503 and withhold content
        self._login(self.admin_ok)
        with patch('app.services.AuditService.record_durable_audit_event', return_value=False):
            r_ap = self.client.get(f'/admin/payments/{pay.payment_id}/proof')
            self.assertEqual(r_ap.status_code, 503)
            self.assertNotIn(b'\x89PNG', r_ap.data)
            self.assertIn('no-store', r_ap.headers.get('Cache-Control', ''))

            r_pp = self.client.get(f'/payments/{pay.payment_id}/proof')
            self.assertEqual(r_pp.status_code, 503)
            self.assertNotIn(b'\x89PNG', r_pp.data)

            r_rc = self.client.get(f'/receipts/{rcpt.receipt_number}')
            self.assertEqual(r_rc.status_code, 503)
            self.assertNotIn(rcpt.receipt_number, r_rc.get_data(as_text=True))

            r_bd = self.client.get(f'/bookings/detail/{booking.booking_ref}')
            self.assertEqual(r_bd.status_code, 503)
            self.assertNotIn(booking.booking_ref, r_bd.get_data(as_text=True))

            r_bs = self.client.get(f'/bookings/api/summary/{booking.booking_ref}')
            self.assertEqual(r_bs.status_code, 503)
            self.assertNotIn('total_payable_online', r_bs.get_json())

            r_suc = self.client.get(f'/bookings/success/{booking.booking_ref}')
            self.assertEqual(r_suc.status_code, 503)
            self.assertNotIn(booking.booking_ref, r_suc.get_data(as_text=True))

        # 2. When audit succeeds normally, authorised reads succeed with acting officer attribution
        self.assertEqual(self.client.get(f'/admin/payments/{pay.payment_id}/proof').status_code, 200)
        self.assertEqual(self.client.get(f'/receipts/{rcpt.receipt_number}').status_code, 200)
        self.assertEqual(self.client.get(f'/bookings/detail/{booking.booking_ref}').status_code, 200)

        # 3. Permission changes MUST roll back atomically if AuditLog persistence fails
        target = self._make_user('Atomic Rollback Admin', 'atomic_audit@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(
            user_id=target.user_id,
            can_manage_bookings=False,
            can_manage_payments=False,
            can_manage_apartments=False,
            can_manage_agents=False,
            is_active=True
        ))
        db.session.commit()

        with patch('app.services.AuditService.add_audit_log', side_effect=RuntimeError('Simulated audit write failure')):
            prof, ok, _ = AdminPermissionService.update_admin_permissions(
                target_user_id=target.user_id,
                authorising_user=self.superadmin,
                permissions_map={'can_manage_payments': True},
                reason='Must roll back on audit failure'
            )
            self.assertFalse(ok)
            self.assertIsNone(prof)

        refreshed_prof = Admin.query.filter_by(user_id=target.user_id).first()
        self.assertFalse(refreshed_prof.can_manage_payments)

    # =========================================================================
    # 13. DEFECT 5: SEPARATE ACCOUNT REACTIVATION FROM PROFILE REACTIVATION
    # =========================================================================

    def test_18_account_reactivation_keeps_suspended_profile_inactive_and_protects_superadmin(self):
        from app.models import SuperAdminActionLog

        ops_admin = self._make_user('Lifecycle Admin', 'lifecycle_d5@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(
            user_id=ops_admin.user_id,
            can_manage_bookings=True,
            can_manage_payments=True,
            is_active=True
        ))
        other_super = self._make_user('Second SuperAdmin', 'super2_d5@batch1.test', self.r_super.role_id)
        db.session.add(SuperAdmin(user_id=other_super.user_id))
        db.session.commit()

        json_hdr = {'Accept': 'application/json'}

        # 1. SuperAdmin suspends Admin's profile separately
        self._login(self.superadmin)
        r_susp_prof = self.client.post(
            f'/superadmin/admins/{ops_admin.user_id}/permissions',
            json={'is_active': False, 'reason': 'Temporary operational hold'},
            headers=json_hdr
        )
        self.assertEqual(r_susp_prof.status_code, 200)
        self.assertFalse(Admin.query.filter_by(user_id=ops_admin.user_id).first().is_active)

        # Suspended profile is denied even though account status='active' and can_manage_bookings=True
        self._login(ops_admin)
        self.assertEqual(self.client.get('/admin/bookings', headers=json_hdr).status_code, 403)

        # 2. SuperAdmin suspends then reactivates the USER ACCOUNT via /status
        self._login(self.superadmin)
        self.assertEqual(
            self.client.post(f'/superadmin/admins/{ops_admin.user_id}/status', data={'status': 'suspended'}, headers=json_hdr).status_code,
            200
        )
        r_react = self.client.post(
            f'/superadmin/admins/{ops_admin.user_id}/status',
            data={'status': 'active'},
            headers=json_hdr
        )
        self.assertEqual(r_react.status_code, 200)
        self.assertEqual(r_react.get_json()['account_status'], 'active')
        self.assertFalse(r_react.get_json()['profile_active'])

        # Account is active, but Admin profile MUST remain inactive and operational access MUST remain denied!
        self.assertEqual(User.query.get(ops_admin.user_id).status, 'active')
        self.assertFalse(Admin.query.filter_by(user_id=ops_admin.user_id).first().is_active)
        self._login(ops_admin)
        self.assertEqual(self.client.get('/admin/bookings', headers=json_hdr).status_code, 403)

        # 3. Explicit SuperAdmin profile reactivation restores operational access
        self._login(self.superadmin)
        r_prof_on = self.client.post(
            f'/superadmin/admins/{ops_admin.user_id}/permissions',
            json={'is_active': True, 'reason': 'Explicitly cleared after review'},
            headers=json_hdr
        )
        self.assertEqual(r_prof_on.status_code, 200)
        self.assertTrue(Admin.query.filter_by(user_id=ops_admin.user_id).first().is_active)

        self._login(ops_admin)
        self.assertEqual(self.client.get('/admin/bookings').status_code, 200)

        # 4. SuperAdmin account-status route MUST refuse suspending another SuperAdmin
        self._login(self.superadmin)
        r_sa_block = self.client.post(
            f'/superadmin/admins/{other_super.user_id}/status',
            data={'status': 'suspended'},
            headers=json_hdr
        )
        self.assertEqual(r_sa_block.status_code, 403)
        self.assertEqual(User.query.get(other_super.user_id).status, 'active')
        self.assertIsNotNone(AuditLog.query.filter_by(action='ADMIN_STATUS_CHANGE_DENIED', user_id=self.superadmin.user_id).first())
        self.assertIsNotNone(
            SuperAdminActionLog.query.filter_by(
                superadmin_id=self.superadmin.user_id,
                target_admin_id=ops_admin.user_id,
                action_type='ADMIN_STATUS_ACTIVE'
            ).first()
        )

    # =========================================================================
    # 14. SO-01: INSPECTION CORPORATE-ASSIGNMENT ISOLATION
    # =========================================================================

    def test_19_so01_inspection_corporate_assignment_isolation_across_read_write_and_export(self):
        from app.models import CorporateAuditLog, Inspection, Refund

        assigned_admin = self._make_user('Assigned Insp Admin', 'insp_owner_so01@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(
            user_id=assigned_admin.user_id,
            can_manage_bookings=True,
            can_manage_payments=True,
            is_active=True
        ))
        db.session.flush()

        reg_booking, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=142, verified=True)
        corp_booking, _, _ = self._create_booking_with_receipt(self.cust_b, day_offset=148, verified=True)
        corp_booking.source = 'corporate'
        corp_booking.guest_name = 'Hidden Corp VIP'
        corp_booking.guest_email = 'hidden.vip@so01corp.test'
        enq = CorporateEnquiry(
            company_name='SO01 Isolated Corp',
            contact_person='Hidden Corp VIP',
            phone='08012349999',
            email='hidden.vip@so01corp.test',
            check_in=corp_booking.check_in,
            check_out=corp_booking.check_out,
            booking_id=corp_booking.booking_id,
            assigned_to=assigned_admin.user_id,
            status='confirmed'
        )
        reg_insp = Inspection(booking_id=reg_booking.booking_id, inspector_id=self.admin_ok.user_id, approval_status='pending')
        corp_insp = Inspection(booking_id=corp_booking.booking_id, inspector_id=assigned_admin.user_id, approval_status='pending')
        db.session.add_all([enq, reg_insp, corp_insp])
        db.session.commit()

        # 1. Unassigned Admin (has bookings + payments perms) MUST NOT see, export, submit, or approve assigned corporate inspection
        self._login(self.admin_ok)
        r_list = self.client.get('/admin/inspections')
        self.assertEqual(r_list.status_code, 200)
        list_html = r_list.get_data(as_text=True)
        self.assertIn(reg_booking.booking_ref, list_html)
        self.assertNotIn(corp_booking.booking_ref, list_html)
        self.assertNotIn('Hidden Corp VIP', list_html)

        r_exp = self.client.get('/admin/inspections/export')
        self.assertEqual(r_exp.status_code, 200)
        exp_csv = r_exp.get_data(as_text=True)
        self.assertIn(reg_booking.booking_ref, exp_csv)
        self.assertNotIn(corp_booking.booking_ref, exp_csv)
        self.assertNotIn('Hidden Corp VIP', exp_csv)

        insp_count_before = Inspection.query.count()
        r_sub = self.client.post(
            '/admin/inspections/submit',
            data={'booking_id': str(corp_booking.booking_id), 'damage_found': 'true', 'estimated_repair_cost': '25000'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_sub.status_code, 403)
        self.assertEqual(Inspection.query.count(), insp_count_before)
        self.assertIsNotNone(AuditLog.query.filter_by(action='INSPECTION_SUBMIT_DENIED', user_id=self.admin_ok.user_id).first())
        self.assertIsNotNone(CorporateAuditLog.query.filter_by(enquiry_id=enq.enquiry_id, action='INSPECTION_SUBMIT_DENIED').first())

        r_app = self.client.post(
            f'/admin/inspections/{corp_insp.inspection_id}/approve',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_app.status_code, 403)
        self.assertEqual(Inspection.query.get(corp_insp.inspection_id).approval_status, 'pending')
        self.assertEqual(Refund.query.filter_by(booking_id=corp_booking.booking_id).count(), 0)
        self.assertIsNotNone(AuditLog.query.filter_by(action='INSPECTION_APPROVE_DENIED', user_id=self.admin_ok.user_id).first())
        self.assertIsNotNone(CorporateAuditLog.query.filter_by(enquiry_id=enq.enquiry_id, action='INSPECTION_APPROVE_DENIED').first())

        # 2. Assigned Admin CAN view, export, submit, and approve/refund their assigned corporate booking
        self._login(assigned_admin)
        self.assertIn(corp_booking.booking_ref, self.client.get('/admin/inspections').get_data(as_text=True))
        self.assertIn(corp_booking.booking_ref, self.client.get('/admin/inspections/export').get_data(as_text=True))
        self.assertEqual(
            self.client.post(f'/admin/inspections/{corp_insp.inspection_id}/approve').status_code,
            302
        )
        self.assertEqual(Inspection.query.get(corp_insp.inspection_id).approval_status, 'approved')
        self.assertEqual(Refund.query.filter_by(booking_id=corp_booking.booking_id).count(), 1)

        # 3. SuperAdmin retains full visibility across all inspections and exports
        self._login(self.superadmin)
        self.assertIn(corp_booking.booking_ref, self.client.get('/admin/inspections').get_data(as_text=True))
        self.assertIn(corp_booking.booking_ref, self.client.get('/admin/inspections/export').get_data(as_text=True))

    # =========================================================================
    # 15. SO-02: SUPERADMIN TARGET PROTECTION & AUDITABLE RESET / DELETE
    # =========================================================================

    def test_20_so02_superadmin_target_protection_and_auditable_password_reset_and_deletion(self):
        from unittest.mock import patch
        from app.models import SuperAdminActionLog
        from app.services import AdminPermissionService

        other_super = self._make_user('Protected SuperAdmin', 'sa_target_so02@batch1.test', self.r_super.role_id)
        db.session.add(SuperAdmin(user_id=other_super.user_id))
        target_admin = self._make_user('Removable Admin', 'removable_so02@batch1.test', self.r_admin.role_id)
        db.session.commit()

        # Provision profile so target_admin also has an existing Admin row + prior SuperAdminActionLog
        _, ok_prov, _ = AdminPermissionService.provision_admin_profile(
            target_user_id=target_admin.user_id,
            authorising_user=self.superadmin,
            reason='Initial provisioning prior to SO-02 lifecycle test'
        )
        self.assertTrue(ok_prov)
        json_hdr = {'Accept': 'application/json'}

        # 1. Ordinary Admin cannot invoke reset_password or delete
        self._login(self.admin_ok)
        self.assertEqual(
            self.client.post(f'/superadmin/admins/{target_admin.user_id}/reset_password', data={'password': 'Hacked123!'}, headers=json_hdr).status_code,
            403
        )
        self.assertEqual(
            self.client.post(f'/superadmin/admins/{target_admin.user_id}/delete', headers=json_hdr).status_code,
            403
        )

        # 2. SuperAdmin CANNOT reset password of or delete another SuperAdmin (or self)
        self._login(self.superadmin)
        self.assertEqual(
            self.client.post(f'/superadmin/admins/{other_super.user_id}/reset_password', data={'password': 'NewPass999!'}, headers=json_hdr).status_code,
            403
        )
        self.assertTrue(User.query.get(other_super.user_id).check_password('StrongPass123!'))
        self.assertIsNotNone(AuditLog.query.filter_by(action='ADMIN_PASSWORD_RESET_DENIED', user_id=self.superadmin.user_id).first())

        self.assertEqual(
            self.client.post(f'/superadmin/admins/{other_super.user_id}/delete', headers=json_hdr).status_code,
            403
        )
        self.assertIsNotNone(User.query.get(other_super.user_id))

        self.assertEqual(
            self.client.post(f'/superadmin/admins/{self.superadmin.user_id}/delete', headers=json_hdr).status_code,
            403
        )
        self.assertIsNotNone(User.query.get(self.superadmin.user_id))

        # 3. Password reset rolls back cleanly if audit fails, succeeds atomically otherwise
        with patch('app.services.AuditService.add_audit_log', side_effect=RuntimeError('Simulated audit failure')):
            r_pw_fail = self.client.post(
                f'/superadmin/admins/{target_admin.user_id}/reset_password',
                data={'password': 'ShouldRollback1!'},
                headers=json_hdr
            )
            self.assertEqual(r_pw_fail.status_code, 503)
        self.assertTrue(User.query.get(target_admin.user_id).check_password('StrongPass123!'))

        r_pw_ok = self.client.post(
            f'/superadmin/admins/{target_admin.user_id}/reset_password',
            data={'password': 'RotatedPass123!', 'reason': 'Scheduled credential rotation'},
            headers=json_hdr
        )
        self.assertEqual(r_pw_ok.status_code, 200)
        self.assertTrue(User.query.get(target_admin.user_id).check_password('RotatedPass123!'))
        self.assertIsNotNone(
            SuperAdminActionLog.query.filter_by(
                superadmin_id=self.superadmin.user_id,
                target_admin_id=target_admin.user_id,
                action_type='ADMIN_PASSWORD_RESET'
            ).first()
        )
        self.assertIsNotNone(AuditLog.query.filter_by(action='ADMIN_PASSWORD_RESET', user_id=self.superadmin.user_id).first())

        # 4. Account with prior SuperAdminActionLog history (provisioning + password reset)
        #    MUST be blocked with 409 Conflict under NEW-01 (history preserved, never detached).
        r_del_hist = self.client.post(f'/superadmin/admins/{target_admin.user_id}/delete', headers=json_hdr)
        self.assertEqual(r_del_hist.status_code, 409)
        self.assertIn('deactivat', r_del_hist.get_json()['message'].lower())
        self.assertIsNotNone(User.query.get(target_admin.user_id))
        self.assertIsNotNone(Admin.query.filter_by(user_id=target_admin.user_id).first())
        self.assertIsNotNone(
            SuperAdminActionLog.query.filter_by(
                target_admin_id=target_admin.user_id,
                action_type='ADMIN_PASSWORD_RESET'
            ).first()
        )

        # 5. Genuinely unused Admin (zero historical/operational references):
        #    deletion rolls back cleanly if audit fails (503) and succeeds atomically otherwise (200)
        unused_admin = self._make_user('Unused Removable Admin', 'unused_so02@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(user_id=unused_admin.user_id, is_active=True))
        db.session.commit()
        unused_id = unused_admin.user_id

        with patch('app.services.AuditService.add_audit_log', side_effect=RuntimeError('Simulated delete audit failure')):
            r_del_fail = self.client.post(f'/superadmin/admins/{unused_id}/delete', headers=json_hdr)
            self.assertEqual(r_del_fail.status_code, 503)
        self.assertIsNotNone(User.query.get(unused_id))

        r_del_ok = self.client.post(
            f'/superadmin/admins/{unused_id}/delete',
            data={'reason': 'Offboarding unused account'},
            headers=json_hdr
        )
        self.assertEqual(r_del_ok.status_code, 200)
        self.assertIsNone(User.query.get(unused_id))
        self.assertIsNone(Admin.query.filter_by(user_id=unused_id).first())

        # Durable deletion records survive with target identity preserved
        del_sa_log = SuperAdminActionLog.query.filter_by(
            superadmin_id=self.superadmin.user_id,
            action_type='ADMIN_ACCOUNT_DELETED'
        ).first()
        self.assertIsNotNone(del_sa_log)
        self.assertIsNone(del_sa_log.target_admin_id)
        self.assertIn(f'#{unused_id}', del_sa_log.reason)
        self.assertIn('unused_so02@batch1.test', del_sa_log.reason)

        del_audit = AuditLog.query.filter_by(action='ADMIN_ACCOUNT_DELETED', user_id=self.superadmin.user_id).first()
        self.assertIsNotNone(del_audit)
        self.assertIn(f'#{unused_id}', del_audit.description)

    # =========================================================================
    # 16. SO-03: can_override ON ORDINARY ADMIN CANNOT ESCALATE TO SUPERADMIN
    # =========================================================================

    def test_21_so03_can_override_on_ordinary_admin_cannot_escalate_to_superadmin(self):
        from app.services import AdminPermissionService

        # Simulate misconfigured hierarchy-3 Admin role with can_override=True
        r_admin_override = Role(role_name='AdminWithOverride', hierarchy_level=3, can_override=True)
        db.session.add(r_admin_override)
        db.session.flush()

        tricky_admin = self._make_user('Override Admin', 'override_admin_so03@batch1.test', r_admin_override.role_id)
        db.session.add(Admin(
            user_id=tricky_admin.user_id,
            can_manage_bookings=False,
            can_manage_payments=False,
            can_manage_apartments=False,
            can_manage_agents=False,
            is_active=True
        ))

        corp_booking, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=156, verified=True)
        corp_booking.source = 'corporate'
        enq = CorporateEnquiry(
            company_name='SO03 Corp',
            contact_person='Exec',
            phone='08044445555',
            email='exec@so03corp.test',
            check_in=corp_booking.check_in,
            check_out=corp_booking.check_out,
            booking_id=corp_booking.booking_id,
            assigned_to=self.admin_ok.user_id,
            status='confirmed'
        )
        db.session.add(enq)
        db.session.commit()

        json_hdr = {'Accept': 'application/json'}
        self._login(tricky_admin)

        # 1. Must NOT access SuperAdmin routes or permission-delegation endpoints
        self.assertEqual(self.client.get('/superadmin/', headers=json_hdr).status_code, 403)
        self.assertEqual(self.client.get('/superadmin/admins', headers=json_hdr).status_code, 403)
        self.assertEqual(self.client.get('/admin/reports/export?type=revenue', headers=json_hdr).status_code, 403)
        self.assertEqual(
            self.client.post(
                f'/superadmin/admins/{self.admin_ok.user_id}/permissions',
                json={'can_manage_payments': True},
                headers=json_hdr
            ).status_code,
            403
        )
        _, ok_svc, _ = AdminPermissionService.update_admin_permissions(
            target_user_id=self.admin_ok.user_id,
            authorising_user=tricky_admin,
            permissions_map={'can_manage_apartments': True}
        )
        self.assertFalse(ok_svc)

        # 2. Must NOT bypass granular Admin permissions
        self.assertEqual(self.client.get('/admin/bookings', headers=json_hdr).status_code, 403)
        self.assertEqual(self.client.get(f'/bookings/detail/{corp_booking.booking_ref}', headers=json_hdr).status_code, 403)

        # 3. Even after legitimate SuperAdmin grants can_manage_bookings, must NOT bypass corporate isolation
        _, ok_grant, _ = AdminPermissionService.update_admin_permissions(
            target_user_id=tricky_admin.user_id,
            authorising_user=self.superadmin,
            permissions_map={'can_manage_bookings': True},
            reason='Legitimate booking grant'
        )
        self.assertTrue(ok_grant)
        self._login(tricky_admin)
        self.assertEqual(self.client.get(f'/bookings/detail/{corp_booking.booking_ref}', headers=json_hdr).status_code, 403)
        self.assertNotIn(corp_booking.booking_ref, self.client.get('/admin/bookings/export').get_data(as_text=True))

        # 4. Valid active SuperAdmin retains full legitimate access
        self._login(self.superadmin)
        self.assertEqual(self.client.get('/superadmin/admins').status_code, 200)
        self.assertEqual(self.client.get(f'/bookings/detail/{corp_booking.booking_ref}').status_code, 200)

    # =========================================================================
    # 17. SO-04: ADMIN LOGIN & SUPERADMIN 2FA ACTIVE-STATUS ENFORCEMENT
    # =========================================================================

    def test_22_so04_admin_login_and_superadmin_2fa_enforce_active_status_and_admin_profile(self):
        from unittest.mock import patch
        from app.models import SuperadminOTP

        no_prof_admin = self._make_user('No Profile Login', 'noprof_login_so04@batch1.test', self.r_admin.role_id)
        susp_super = self._make_user('Suspended SA', 'susp_sa_so04@batch1.test', self.r_super.role_id, status='suspended')
        db.session.add(SuperAdmin(user_id=susp_super.user_id))
        db.session.commit()

        # 1. Suspended Admin, inactive-profile Admin, missing-profile Admin, and suspended SuperAdmin all rejected at /admin/login
        for bad_user in (self.admin_suspended, self.admin_inactive, no_prof_admin, susp_super):
            self._logout()
            resp = self.client.post(
                '/admin/login',
                data={'email': bad_user.email, 'password': 'StrongPass123!'},
                follow_redirects=False
            )
            self.assertEqual(resp.status_code, 200, f'Expected login refusal for {bad_user.email}')
            self.assertIn('Invalid administrative credentials or insufficient privileges.', resp.get_data(as_text=True))
            with self.client.session_transaction() as sess:
                self.assertNotIn('_user_id', sess)
                self.assertNotIn('2fa_pending_user_id', sess)

        self.assertEqual(SuperadminOTP.query.filter_by(user_id=susp_super.user_id).count(), 0)
        self.assertGreaterEqual(AuditLog.query.filter_by(action='ADMIN_LOGIN_DENIED').count(), 4)

        # 2. Active ordinary Admin with active Admin profile logs in cleanly
        self._logout()
        r_ok_adm = self.client.post(
            '/admin/login',
            data={'email': self.admin_ok.email, 'password': 'StrongPass123!'},
            follow_redirects=False
        )
        self.assertEqual(r_ok_adm.status_code, 302)
        self.assertTrue(r_ok_adm.headers['Location'].endswith('/admin/'))

        # 3. SuperAdmin suspended BETWEEN password verification and 2FA verification MUST NOT complete login
        self._logout()
        live_sa = self._make_user('Live SA 2FA', 'live_sa_so04@batch1.test', self.r_super.role_id)
        db.session.add(SuperAdmin(user_id=live_sa.user_id))
        db.session.commit()

        with patch('app.services.EmailService.send_email', return_value=(True, 'sent')):
            r_sa_pw = self.client.post(
                '/admin/login',
                data={'email': live_sa.email, 'password': 'StrongPass123!'},
                follow_redirects=False
            )
        self.assertEqual(r_sa_pw.status_code, 302)
        self.assertIn('/admin/superadmin/2fa', r_sa_pw.headers['Location'])

        # Suspend SuperAdmin before 2FA submit
        live_sa.status = 'suspended'
        db.session.commit()
        with patch('app.services.Superadmin2FAService.verify_otp', return_value=(True, 'verified')):
            r_2fa_susp = self.client.post(
                '/admin/superadmin/2fa/verify',
                data={'otp_code': '123456'},
                follow_redirects=False
            )
            self.assertEqual(r_2fa_susp.status_code, 302)
            self.assertIn('/admin/login', r_2fa_susp.headers['Location'])
            with self.client.session_transaction() as sess:
                self.assertNotIn('_user_id', sess)
        self.assertIsNotNone(AuditLog.query.filter_by(action='SUPERADMIN_2FA_DENIED', user_id=live_sa.user_id).first())

        # 4. Active SuperAdmin completes Password -> Email OTP -> Google Authenticator TOTP cleanly
        live_sa.status = 'active'
        db.session.commit()
        SuperadminOTP.query.filter_by(user_id=live_sa.user_id).delete()
        db.session.commit()

        with patch('app.services.EmailService.send_email', return_value=(True, 'sent')):
            self.client.post('/admin/login', data={'email': live_sa.email, 'password': 'StrongPass123!'})
        with patch('app.services.Superadmin2FAService.verify_otp', return_value=(True, 'verified')):
            with patch('app.services.SuperadminTOTPService.is_enrolled', return_value=True):
                r_2fa_ok = self.client.post(
                    '/admin/superadmin/2fa/verify',
                    data={'otp_code': '123456'},
                    follow_redirects=False
                )
                # Email OTP alone MUST NOT establish _user_id; advances to Stage 3 TOTP
                self.assertEqual(r_2fa_ok.status_code, 302)
                self.assertIn('/admin/superadmin/totp/verify', r_2fa_ok.headers['Location'])
                with self.client.session_transaction() as sess:
                    self.assertNotIn('_user_id', sess)

        with patch('app.services.SuperadminTOTPService.is_enrolled', return_value=True):
            with patch('app.services.SuperadminTOTPService.verify_totp', return_value=(True, 'verified')):
                r_totp_ok = self.client.post(
                    '/admin/superadmin/totp/verify',
                    data={'totp_code': '654321'},
                    follow_redirects=False
                )
                self.assertEqual(r_totp_ok.status_code, 302)
                self.assertIn('/superadmin/', r_totp_ok.headers['Location'])
                with self.client.session_transaction() as sess:
                    self.assertEqual(sess.get('_user_id'), str(live_sa.user_id))

    # =========================================================================
    # 18. SO-05: ADMIN PAYSTACK AUDIT, ATOMIC VERIFY & CSV EXPORT PROTECTION
    # =========================================================================

    def test_23_so05_admin_paystack_audit_atomic_bank_verify_and_csv_export_protection(self):
        from unittest.mock import patch
        from werkzeug.datastructures import FileStorage
        from app.models import Agent, Commission, Inspection, Review

        # A. Admin Paystack initiation: fail closed 503 on audit failure, succeed with acting officer audit otherwise
        booking, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=166, verified=False)
        self._login(self.admin_ok)
        with patch('app.services.AuditService.record_durable_audit_event', return_value=False):
            with patch('app.services.PaymentService.initialize_paystack_payment') as mock_init:
                r_ps_503 = self.client.post(
                    f'/payments/paystack/initialize/{booking.booking_ref}',
                    headers={'Accept': 'application/json'}
                )
                self.assertEqual(r_ps_503.status_code, 503)
                mock_init.assert_not_called()

        with patch('app.services.PaymentService.initialize_paystack_payment', return_value=({'success': True, 'authorization_url': 'https://checkout.paystack.com/test'}, 'ok')):
            r_ps_ok = self.client.post(
                f'/payments/paystack/initialize/{booking.booking_ref}',
                headers={'Accept': 'application/json'}
            )
            self.assertEqual(r_ps_ok.status_code, 200)
        init_log = AuditLog.query.filter_by(action='INITIATE_PAYSTACK_PAYMENT', user_id=self.admin_ok.user_id).first()
        self.assertIsNotNone(init_log)

        # Customer initiation remains intact and does NOT create an Admin initiation log
        init_count_before = AuditLog.query.filter_by(action='INITIATE_PAYSTACK_PAYMENT').count()
        self._login(self.cust_a)
        with patch('app.services.PaymentService.initialize_paystack_payment', return_value=({'success': True, 'authorization_url': 'https://checkout.paystack.com/cust'}, 'ok')):
            self.assertEqual(
                self.client.post(f'/payments/paystack/initialize/{booking.booking_ref}', headers={'Accept': 'application/json'}).status_code,
                200
            )
        self.assertEqual(AuditLog.query.filter_by(action='INITIATE_PAYSTACK_PAYMENT').count(), init_count_before)

        # B. Atomic bank-transfer verification: rolls back on audit error, succeeds with atomic audit otherwise
        b_ver, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=172, verified=False)
        Payment.query.filter_by(booking_id=b_ver.booking_id).delete()
        db.session.commit()
        fs = FileStorage(io.BytesIO(self._make_png_bytes('PNG')), filename='so05_proof.png', content_type='image/png')
        bt_pay, err = self.payment_service.process_bank_transfer_deposit(
            booking_id=b_ver.booking_id,
            amount=round(float(b_ver.final_amount) + float(b_ver.caution_fee), 2),
            proof_file=fs,
            user_id=self.cust_a.user_id
        )
        self.assertIsNotNone(bt_pay, err)

        with patch('app.services.AuditService.add_audit_log', side_effect=RuntimeError('Simulated verify audit failure')):
            ok_fail, _ = self.payment_service.verify_payment(bt_pay.payment_id, self.admin_ok.user_id, ip_address='127.0.0.1')
            self.assertFalse(ok_fail)
        self.assertEqual(Payment.query.get(bt_pay.payment_id).status, 'pending')
        self.assertEqual(Receipt.query.filter_by(payment_id=bt_pay.payment_id).count(), 0)

        self._login(self.admin_ok)
        r_ver_ok = self.client.post(f'/admin/payments/{bt_pay.payment_id}/verify')
        self.assertEqual(r_ver_ok.status_code, 302)
        self.assertEqual(Payment.query.get(bt_pay.payment_id).status, 'verified')
        self.assertEqual(Receipt.query.filter_by(payment_id=bt_pay.payment_id).count(), 1)
        self.assertIsNotNone(AuditLog.query.filter_by(action='VERIFY_BANK_TRANSFER_PAYMENT', user_id=self.admin_ok.user_id).first())

        # Duplicate verification is idempotent (no duplicate receipt)
        ok_dup, dup_msg = self.payment_service.verify_payment(bt_pay.payment_id, self.admin_ok.user_id)
        self.assertTrue(ok_dup)
        self.assertIn('already verified', dup_msg.lower())
        self.assertEqual(Receipt.query.filter_by(payment_id=bt_pay.payment_id).count(), 1)

        # C & D. All 5 remaining CSV exports sanitize formula cells and fail closed 503 on audit failure
        r_agent = Role(role_name='Agent', hierarchy_level=2, can_override=False)
        db.session.add(r_agent)
        db.session.flush()
        ag_user = self._make_user('=CMD("calc") Agent', 'formula_agent@batch1.test', r_agent.role_id)
        ag = Agent(user_id=ag_user.user_id, agent_code='+AGT01', bank_name=' @EvilBank', status='active')
        db.session.add(ag)
        db.session.flush()
        comm = Commission(
            booking_id=b_ver.booking_id,
            agent_id=ag.agent_id,
            referral_code='+AGT01',
            payment_reference='-REF01',
            booking_amount=240000.00,
            discount_amount=0.00,
            net_booking_amount=240000.00,
            commission_percentage=7.00,
            commission_amount=16800.00,
            commission_status='PENDING'
        )
        rev = Review(
            booking_id=b_ver.booking_id,
            apartment_id=self.apt.apartment_id,
            user_id=self.cust_a.user_id,
            rating=5,
            title='=SUM(A1:A2)',
            comment='  @HYPERLINK("http://evil")',
            status='approved',
            is_public=True
        )
        insp = Inspection(
            booking_id=b_ver.booking_id,
            inspector_id=self.admin_ok.user_id,
            property_condition='=EVIL()',
            approval_status='pending'
        )
        formula_admin = self._make_user('=ADMIN_FORMULA', 'formula_adm@batch1.test', self.r_admin.role_id)
        db.session.add_all([comm, rev, insp])
        db.session.commit()

        import csv
        self._login(self.superadmin)
        export_cases = [
            ('/admin/commissions/export', 'EXPORT_COMMISSIONS_CSV', "'+AGT01"),
            ('/admin/agents/export', 'EXPORT_AGENTS_CSV', '\'=CMD("calc") Agent'),
            ('/admin/reviews/export', 'EXPORT_REVIEWS_CSV', "'=SUM(A1:A2)"),
            ('/admin/inspections/export', 'EXPORT_INSPECTIONS_CSV', "'=EVIL()"),
            ('/superadmin/admins/export', 'EXPORT_ADMINS_CSV', "'=ADMIN_FORMULA"),
        ]
        for path, action_name, expected_neutralized in export_cases:
            with patch('app.services.AuditService.record_durable_audit_event', return_value=False):
                r_503 = self.client.get(path)
                self.assertEqual(r_503.status_code, 503, f'Expected 503 on audit failure for {path}')
                self.assertNotIn('text/csv', r_503.content_type)

            r_ok = self.client.get(path)
            self.assertEqual(r_ok.status_code, 200, f'Expected 200 for {path}')
            parsed_cells = [
                cell
                for row in csv.reader(io.StringIO(r_ok.get_data(as_text=True)))
                for cell in row
            ]
            self.assertIn(expected_neutralized, parsed_cells, f'Formula not neutralized on {path}')
            self.assertIsNotNone(AuditLog.query.filter_by(action=action_name, user_id=self.superadmin.user_id).first())

    # =========================================================================
    # 19. SO-06: CREATE ADMIN HANDLES PROFILE PROVISIONING FAILURE SAFELY
    # =========================================================================

    def test_24_so06_create_admin_handles_profile_provisioning_failure(self):
        from unittest.mock import patch
        from app.models import Notification

        self._login(self.superadmin)
        with patch(
            'app.services.AdminPermissionService.provision_admin_profile',
            return_value=(None, False, 'Simulated provisioning DB failure')
        ):
            r_create = self.client.post(
                '/superadmin/admins/create',
                data={
                    'full_name': 'Unprovisioned Created Admin',
                    'email': 'provfail_so06@example.com',
                    'phone': '08099998888',
                    'password': 'StrongPassword123!',
                    'role_id': str(self.r_admin.role_id)
                },
                follow_redirects=True
            )
            self.assertEqual(r_create.status_code, 200)
            html = r_create.get_data(as_text=True)
            self.assertIn('profile provisioning failed', html.lower())
            self.assertNotIn('created with no operational permissions enabled by default', html.lower())

        created_user = User.query.filter_by(email='provfail_so06@example.com').first()
        self.assertIsNotNone(created_user)
        self.assertIsNone(Admin.query.filter_by(user_id=created_user.user_id).first())
        self.assertIsNotNone(
            Notification.query.filter_by(notification_type='ADMIN_PROVISIONING_INCOMPLETE', related_id=created_user.user_id).first()
        )

        # Unprovisioned created Admin remains fail-closed on both login and operational routes
        self._login(created_user)
        self.assertEqual(self.client.get('/admin/bookings', headers={'Accept': 'application/json'}).status_code, 403)

    # =========================================================================
    # 20. NEW-01: MYSQL-FK-SAFE ADMIN DELETION (BLOCKS ALL HISTORICAL REFS)
    # =========================================================================

    def test_25_new01_mysql_fk_safe_admin_deletion_blocks_nullable_and_non_nullable_history(self):
        from unittest.mock import patch
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError
        from app.models import (
            Inspection,
            Notification,
            SuperAdminActionLog,
        )

        json_hdr = {'Accept': 'application/json'}
        self._login(self.superadmin)

        # Helper booking for operational/FK reference fixtures
        ref_booking, ref_payment, _ = self._create_booking_with_receipt(
            self.cust_a, day_offset=185, verified=True
        )

        # 1. Non-nullable FK reference (Inspection.inspector_id) -> 409 Conflict, zero mutation
        adm_insp = self._make_user('Inspector Admin', 'insp_new01@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(user_id=adm_insp.user_id, is_active=True))
        insp = Inspection(
            booking_id=ref_booking.booking_id,
            inspector_id=adm_insp.user_id,
            property_condition='Good',
            approval_status='pending'
        )
        db.session.add(insp)
        db.session.commit()

        r_insp = self.client.post(f'/superadmin/admins/{adm_insp.user_id}/delete', headers=json_hdr)
        self.assertEqual(r_insp.status_code, 409)
        self.assertIn('deactivat', r_insp.get_json()['message'].lower())
        self.assertIsNotNone(User.query.get(adm_insp.user_id))
        self.assertEqual(Inspection.query.get(insp.inspection_id).inspector_id, adm_insp.user_id)
        self.assertIsNotNone(AuditLog.query.filter_by(action='ADMIN_DELETE_DENIED', user_id=self.superadmin.user_id).first())

        # 2. Nullable audit/operational references MUST ALSO block deletion with 409
        #    and NEVER null out or detach historical rows.
        # 2a. AuditLog.user_id
        adm_audit = self._make_user('Audited Admin', 'audit_new01@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(user_id=adm_audit.user_id, is_active=True))
        aud_row = AuditLog(
            user_id=adm_audit.user_id,
            action='HISTORICAL_ACTION',
            activity_type='ADMIN_ACTION',
            module='BOOKINGS',
            description='Historical operational record'
        )
        db.session.add(aud_row)
        db.session.commit()

        r_aud = self.client.post(f'/superadmin/admins/{adm_audit.user_id}/delete', headers=json_hdr)
        self.assertEqual(r_aud.status_code, 409)
        self.assertIsNotNone(User.query.get(adm_audit.user_id))
        self.assertEqual(AuditLog.query.get(aud_row.log_id).user_id, adm_audit.user_id)

        # 2b. Payment.verified_by
        adm_pay = self._make_user('Payment Admin', 'pay_new01@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(user_id=adm_pay.user_id, is_active=True))
        ref_payment.verified_by = adm_pay.user_id
        db.session.commit()

        r_pay = self.client.post(f'/superadmin/admins/{adm_pay.user_id}/delete', headers=json_hdr)
        self.assertEqual(r_pay.status_code, 409)
        self.assertIsNotNone(User.query.get(adm_pay.user_id))
        self.assertEqual(Payment.query.get(ref_payment.payment_id).verified_by, adm_pay.user_id)

        # 2c. CorporateEnquiry.assigned_to
        adm_corp = self._make_user('Corporate Admin', 'corp_new01@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(user_id=adm_corp.user_id, is_active=True))
        enq = CorporateEnquiry(
            company_name='NEW01 Corp',
            contact_person='Director',
            email='dir@new01corp.test',
            phone='08033334444',
            check_in=datetime.utcnow().date() + timedelta(days=20),
            check_out=datetime.utcnow().date() + timedelta(days=23),
            assigned_to=adm_corp.user_id,
            status='assigned'
        )
        db.session.add(enq)
        db.session.commit()

        r_corp = self.client.post(f'/superadmin/admins/{adm_corp.user_id}/delete', headers=json_hdr)
        self.assertEqual(r_corp.status_code, 409)
        self.assertIsNotNone(User.query.get(adm_corp.user_id))
        self.assertEqual(CorporateEnquiry.query.get(enq.enquiry_id).assigned_to, adm_corp.user_id)

        # 2d. Notification.recipient_id
        adm_notif = self._make_user('Notif Admin', 'notif_new01@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(user_id=adm_notif.user_id, is_active=True))
        notif = Notification(
            recipient_id=adm_notif.user_id,
            notification_type='SYSTEM_ALERT',
            portal='admin',
            title='Historical Alert',
            message='Retained notification'
        )
        db.session.add(notif)
        db.session.commit()

        r_notif = self.client.post(f'/superadmin/admins/{adm_notif.user_id}/delete', headers=json_hdr)
        self.assertEqual(r_notif.status_code, 409)
        self.assertIsNotNone(User.query.get(adm_notif.user_id))
        self.assertEqual(Notification.query.get(notif.id).recipient_id, adm_notif.user_id)

        # 2e. SuperAdminActionLog.target_admin_id (never nulled out to force delete)
        adm_salog = self._make_user('ActionLog Admin', 'salog_new01@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(user_id=adm_salog.user_id, is_active=True))
        sa_hist = SuperAdminActionLog(
            superadmin_id=self.superadmin.user_id,
            target_admin_id=adm_salog.user_id,
            action_type='ADMIN_PERMISSIONS_UPDATED',
            reason='Historical permission change'
        )
        db.session.add(sa_hist)
        db.session.commit()

        r_salog = self.client.post(f'/superadmin/admins/{adm_salog.user_id}/delete', headers=json_hdr)
        self.assertEqual(r_salog.status_code, 409)
        self.assertIsNotNone(User.query.get(adm_salog.user_id))
        self.assertEqual(SuperAdminActionLog.query.get(sa_hist.log_id).target_admin_id, adm_salog.user_id)

        # 2f. SuperAdmin profile reference (super_admins.user_id) on a demoted/anomalous ordinary Admin
        #     MUST block deletion with 409 Conflict, preserve both User and SuperAdmin rows, and audit denial.
        adm_sa_prof = self._make_user('Former SuperAdmin', 'former_sa_new01@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(user_id=adm_sa_prof.user_id, is_active=True))
        db.session.add(SuperAdmin(user_id=adm_sa_prof.user_id))
        db.session.commit()

        r_sa_prof = self.client.post(f'/superadmin/admins/{adm_sa_prof.user_id}/delete', headers=json_hdr)
        self.assertEqual(r_sa_prof.status_code, 409)
        self.assertIsNotNone(User.query.get(adm_sa_prof.user_id))
        self.assertIsNotNone(SuperAdmin.query.filter_by(user_id=adm_sa_prof.user_id).first())
        self.assertIsNotNone(
            SuperAdminActionLog.query.filter_by(
                superadmin_id=self.superadmin.user_id,
                target_admin_id=adm_sa_prof.user_id,
                action_type='ADMIN_DELETE_DENIED'
            ).first()
        )

        # 2g. Target account validation: Customers, Agents, and unprovisioned Admin Users (no Admin profile)
        #     MUST be rejected with 403 and durable ADMIN_DELETE_DENIED audit records.
        r_agent_role = Role(role_name='Agent', hierarchy_level=2, can_override=False)
        db.session.add(r_agent_role)
        db.session.flush()
        agent_user = self._make_user('Unused Agent User', 'unused_agent_new01@batch1.test', r_agent_role.role_id)
        unprov_admin = self._make_user('Unprovisioned Admin User', 'unprov_adm_new01@batch1.test', self.r_admin.role_id)
        db.session.commit()

        for non_admin_user in (self.cust_b, agent_user, unprov_admin):
            r_non_adm = self.client.post(f'/superadmin/admins/{non_admin_user.user_id}/delete', headers=json_hdr)
            self.assertEqual(r_non_adm.status_code, 403)
            self.assertIsNotNone(User.query.get(non_admin_user.user_id))
            self.assertIsNotNone(
                SuperAdminActionLog.query.filter_by(
                    superadmin_id=self.superadmin.user_id,
                    target_admin_id=non_admin_user.user_id,
                    action_type='ADMIN_DELETE_DENIED'
                ).first()
            )
            self.assertIsNotNone(
                AuditLog.query.filter(
                    AuditLog.action == 'ADMIN_DELETE_DENIED',
                    AuditLog.description.contains(f'#{non_admin_user.user_id}')
                ).first()
            )

        # 3. IntegrityError fallback during delete returns 409 (NOT 503 audit failure),
        #    rolls back cleanly, AND writes durable ADMIN_DELETE_DENIED audit records.
        adm_fk_err = self._make_user('FK Race Admin', 'fkrace_new01@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(user_id=adm_fk_err.user_id, is_active=True))
        db.session.commit()

        with patch('app.extensions.db.session.flush', side_effect=IntegrityError('DELETE FROM users', {}, Exception('FK constraint'))):
            r_fk = self.client.post(f'/superadmin/admins/{adm_fk_err.user_id}/delete', headers=json_hdr)
            self.assertEqual(r_fk.status_code, 409)
            self.assertIn('deactivat', r_fk.get_json()['message'].lower())
        self.assertIsNotNone(User.query.get(adm_fk_err.user_id))
        fk_sa_denial = SuperAdminActionLog.query.filter_by(
            superadmin_id=self.superadmin.user_id,
            target_admin_id=adm_fk_err.user_id,
            action_type='ADMIN_DELETE_DENIED'
        ).first()
        self.assertIsNotNone(fk_sa_denial)
        self.assertIn('IntegrityError', fk_sa_denial.reason)
        self.assertIsNotNone(
            AuditLog.query.filter(
                AuditLog.action == 'ADMIN_DELETE_DENIED',
                AuditLog.description.contains(f'#{adm_fk_err.user_id}')
            ).first()
        )

        # 4. Genuinely unused Admin deletes cleanly even with SQLite PRAGMA foreign_keys = ON
        adm_unused = self._make_user('Clean Unused Admin', 'unused_new01@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(user_id=adm_unused.user_id, is_active=True))
        db.session.commit()
        unused_id = adm_unused.user_id

        db.session.execute(text('PRAGMA foreign_keys = ON'))
        try:
            r_clean = self.client.post(
                f'/superadmin/admins/{unused_id}/delete',
                data={'reason': 'Created in error, never used'},
                headers=json_hdr
            )
            self.assertEqual(r_clean.status_code, 200)
        finally:
            db.session.execute(text('PRAGMA foreign_keys = OFF'))

        self.assertIsNone(User.query.get(unused_id))
        self.assertIsNone(Admin.query.filter_by(user_id=unused_id).first())
        del_log = SuperAdminActionLog.query.filter_by(
            superadmin_id=self.superadmin.user_id,
            action_type='ADMIN_ACCOUNT_DELETED'
        ).order_by(SuperAdminActionLog.log_id.desc()).first()
        self.assertIsNotNone(del_log)
        self.assertIsNone(del_log.target_admin_id)
        self.assertIn(f'#{unused_id}', del_log.reason)
        self.assertIn('unused_new01@batch1.test', del_log.reason)

        # 5. update_admin_status_route embeds durable target ID/name/email in SuperAdminActionLog.reason
        r_stat = self.client.post(
            f'/superadmin/admins/{adm_insp.user_id}/status',
            data={'status': 'deactivated', 'reason': 'Standard offboarding'},
            headers=json_hdr
        )
        self.assertEqual(r_stat.status_code, 200)
        stat_log = SuperAdminActionLog.query.filter_by(
            superadmin_id=self.superadmin.user_id,
            target_admin_id=adm_insp.user_id,
            action_type='ADMIN_STATUS_DEACTIVATED'
        ).first()
        self.assertIsNotNone(stat_log)
        self.assertIn(f'#{adm_insp.user_id}', stat_log.reason)
        self.assertIn('Inspector Admin', stat_log.reason)
        self.assertIn('insp_new01@batch1.test', stat_log.reason)

    # =========================================================================
    # 21. NEW-02: SUPERADMIN 2FA RESEND PENDING-SESSION EXPIRY & COOLDOWN
    # =========================================================================

    def test_26_new02_superadmin_2fa_resend_enforces_600s_expiry_and_cooldown(self):
        from unittest.mock import MagicMock, patch

        FIXED_NOW = 1_750_000_600.0
        mock_dt = MagicMock()
        mock_dt.utcnow.return_value.timestamp.return_value = FIXED_NOW

        with patch('app.routes.admin.datetime', mock_dt):
            # 1. Exact 599-second boundary -> ACCEPTED on resend and verify
            self._logout()
            with self.client.session_transaction() as sess:
                sess['2fa_pending_user_id'] = self.superadmin.user_id
                sess['2fa_pending_time'] = FIXED_NOW - 599.0

            with patch('app.services.Superadmin2FAService.generate_otp', return_value=('123456', True, 'OTP sent')) as mock_otp:
                r_599 = self.client.post('/admin/superadmin/2fa/resend')
                self.assertEqual(r_599.status_code, 302)
                self.assertIn('/admin/superadmin/2fa', r_599.headers['Location'])
                mock_otp.assert_called_once_with(self.superadmin.user_id)

            # 2. Immediate resend within 60-second cooldown -> blocked, no OTP generated
            with patch('app.services.Superadmin2FAService.generate_otp', return_value=('123456', True, 'OTP sent')) as mock_otp:
                r_cd = self.client.post('/admin/superadmin/2fa/resend')
                self.assertEqual(r_cd.status_code, 302)
                self.assertIn('/admin/superadmin/2fa', r_cd.headers['Location'])
                mock_otp.assert_not_called()

            # 3. Exact 600-second boundary -> ACCEPTED (existing policy treats <= 600s as valid)
            self._logout()
            with self.client.session_transaction() as sess:
                sess['2fa_pending_user_id'] = self.superadmin.user_id
                sess['2fa_pending_time'] = FIXED_NOW - 600.0

            with patch('app.services.Superadmin2FAService.generate_otp', return_value=('123456', True, 'OTP sent')) as mock_otp:
                r_600 = self.client.post('/admin/superadmin/2fa/resend')
                self.assertEqual(r_600.status_code, 302)
                self.assertIn('/admin/superadmin/2fa', r_600.headers['Location'])
                mock_otp.assert_called_once_with(self.superadmin.user_id)

            with patch('app.services.Superadmin2FAService.verify_otp', return_value=(False, 'Bad code')) as mock_ver:
                r_ver_600 = self.client.post('/admin/superadmin/2fa/verify', data={'otp_code': '000000'})
                self.assertEqual(r_ver_600.status_code, 302)
                self.assertIn('/admin/superadmin/2fa', r_ver_600.headers['Location'])
                mock_ver.assert_called_once()

            # 4. Exact 601-second boundary -> EXPIRED, clears session keys, redirects to /admin/login, NO OTP
            with self.client.session_transaction() as sess:
                sess['2fa_pending_user_id'] = self.superadmin.user_id
                sess['2fa_pending_time'] = FIXED_NOW - 601.0
                sess['last_otp_resend'] = FIXED_NOW - 500.0

            with patch('app.services.Superadmin2FAService.generate_otp', return_value=('123456', True, 'OTP sent')) as mock_otp:
                r_601 = self.client.post('/admin/superadmin/2fa/resend')
                self.assertEqual(r_601.status_code, 302)
                self.assertIn('/admin/login', r_601.headers['Location'])
                mock_otp.assert_not_called()

            with self.client.session_transaction() as sess:
                self.assertNotIn('2fa_pending_user_id', sess)
                self.assertNotIn('2fa_pending_time', sess)
                self.assertNotIn('last_otp_resend', sess)

            with self.client.session_transaction() as sess:
                sess['2fa_pending_user_id'] = self.superadmin.user_id
                sess['2fa_pending_time'] = FIXED_NOW - 601.0
            with patch('app.services.Superadmin2FAService.verify_otp') as mock_ver:
                r_ver_601 = self.client.post('/admin/superadmin/2fa/verify', data={'otp_code': '123456'})
                self.assertEqual(r_ver_601.status_code, 302)
                self.assertIn('/admin/login', r_ver_601.headers['Location'])
                mock_ver.assert_not_called()

            # 5. Missing, non-numeric, boolean, non-finite, negative, dict, and far-future 2fa_pending_time
            #    MUST fail closed cleanly (zero unhandled TypeError/ValueError/500), clear session, NO OTP.
            bad_timestamps = [
                None,
                'not-a-timestamp',
                '1750000500',
                True,
                False,
                0,
                -100.0,
                float('nan'),
                float('inf'),
                float('-inf'),
                {'ts': FIXED_NOW},
                FIXED_NOW + 3600.0,
            ]
            for bad_ts in bad_timestamps:
                for endpoint in ('/admin/superadmin/2fa', '/admin/superadmin/2fa/verify', '/admin/superadmin/2fa/resend'):
                    with self.client.session_transaction() as sess:
                        sess['2fa_pending_user_id'] = self.superadmin.user_id
                        if bad_ts is None:
                            sess.pop('2fa_pending_time', None)
                        else:
                            sess['2fa_pending_time'] = bad_ts
                        sess['last_otp_resend'] = FIXED_NOW - 120.0

                    with patch('app.services.Superadmin2FAService.generate_otp') as mock_otp, \
                         patch('app.services.Superadmin2FAService.verify_otp') as mock_ver:
                        if endpoint == '/admin/superadmin/2fa':
                            resp = self.client.get(endpoint)
                        else:
                            resp = self.client.post(endpoint, data={'otp_code': '123456'})
                        self.assertEqual(resp.status_code, 302, f'Expected 302 on {endpoint} for bad_ts={bad_ts!r}')
                        self.assertIn('/admin/login', resp.headers['Location'])
                        mock_otp.assert_not_called()
                        mock_ver.assert_not_called()

                    with self.client.session_transaction() as sess:
                        self.assertNotIn('2fa_pending_user_id', sess)
                        self.assertNotIn('2fa_pending_time', sess)
                        self.assertNotIn('last_otp_resend', sess)

            # 6. Malformed / invalid last_otp_resend MUST fail closed, clear session, redirect to /admin/login, NO OTP
            for bad_resend in ('bad-resend', True, 0, -10.0, float('nan'), float('inf'), FIXED_NOW + 3600.0):
                with self.client.session_transaction() as sess:
                    sess['2fa_pending_user_id'] = self.superadmin.user_id
                    sess['2fa_pending_time'] = FIXED_NOW - 30.0
                    sess['last_otp_resend'] = bad_resend

                with patch('app.services.Superadmin2FAService.generate_otp') as mock_otp:
                    r_bad_rs = self.client.post('/admin/superadmin/2fa/resend')
                    self.assertEqual(r_bad_rs.status_code, 302, f'Expected 302 for bad_resend={bad_resend!r}')
                    self.assertIn('/admin/login', r_bad_rs.headers['Location'])
                    mock_otp.assert_not_called()

                with self.client.session_transaction() as sess:
                    self.assertNotIn('2fa_pending_user_id', sess)
                    self.assertNotIn('2fa_pending_time', sess)
                    self.assertNotIn('last_otp_resend', sess)

            # 7. Ordinary Admin (not hierarchy_level == 4) -> denied, cleared, audited, NO OTP
            with self.client.session_transaction() as sess:
                sess['2fa_pending_user_id'] = self.admin_ok.user_id
                sess['2fa_pending_time'] = FIXED_NOW - 30.0

            with patch('app.services.Superadmin2FAService.generate_otp') as mock_otp:
                r_ord = self.client.post('/admin/superadmin/2fa/resend')
                self.assertEqual(r_ord.status_code, 302)
                self.assertIn('/admin/login', r_ord.headers['Location'])
                mock_otp.assert_not_called()
            self.assertIsNotNone(AuditLog.query.filter_by(action='SUPERADMIN_2FA_DENIED', user_id=self.admin_ok.user_id).first())
            with self.client.session_transaction() as sess:
                self.assertNotIn('2fa_pending_user_id', sess)

            # 8. Suspended SuperAdmin -> denied, cleared, audited, NO OTP
            susp_sa = self._make_user('Suspended SA 2FA', 'susp_sa_new02@batch1.test', self.r_super.role_id, status='suspended')
            db.session.add(SuperAdmin(user_id=susp_sa.user_id))
            db.session.commit()

            with self.client.session_transaction() as sess:
                sess['2fa_pending_user_id'] = susp_sa.user_id
                sess['2fa_pending_time'] = FIXED_NOW - 30.0

            with patch('app.services.Superadmin2FAService.generate_otp') as mock_otp:
                r_susp = self.client.post('/admin/superadmin/2fa/resend')
                self.assertEqual(r_susp.status_code, 302)
                self.assertIn('/admin/login', r_susp.headers['Location'])
                mock_otp.assert_not_called()
            self.assertIsNotNone(AuditLog.query.filter_by(action='SUPERADMIN_2FA_DENIED', user_id=susp_sa.user_id).first())
            with self.client.session_transaction() as sess:
                self.assertNotIn('2fa_pending_user_id', sess)

    # =========================================================================
    # 22. NEW-03: CORPORATE ASSIGNMENT ISOLATION ON REVIEW ROUTES
    # =========================================================================

    def test_27_new03_review_corporate_assignment_isolation(self):
        from app.models import CorporateAuditLog, Review, ReviewResponse

        assigned_admin = self._make_user('Assigned Review Admin', 'rev_assigned@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(
            user_id=assigned_admin.user_id,
            can_manage_bookings=True,
            is_active=True
        ))
        db.session.flush()

        # Corporate booking assigned exclusively to assigned_admin
        corp_booking, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=200, verified=True)
        corp_booking.source = 'corporate'
        corp_booking.guest_name = 'VP Travel Corp'
        corp_booking.guest_email = 'vptravel@confcorp.test'

        enq = CorporateEnquiry(
            company_name='Confidential Review Corp',
            contact_person='VP Travel',
            email='vptravel@confcorp.test',
            phone='08055556666',
            check_in=corp_booking.check_in,
            check_out=corp_booking.check_out,
            booking_id=corp_booking.booking_id,
            assigned_to=assigned_admin.user_id,
            status='confirmed'
        )
        db.session.add(enq)
        db.session.flush()

        reg_booking, _, _ = self._create_booking_with_receipt(self.cust_b, day_offset=206, verified=True)

        corp_review = Review(
            booking_id=corp_booking.booking_id,
            apartment_id=self.apt.apartment_id,
            user_id=self.cust_a.user_id,
            rating=5,
            title='CONFIDENTIAL_CORP_REVIEW_TITLE',
            comment='Private corporate stay feedback',
            status='pending',
            is_public=False
        )
        reg_review = Review(
            booking_id=reg_booking.booking_id,
            apartment_id=self.apt.apartment_id,
            user_id=self.cust_b.user_id,
            rating=4,
            title='PUBLIC_REGULAR_REVIEW_TITLE',
            comment='Ordinary guest stay feedback',
            status='approved',
            is_public=True
        )
        db.session.add_all([corp_review, reg_review])
        db.session.commit()

        # 1. Unassigned Admin (self.admin_ok, has can_manage_bookings=True):
        #    cannot see corporate review in listing/KPIs, cannot export it, cannot moderate or reply to it
        self._login(self.admin_ok)

        r_list = self.client.get('/admin/reviews')
        self.assertEqual(r_list.status_code, 200)
        list_html = r_list.get_data(as_text=True)
        self.assertNotIn('CONFIDENTIAL_CORP_REVIEW_TITLE', list_html)
        self.assertNotIn(corp_booking.booking_ref, list_html)
        self.assertIn('PUBLIC_REGULAR_REVIEW_TITLE', list_html)

        r_exp = self.client.get('/admin/reviews/export')
        self.assertEqual(r_exp.status_code, 200)
        exp_csv = r_exp.get_data(as_text=True)
        self.assertNotIn('CONFIDENTIAL_CORP_REVIEW_TITLE', exp_csv)
        self.assertNotIn(corp_booking.booking_ref, exp_csv)
        self.assertIn('PUBLIC_REGULAR_REVIEW_TITLE', exp_csv)

        r_vis = self.client.post(
            f'/admin/reviews/{corp_review.review_id}/toggle_visibility',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_vis.status_code, 403)
        self.assertFalse(Review.query.get(corp_review.review_id).is_public)

        r_stat = self.client.post(
            f'/admin/reviews/{corp_review.review_id}/status',
            data={'status': 'approved'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_stat.status_code, 403)
        self.assertEqual(Review.query.get(corp_review.review_id).status, 'pending')

        r_rep = self.client.post(
            f'/admin/reviews/{corp_review.review_id}/reply',
            data={'response': 'Unauthorized reply'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_rep.status_code, 403)
        self.assertEqual(ReviewResponse.query.filter_by(review_id=corp_review.review_id).count(), 0)

        self.assertIsNotNone(AuditLog.query.filter_by(action='REVIEW_MODERATION_DENIED', user_id=self.admin_ok.user_id).first())
        self.assertIsNotNone(CorporateAuditLog.query.filter_by(enquiry_id=enq.enquiry_id, action='REVIEW_MODERATION_DENIED').first())

        # Unassigned Admin CAN still moderate ordinary guest reviews
        r_reg_vis = self.client.post(f'/admin/reviews/{reg_review.review_id}/toggle_visibility')
        self.assertEqual(r_reg_vis.status_code, 302)
        self.assertFalse(Review.query.get(reg_review.review_id).is_public)

        # 2. Assigned Admin CAN view, export, moderate, and reply to their assigned corporate review
        self._login(assigned_admin)
        self.assertIn('CONFIDENTIAL_CORP_REVIEW_TITLE', self.client.get('/admin/reviews').get_data(as_text=True))
        self.assertIn('CONFIDENTIAL_CORP_REVIEW_TITLE', self.client.get('/admin/reviews/export').get_data(as_text=True))
        self.assertEqual(
            self.client.post(f'/admin/reviews/{corp_review.review_id}/status', data={'status': 'approved'}).status_code,
            302
        )
        self.assertEqual(Review.query.get(corp_review.review_id).status, 'approved')
        self.assertEqual(
            self.client.post(f'/admin/reviews/{corp_review.review_id}/reply', data={'response': 'Thank you for staying!'}).status_code,
            302
        )
        self.assertEqual(ReviewResponse.query.filter_by(review_id=corp_review.review_id).count(), 1)

        # 3. SuperAdmin retains full visibility and export across all reviews
        self._login(self.superadmin)
        self.assertIn('CONFIDENTIAL_CORP_REVIEW_TITLE', self.client.get('/admin/reviews').get_data(as_text=True))
        self.assertIn('CONFIDENTIAL_CORP_REVIEW_TITLE', self.client.get('/admin/reviews/export').get_data(as_text=True))

    # =========================================================================
    # 23. B1-DEF-04: CALLBACK & VERIFY REDIRECTS DO NOT LEAK BOOKING_REF
    # =========================================================================

    def test_28_b1_def04_callback_and_verify_redirects_do_not_leak_booking_ref(self):
        from unittest.mock import MagicMock, patch
        from app.models import CorporateAuditLog

        self.app.config['PAYSTACK_SECRET_KEY'] = 'sk_test_b1def04_secret_key'

        # Real isolated DB fixtures: pending, verified, failed, and corporate-assigned transactions
        b_pend, p_pend, _ = self._create_booking_with_receipt(self.cust_a, day_offset=215, verified=False)
        b_pend.status = 'pending'
        b_pend.payment_status = 'PENDING_PAYMENT'
        pend_total = round(float(b_pend.final_amount) + float(b_pend.caution_fee or 50000.0), 2)
        b_pend.total_amount = pend_total
        p_pend.amount = pend_total
        p_pend.payment_method = 'paystack'
        p_pend.transaction_ref = 'PAY-B1DEF04-PENDING'
        p_pend.paystack_reference = 'PAY-B1DEF04-PENDING'
        p_pend.status = 'pending'
        p_pend.verification_status = 'pending'

        b_ver, p_ver, _ = self._create_booking_with_receipt(self.cust_a, day_offset=220, verified=True)
        p_ver.payment_method = 'paystack'
        p_ver.transaction_ref = 'PAY-B1DEF04-VERIFIED'
        p_ver.paystack_reference = 'PAY-B1DEF04-VERIFIED'

        b_fail, p_fail, _ = self._create_booking_with_receipt(self.cust_a, day_offset=225, verified=False)
        b_fail.status = 'pending'
        b_fail.payment_status = 'PAYMENT_FAILED'
        p_fail.payment_method = 'paystack'
        p_fail.transaction_ref = 'PAY-B1DEF04-FAILED'
        p_fail.paystack_reference = 'PAY-B1DEF04-FAILED'
        p_fail.status = 'failed'
        p_fail.verification_status = 'failed'

        assigned_corp_admin = self._make_user('Assigned Pay Corp Admin', 'pay_corp_assigned@batch1.test', self.r_admin.role_id)
        db.session.add(Admin(
            user_id=assigned_corp_admin.user_id,
            can_manage_bookings=True,
            can_manage_payments=True,
            is_active=True
        ))
        db.session.flush()

        b_corp, p_corp, _ = self._create_booking_with_receipt(self.cust_a, day_offset=230, verified=False)
        b_corp.source = 'corporate'
        p_corp.payment_method = 'corporate_bank_transfer'
        p_corp.transaction_ref = 'PAY-B1DEF04-CORP'
        p_corp.paystack_reference = 'PAY-B1DEF04-CORP'
        corp_enq = CorporateEnquiry(
            company_name='B1DEF04 Isolated Corp',
            contact_person='CFO',
            email='cfo@b1def04corp.test',
            phone='08077778888',
            check_in=b_corp.check_in,
            check_out=b_corp.check_out,
            booking_id=b_corp.booking_id,
            assigned_to=assigned_corp_admin.user_id,
            status='confirmed'
        )
        db.session.add(corp_enq)
        db.session.commit()

        all_refs = [
            'PAY-B1DEF04-UNKNOWN-999',
            'PAY-B1DEF04-PENDING',
            'PAY-B1DEF04-VERIFIED',
            'PAY-B1DEF04-FAILED',
        ]
        all_booking_refs = [b_pend.booking_ref, b_ver.booking_ref, b_fail.booking_ref, b_corp.booking_ref]

        # 1. Unauthenticated uniformity test across unknown, pending, verified, failed (and missing ref)
        #    on BOTH /payments/paystack/callback and /payments/verify/<ref> using REAL route logic.
        with patch('app.services.requests.get') as mock_paystack_get:
            baseline_cb = None
            for url in (
                '/payments/paystack/callback',
                *[f'/payments/paystack/callback?reference={ref}' for ref in all_refs],
            ):
                self._logout()
                resp = self.client.get(url)
                with self.client.session_transaction() as sess:
                    flashes = list(sess.get('_flashes', []))

                snapshot = (
                    resp.status_code,
                    resp.headers.get('Location'),
                    resp.get_data(),
                    resp.headers.get('Cache-Control'),
                    resp.headers.get('X-Content-Type-Options'),
                    flashes,
                )
                self.assertEqual(resp.status_code, 302)
                self.assertEqual(resp.headers.get('Location'), '/auth/login')
                self.assertIn('no-store', resp.headers.get('Cache-Control', ''))
                self.assertEqual(resp.headers.get('X-Content-Type-Options'), 'nosniff')
                body_text = resp.get_data(as_text=True)
                for bref in all_booking_refs:
                    self.assertNotIn(bref, resp.headers.get('Location', ''))
                    self.assertNotIn(bref, body_text)
                if baseline_cb is None:
                    baseline_cb = snapshot
                else:
                    self.assertEqual(snapshot, baseline_cb, f'Unauthenticated callback response differed for {url}')

            baseline_ver = None
            for ref in all_refs:
                self._logout()
                resp = self.client.get(f'/payments/verify/{ref}')
                with self.client.session_transaction() as sess:
                    flashes = list(sess.get('_flashes', []))

                snapshot = (
                    resp.status_code,
                    resp.headers.get('Location'),
                    resp.get_data(),
                    resp.headers.get('Cache-Control'),
                    resp.headers.get('X-Content-Type-Options'),
                    flashes,
                )
                self.assertEqual(resp.status_code, 302)
                self.assertEqual(resp.headers.get('Location'), '/auth/login')
                self.assertIn('no-store', resp.headers.get('Cache-Control', ''))
                self.assertEqual(resp.headers.get('X-Content-Type-Options'), 'nosniff')
                if baseline_ver is None:
                    baseline_ver = snapshot
                else:
                    self.assertEqual(snapshot, baseline_ver, f'Unauthenticated verify response differed for {ref}')

            # ZERO Paystack API calls and ZERO DB state changes for unauthenticated callers
            mock_paystack_get.assert_not_called()
            self.assertEqual(Payment.query.get(p_pend.payment_id).status, 'pending')
            self.assertEqual(Booking.query.get(b_pend.booking_id).status, 'pending')
            self.assertEqual(Receipt.query.filter_by(payment_id=p_pend.payment_id).count(), 0)

        # 2. Cross-customer (cust_b) on BOTH routes -> blocked BEFORE Paystack call, uniform redirect, audited
        self._login(self.cust_b)
        with patch('app.services.requests.get') as mock_paystack_get:
            for url in (
                '/payments/paystack/callback?reference=PAY-B1DEF04-PENDING',
                '/payments/verify/PAY-B1DEF04-PENDING',
            ):
                r_other = self.client.get(url)
                self.assertEqual(r_other.status_code, 302)
                self.assertIn('/apartments/', r_other.headers['Location'])
                self.assertNotIn(b_pend.booking_ref, r_other.headers['Location'])
                self.assertNotIn(b_pend.booking_ref, r_other.get_data(as_text=True))
                self.assertIn('no-store', r_other.headers.get('Cache-Control', ''))
                self.assertEqual(r_other.headers.get('X-Content-Type-Options'), 'nosniff')
            mock_paystack_get.assert_not_called()
            self.assertEqual(Payment.query.get(p_pend.payment_id).status, 'pending')
            self.assertEqual(Booking.query.get(b_pend.booking_id).status, 'pending')
            self.assertIsNotNone(AuditLog.query.filter_by(action='PAYMENT_CALLBACK_ACCESS_DENIED', user_id=self.cust_b.user_id).first())

        # 3. Unassigned corporate Admin (self.admin_ok) on BOTH routes -> blocked, zero booking_ref, dual audit
        self._login(self.admin_ok)
        for url in (
            '/payments/paystack/callback?reference=PAY-B1DEF04-CORP',
            '/payments/verify/PAY-B1DEF04-CORP',
        ):
            r_unass = self.client.get(url)
            self.assertEqual(r_unass.status_code, 302)
            self.assertIn('/apartments/', r_unass.headers['Location'])
            self.assertNotIn(b_corp.booking_ref, r_unass.headers['Location'])
        self.assertIsNotNone(AuditLog.query.filter_by(action='PAYMENT_CALLBACK_ACCESS_DENIED', user_id=self.admin_ok.user_id).first())
        self.assertIsNotNone(CorporateAuditLog.query.filter_by(enquiry_id=corp_enq.enquiry_id, action='PAYMENT_CALLBACK_ACCESS_DENIED').first())

        # 4. Assigned corporate Admin (assigned_corp_admin) -> permitted continuation to corporate booking detail
        self._login(assigned_corp_admin)
        r_ass_cb = self.client.get('/payments/paystack/callback?reference=PAY-B1DEF04-CORP')
        self.assertEqual(r_ass_cb.status_code, 302)
        self.assertIn(f'/bookings/detail/{b_corp.booking_ref}', r_ass_cb.headers['Location'])
        r_ass_ver = self.client.get('/payments/verify/PAY-B1DEF04-CORP')
        self.assertEqual(r_ass_ver.status_code, 302)
        self.assertIn(f'/bookings/detail/{b_corp.booking_ref}', r_ass_ver.headers['Location'])

        # 5. Authenticated booking owner (cust_a) -> REAL end-to-end verification + confirmation on callback & verify
        self._login(self.cust_a)
        mock_ok = MagicMock()
        mock_ok.status_code = 200
        mock_ok.headers = {'content-type': 'application/json'}
        mock_ok.json.return_value = {
            'status': True,
            'data': {
                'status': 'success',
                'reference': 'PAY-B1DEF04-PENDING',
                'amount': int(round(pend_total * 100)),
                'currency': 'NGN',
            }
        }
        with patch('app.services.requests.get', return_value=mock_ok) as mock_paystack_get:
            r_own_cb = self.client.get('/payments/paystack/callback?reference=PAY-B1DEF04-PENDING')
            self.assertEqual(r_own_cb.status_code, 302)
            self.assertIn(f'/bookings/success/{b_pend.booking_ref}', r_own_cb.headers['Location'])
            mock_paystack_get.assert_called_once()
        self.assertEqual(Payment.query.get(p_pend.payment_id).status, 'verified')
        self.assertEqual(Booking.query.get(b_pend.booking_id).status, 'confirmed')
        self.assertEqual(Receipt.query.filter_by(payment_id=p_pend.payment_id).count(), 1)

        mock_fail = MagicMock()
        mock_fail.status_code = 200
        mock_fail.headers = {'content-type': 'application/json'}
        mock_fail.json.return_value = {
            'status': True,
            'data': {
                'status': 'failed',
                'reference': 'PAY-B1DEF04-FAILED',
                'amount': 100,
                'currency': 'NGN',
            }
        }
        with patch('app.services.requests.get', return_value=mock_fail):
            r_own_ver_fl = self.client.get('/payments/verify/PAY-B1DEF04-FAILED')
            self.assertEqual(r_own_ver_fl.status_code, 302)
            self.assertIn(f'/bookings/detail/{b_fail.booking_ref}', r_own_ver_fl.headers['Location'])
        self.assertNotEqual(Booking.query.get(b_fail.booking_id).status, 'confirmed')
        self.assertEqual(Booking.query.get(b_fail.booking_id).payment_status, 'PAYMENT_FAILED')

    # =========================================================================
    # 24. PRIVATE MEDIA STORAGE SEPARATION & RAILWAY MOUNT VALIDATION
    # =========================================================================

    def test_29_private_media_storage_separation_and_railway_mount_validation(self):
        import errno
        from unittest.mock import patch
        from werkzeug.datastructures import FileStorage
        from app.models import ApartmentImage
        from app.services import ApartmentService

        private_vol = os.path.join(self.tmp_dir, 'private_vol')
        wrong_vol = os.path.join(self.tmp_dir, 'wrong_vol')
        outside_root = os.path.join(self.tmp_dir, 'outside_private')
        os.makedirs(private_vol, exist_ok=True)
        os.makedirs(wrong_vol, exist_ok=True)
        os.makedirs(outside_root, exist_ok=True)

        orig_private_root = self.app.config.get('PRIVATE_MEDIA_ROOT')
        orig_expected = self.app.config.get('EXPECTED_RAILWAY_VOLUME_MOUNT_PATH')
        orig_req = self.app.config.get('REQUIRE_PERSISTENT_MEDIA_VOLUME')
        orig_priv_mount = self.app.config.get('PRIVATE_VOLUME_MOUNT_PATH')

        try:
            # 1. Never derives private storage from public static RAILWAY_VOLUME_MOUNT_PATH
            self.app.config['PRIVATE_MEDIA_ROOT'] = None
            self.app.config['PRIVATE_VOLUME_MOUNT_PATH'] = None
            self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = False
            with patch.dict(os.environ, {'RAILWAY_VOLUME_MOUNT_PATH': '/app/app/static/uploads'}, clear=False):
                os.environ.pop('PRIVATE_VOLUME_MOUNT_PATH', None)
                resolved_base = ApartmentService._resolve_private_media_base()
                self.assertFalse(ApartmentService._is_path_inside_static(resolved_base))
                self.assertNotIn('static', resolved_base.replace('\\', '/').lower())

            # 2. Private root inside Flask static storage MUST fail unconditionally (even when require_volume=False)
            static_uploads_root = os.path.join(self.app.static_folder, 'uploads', 'private_uploads')
            for bad_static_root in (static_uploads_root, '/app/app/static/uploads/private_uploads'):
                self.app.config['PRIVATE_MEDIA_ROOT'] = bad_static_root
                self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = False
                ok_st, code_st = ApartmentService.verify_persistent_media_storage(create_dirs=False)
                self.assertFalse(ok_st)
                self.assertEqual(code_st, 'private_root_inside_static')
                with self.assertRaises(OSError):
                    ApartmentService._private_upload_dir(create_dirs=False)
                with self.assertRaises(OSError):
                    ApartmentService._legacy_recovery_dir(create_dirs=False)
                with self.assertRaises(OSError):
                    PaymentService._private_payment_proofs_dir(create_dirs=False)

            # 3. Production fail-closed checks (REQUIRE_PERSISTENT_MEDIA_VOLUME=True)
            self.app.config['PRIVATE_MEDIA_ROOT'] = None
            self.app.config['PRIVATE_VOLUME_MOUNT_PATH'] = None
            self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = True
            self.app.config['EXPECTED_RAILWAY_VOLUME_MOUNT_PATH'] = private_vol

            # 3a. Expected mount inside static -> rejected (both derived root and explicit non-static root)
            self.app.config['EXPECTED_RAILWAY_VOLUME_MOUNT_PATH'] = '/app/app/static/uploads'
            ok_em1, code_em1 = ApartmentService.verify_persistent_media_storage(create_dirs=False)
            self.assertFalse(ok_em1)
            self.assertEqual(code_em1, 'private_root_inside_static')
            self.app.config['PRIVATE_MEDIA_ROOT'] = outside_root
            ok_em2, code_em2 = ApartmentService.verify_persistent_media_storage(create_dirs=False)
            self.assertFalse(ok_em2)
            self.assertEqual(code_em2, 'expected_mount_inside_static')
            self.app.config['PRIVATE_MEDIA_ROOT'] = None
            self.app.config['EXPECTED_RAILWAY_VOLUME_MOUNT_PATH'] = private_vol

            # 3b. Missing both PRIVATE_VOLUME_MOUNT_PATH and RAILWAY_VOLUME_MOUNT_PATH -> missing_railway_volume_env
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('PRIVATE_VOLUME_MOUNT_PATH', None)
                os.environ.pop('RAILWAY_VOLUME_MOUNT_PATH', None)
                ok_miss, code_miss = ApartmentService.verify_persistent_media_storage(create_dirs=False)
                self.assertFalse(ok_miss)
                self.assertEqual(code_miss, 'missing_railway_volume_env')

            # 3c. Current production mismatch: RAILWAY_VOLUME_MOUNT_PATH=/app/app/static/uploads with no PRIVATE_VOLUME_MOUNT_PATH
            with patch.dict(os.environ, {'RAILWAY_VOLUME_MOUNT_PATH': '/app/app/static/uploads'}, clear=False):
                os.environ.pop('PRIVATE_VOLUME_MOUNT_PATH', None)
                ok_pub, code_pub = ApartmentService.verify_persistent_media_storage(create_dirs=False)
                self.assertFalse(ok_pub)
                self.assertEqual(code_pub, 'actual_mount_inside_static')
                self.assertEqual(self.client.get('/ready').status_code, 503)

            # 3d. Incorrect non-static mount path -> unexpected_mount_path
            with patch.dict(os.environ, {'PRIVATE_VOLUME_MOUNT_PATH': wrong_vol}, clear=False):
                ok_wr, code_wr = ApartmentService.verify_persistent_media_storage(create_dirs=False)
                self.assertFalse(ok_wr)
                self.assertEqual(code_wr, 'unexpected_mount_path')

            # 3e. Non-mounted directory -> volume_not_mounted
            with patch.dict(os.environ, {'PRIVATE_VOLUME_MOUNT_PATH': private_vol}, clear=False):
                with patch.object(ApartmentService, '_is_genuine_mountpoint', return_value=False):
                    ok_nm, code_nm = ApartmentService.verify_persistent_media_storage(create_dirs=False)
                    self.assertFalse(ok_nm)
                    self.assertEqual(code_nm, 'volume_not_mounted')

            # 3f. Private root outside mounted persistent volume -> media_root_outside_volume
            self.app.config['PRIVATE_MEDIA_ROOT'] = outside_root
            with patch.dict(os.environ, {'PRIVATE_VOLUME_MOUNT_PATH': private_vol}, clear=False):
                with patch.object(ApartmentService, '_is_genuine_mountpoint', return_value=True):
                    ok_out, code_out = ApartmentService.verify_persistent_media_storage(create_dirs=False)
                    self.assertFalse(ok_out)
                    self.assertEqual(code_out, 'media_root_outside_volume')
            self.app.config['PRIVATE_MEDIA_ROOT'] = None

            # 4. Successful dedicated private volume alongside public room-photos mount:
            #    RAILWAY_VOLUME_MOUNT_PATH stays /app/app/static/uploads while PRIVATE_VOLUME_MOUNT_PATH=private_vol
            env_dual = {
                'RAILWAY_VOLUME_MOUNT_PATH': '/app/app/static/uploads',
                'PRIVATE_VOLUME_MOUNT_PATH': private_vol,
            }
            with patch.dict(os.environ, env_dual, clear=False):
                with patch.object(ApartmentService, '_is_genuine_mountpoint', return_value=True):
                    ok_ready, code_ready = ApartmentService.verify_persistent_media_storage(create_dirs=True)
                    self.assertTrue(ok_ready)
                    self.assertEqual(code_ready, 'ready')
                    self.assertTrue(os.path.isdir(os.path.join(private_vol, 'private_uploads', 'properties')))
                    self.assertTrue(os.path.isdir(os.path.join(private_vol, 'private_uploads', 'payment_proofs')))
                    self.assertTrue(os.path.isdir(os.path.join(private_vol, 'private_uploads', 'legacy_recovery')))
                    self.assertEqual(self.client.get('/ready').status_code, 200)

                    # 4a. Read-only volume -> readable=True, writable=False (read_only_filesystem), /ready=503
                    with patch('tempfile.mkstemp', side_effect=OSError(errno.EROFS, 'Read-only file system')):
                        ro_r, _ = ApartmentService.verify_persistent_media_storage(create_dirs=False, require_writable=False)
                        ro_w, ro_code = ApartmentService.verify_persistent_media_storage(create_dirs=False, require_writable=True)
                        self.assertTrue(ro_r)
                        self.assertFalse(ro_w)
                        self.assertEqual(ro_code, 'read_only_filesystem')
                        self.assertEqual(self.client.get('/ready').status_code, 503)

                    # 4b. Private image storage + published delivery + legacy recovery storage
                    img_fs = FileStorage(io.BytesIO(self._make_png_bytes('PNG')), filename='suite_priv.png', content_type='image/png')
                    rel_img, abs_img, img_err = ApartmentService.validate_and_save_private_image(img_fs)
                    self.assertIsNone(img_err)
                    self.assertTrue(rel_img.startswith('private/properties/'))
                    self.assertTrue(ApartmentService._is_path_within(private_vol, abs_img))
                    self.assertFalse(ApartmentService._is_path_inside_static(abs_img))

                    rec_dir = ApartmentService._legacy_recovery_dir(create_dirs=True)
                    self.assertTrue(ApartmentService._is_path_within(private_vol, rec_dir))

                    apt_img = ApartmentImage(
                        apartment_id=self.apt.apartment_id,
                        uploaded_by=self.admin_ok.user_id,
                        image_url=rel_img,
                        category='bedroom',
                        is_published=True,
                        sort_order=0
                    )
                    db.session.add(apt_img)
                    db.session.commit()

                    self._logout()
                    r_img = self.client.get(f'/apartments/images/{apt_img.image_id}')
                    self.assertEqual(r_img.status_code, 200)

                    # 4c. Private payment-proof storage + unauthorized denial + authorized retrieval & audit
                    b_p, _, _ = self._create_booking_with_receipt(self.cust_a, day_offset=240, verified=False)
                    Payment.query.filter_by(booking_id=b_p.booking_id).delete()
                    db.session.commit()
                    proof_fs = FileStorage(io.BytesIO(self._make_pdf_bytes()), filename='receipt_priv.pdf', content_type='application/pdf')
                    pay_p, p_err = self.payment_service.process_bank_transfer_deposit(
                        booking_id=b_p.booking_id,
                        amount=round(float(b_p.final_amount) + float(b_p.caution_fee or 50000.0), 2),
                        proof_file=proof_fs,
                        user_id=self.cust_a.user_id
                    )
                    self.assertIsNotNone(pay_p, p_err)
                    self.assertTrue(pay_p.payment_proof_path.startswith('private/payment_proofs/'))
                    resolved_proof = PaymentService.resolve_payment_proof_disk_path(pay_p.payment_proof_path)
                    self.assertIsNotNone(resolved_proof)
                    self.assertTrue(ApartmentService._is_path_within(private_vol, resolved_proof))
                    self.assertFalse(ApartmentService._is_path_inside_static(resolved_proof))

                    # Unauthorized customer denied (403)
                    self._login(self.cust_b)
                    r_unauth_pf = self.client.get(f'/payments/{pay_p.payment_id}/proof')
                    self.assertEqual(r_unauth_pf.status_code, 403)

                    # Authorized admin retrieves with security headers & durable audit
                    self._login(self.admin_ok)
                    r_adm_pf = self.client.get(f'/admin/payments/{pay_p.payment_id}/proof')
                    self.assertEqual(r_adm_pf.status_code, 200)
                    self.assertIn('no-store', r_adm_pf.headers.get('Cache-Control', ''))
                    self.assertEqual(r_adm_pf.headers.get('X-Content-Type-Options'), 'nosniff')
                    self.assertEqual(r_adm_pf.headers.get('Content-Security-Policy'), "default-src 'none'")
                    self.assertIsNotNone(AuditLog.query.filter_by(action='VIEW_PAYMENT_PROOF', user_id=self.admin_ok.user_id).first())

                    # 4d. Path traversal, null-byte, absolute path, and symlink rejection
                    for bad in ('../secret.png', 'private/properties/../x.png', '/etc/passwd', 'private/properties/a\x00.png'):
                        self.assertIsNone(ApartmentService.resolve_image_disk_path(bad))
                    for bad in ('../secret.pdf', 'private/payment_proofs/../x.pdf', '/etc/passwd', 'private/payment_proofs/a\x00.pdf'):
                        self.assertIsNone(PaymentService.resolve_payment_proof_disk_path(bad))
                    with patch('os.path.islink', return_value=True):
                        self.assertIsNone(ApartmentService.resolve_image_disk_path(rel_img))
                        self.assertIsNone(PaymentService.resolve_payment_proof_disk_path(pay_p.payment_proof_path))

                    # 4e. Fail closed with 503 if mount disappears at read time
                    with patch.object(ApartmentService, '_is_genuine_mountpoint', return_value=False):
                        r_pf_503 = self.client.get(f'/admin/payments/{pay_p.payment_id}/proof')
                        self.assertEqual(r_pf_503.status_code, 503)
                        r_pf_cust_503 = self.client.get(f'/payments/{pay_p.payment_id}/proof')
                        self.assertEqual(r_pf_cust_503.status_code, 503)
                        r_img_503 = self.client.get(f'/apartments/images/{apt_img.image_id}')
                        self.assertEqual(r_img_503.status_code, 503)
                        r_prev_503 = self.client.get(f'/admin/apartments/images/{apt_img.image_id}/preview')
                        self.assertEqual(r_prev_503.status_code, 503)

            # 5. Local dev / test-mode compatibility (REQUIRE_PERSISTENT_MEDIA_VOLUME=False, no Railway env)
            self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = False
            self.app.config['PRIVATE_MEDIA_ROOT'] = None
            self.app.config['PRIVATE_VOLUME_MOUNT_PATH'] = None
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('RAILWAY_VOLUME_MOUNT_PATH', None)
                os.environ.pop('PRIVATE_VOLUME_MOUNT_PATH', None)
                local_base = ApartmentService._resolve_private_media_base()
                self.assertFalse(ApartmentService._is_path_inside_static(local_base))
                self.assertEqual(
                    os.path.realpath(local_base),
                    os.path.realpath(os.path.join(self.app.instance_path, 'private_uploads'))
                )
        finally:
            self.app.config['PRIVATE_MEDIA_ROOT'] = orig_private_root
            self.app.config['EXPECTED_RAILWAY_VOLUME_MOUNT_PATH'] = orig_expected
            self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = orig_req
            self.app.config['PRIVATE_VOLUME_MOUNT_PATH'] = orig_priv_mount

    # =========================================================================
    # 25. AUDIT REMEDIATION: LEGACY STATIC BLOCKING, ALL-3-DIR READINESS,
    #     CONFIG PRECEDENCE & DOCKER ENTRYPOINT HARDENING
    # =========================================================================

    def test_30_legacy_static_protection_all_private_dirs_and_entrypoint_hardening(self):
        import errno
        import shutil
        import subprocess
        import tempfile as real_tempfile
        from unittest.mock import patch
        from app.services import ApartmentService

        # ------------------------------------------------------------------
        # 1 & 2. Direct /static/ access to sensitive payment proofs, receipts,
        #        and private_uploads MUST be denied (403 no-store) without
        #        moving or deleting any legacy file on disk.
        # ------------------------------------------------------------------
        self._logout()
        blocked_static_urls = [
            '/static/uploads/payment_proofs/proof_THA-480551D8_1d58f1.jpeg',
            '/static/uploads/payment_proofs/nonexistent.pdf',
            '/static/uploads/PAYMENT_PROOFS/proof_THA-480551D8_1d58f1.jpeg',
            '/static/uploads/payment_proofs/',
            '/static/uploads/properties/../payment_proofs/proof_THA-480551D8_1d58f1.jpeg',
            '/static/uploads/receipts/pdf/.gitkeep',
            '/static/uploads/receipts/qr/.gitkeep',
            '/static/uploads/receipts/sample_receipt.pdf',
            '/static/uploads/RECEIPTS/pdf/sample.pdf',
            '/static/uploads/private_uploads/properties/test.png',
            '/static/private_uploads/payment_proofs/test.pdf',
        ]
        for url in blocked_static_urls:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 403, f"Expected 403 for blocked static URL {url}, got {resp.status_code}")
            self.assertIn('no-store', resp.headers.get('Cache-Control', ''))
            self.assertEqual(resp.headers.get('X-Content-Type-Options'), 'nosniff')
            self.assertNotIn(b'\xff\xd8\xff', resp.data)  # Must never leak JPEG bytes

        # ------------------------------------------------------------------
        # 3 & 4. Legitimate public apartment images & standard static assets
        #    MUST remain directly accessible (200), AND existing authenticated
        #    payment-proof routes MUST continue to serve legacy
        #    uploads/payment_proofs/... records with full auth, ownership/RBAC
        #    checks, audit logging, and private headers.
        #    (Creates temporary test-only files only when running in a clean
        #    container/CI image where local upload fixtures are .dockerignored;
        #    never modifies or removes any pre-existing upload files.)
        # ------------------------------------------------------------------
        temp_created_fixtures = []
        pub_prop_rel = 'uploads/properties/prop_11_7379d3a1.png'
        pub_prop_abs = os.path.join(self.app.static_folder, 'uploads', 'properties', 'prop_11_7379d3a1.png')
        if not os.path.isfile(pub_prop_abs):
            os.makedirs(os.path.dirname(pub_prop_abs), exist_ok=True)
            pub_prop_rel = 'uploads/properties/_test30_public_fixture.png'
            pub_prop_abs = os.path.join(self.app.static_folder, 'uploads', 'properties', '_test30_public_fixture.png')
            with open(pub_prop_abs, 'wb') as f_pub:
                f_pub.write(self._make_png_bytes('PNG'))
            temp_created_fixtures.append(pub_prop_abs)

        legacy_rel = 'uploads/payment_proofs/proof_THA-480551D8_1d58f1.jpeg'
        legacy_abs = os.path.join(self.app.static_folder, 'uploads', 'payment_proofs', 'proof_THA-480551D8_1d58f1.jpeg')
        expected_legacy_magic = b'\xff\xd8\xff'
        if not os.path.isfile(legacy_abs):
            os.makedirs(os.path.dirname(legacy_abs), exist_ok=True)
            legacy_rel = 'uploads/payment_proofs/_test30_legacy_proof_fixture.png'
            legacy_abs = os.path.join(self.app.static_folder, 'uploads', 'payment_proofs', '_test30_legacy_proof_fixture.png')
            with open(legacy_abs, 'wb') as f_leg:
                f_leg.write(self._make_png_bytes('PNG'))
            temp_created_fixtures.append(legacy_abs)
            expected_legacy_magic = b'\x89PNG'

        try:
            # Confirm direct static access to the actual legacy proof file on disk is 403
            r_direct_leg = self.client.get(f'/static/{legacy_rel}')
            self.assertEqual(r_direct_leg.status_code, 403)
            self.assertNotIn(expected_legacy_magic, r_direct_leg.data)

            for public_url in (
                f'/static/{pub_prop_rel}',
                '/static/images/Brandlogo.png',
                '/static/images/apartments/default.jpg',
            ):
                r_pub = self.client.get(public_url)
                try:
                    self.assertEqual(r_pub.status_code, 200, f"Public static asset broken: {public_url}")
                    self.assertGreater(len(r_pub.data), 0)
                finally:
                    r_pub.close()

            self.assertTrue(os.path.isfile(legacy_abs), "Expected legacy proof fixture to exist on disk")

            b_leg, p_leg, _ = self._create_booking_with_receipt(self.cust_a, day_offset=270, verified=False)
            p_leg.payment_method = 'bank_transfer'
            p_leg.payment_proof_path = legacy_rel
            db.session.commit()

            # Unauthenticated denied
            self._logout()
            self.assertIn(self.client.get(f'/payments/{p_leg.payment_id}/proof').status_code, (302, 401, 403))
            self.assertIn(self.client.get(f'/admin/payments/{p_leg.payment_id}/proof').status_code, (302, 401, 403))

            # Other customer (IDOR) denied
            self._login(self.cust_b)
            self.assertEqual(self.client.get(f'/payments/{p_leg.payment_id}/proof').status_code, 403)

            # Owning customer allowed with private security headers
            self._login(self.cust_a)
            r_owner_leg = self.client.get(f'/payments/{p_leg.payment_id}/proof')
            self.assertEqual(r_owner_leg.status_code, 200)
            self.assertIn('no-store', r_owner_leg.headers.get('Cache-Control', ''))
            self.assertEqual(r_owner_leg.headers.get('X-Content-Type-Options'), 'nosniff')
            self.assertEqual(r_owner_leg.headers.get('Content-Security-Policy'), "default-src 'none'")
            self.assertTrue(r_owner_leg.data.startswith(expected_legacy_magic))

            # Authorized admin allowed + durable VIEW_PAYMENT_PROOF audit log created
            self._login(self.admin_ok)
            prior_audit_count = AuditLog.query.filter_by(action='VIEW_PAYMENT_PROOF', user_id=self.admin_ok.user_id).count()
            r_admin_leg = self.client.get(f'/admin/payments/{p_leg.payment_id}/proof')
            self.assertEqual(r_admin_leg.status_code, 200)
            self.assertIn('no-store', r_admin_leg.headers.get('Cache-Control', ''))
            self.assertEqual(r_admin_leg.headers.get('Content-Security-Policy'), "default-src 'none'")
            self.assertGreater(
                AuditLog.query.filter_by(action='VIEW_PAYMENT_PROOF', user_id=self.admin_ok.user_id).count(),
                prior_audit_count,
            )
        finally:
            for tmp_p in temp_created_fixtures:
                try:
                    if os.path.exists(tmp_p):
                        os.remove(tmp_p)
                except OSError:
                    pass

        # ------------------------------------------------------------------
        # 8, 9, 10 & 11. All three required private directories
        #    (properties/, payment_proofs/, legacy_recovery/) must exist,
        #    be contained inside the private root, and pass real write probes.
        #    Missing or unwritable payment_proofs/ or legacy_recovery/ MUST
        #    fail /ready even when properties/ is writable.
        # ------------------------------------------------------------------
        priv_vol = os.path.join(self.tmp_dir, 'audit_priv_vol')
        os.makedirs(priv_vol, exist_ok=True)
        orig_private_root = self.app.config.get('PRIVATE_MEDIA_ROOT')
        orig_expected = self.app.config.get('EXPECTED_RAILWAY_VOLUME_MOUNT_PATH')
        orig_req = self.app.config.get('REQUIRE_PERSISTENT_MEDIA_VOLUME')
        orig_priv_mount = self.app.config.get('PRIVATE_VOLUME_MOUNT_PATH')

        try:
            # 11a. Static traversal normalization in Python (_is_path_inside_static)
            self.assertTrue(ApartmentService._is_path_inside_static('/app/instance/../app/static/uploads'))
            self.assertTrue(ApartmentService._is_path_inside_static('/app/./app/static/uploads/private_uploads'))

            # 11b. Private root equal to mount root or empty expected mount rejected
            self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = True
            self.app.config['EXPECTED_RAILWAY_VOLUME_MOUNT_PATH'] = ''
            ok_empty, code_empty = ApartmentService.verify_persistent_media_storage(create_dirs=False)
            self.assertFalse(ok_empty)
            self.assertEqual(code_empty, 'missing_expected_mount')

            self.app.config['EXPECTED_RAILWAY_VOLUME_MOUNT_PATH'] = priv_vol
            self.app.config['PRIVATE_VOLUME_MOUNT_PATH'] = priv_vol
            self.app.config['PRIVATE_MEDIA_ROOT'] = priv_vol  # equal to mount root -> forbidden
            with patch.object(ApartmentService, '_is_genuine_mountpoint', return_value=True):
                ok_eq, code_eq = ApartmentService.verify_persistent_media_storage(create_dirs=False)
                self.assertFalse(ok_eq)
                self.assertEqual(code_eq, 'media_root_equals_mount')

            # Reset to valid child private root
            self.app.config['PRIVATE_MEDIA_ROOT'] = None
            base_priv = os.path.join(priv_vol, 'private_uploads')
            props_dir = os.path.join(base_priv, 'properties')
            proofs_dir = os.path.join(base_priv, 'payment_proofs')
            recovery_dir = os.path.join(base_priv, 'legacy_recovery')

            with patch.object(ApartmentService, '_is_genuine_mountpoint', return_value=True):
                # Initialize all 3 dirs and confirm genuine write probes succeed & clean up all .probe_* files
                ok_all, code_all = ApartmentService.verify_persistent_media_storage(create_dirs=True, require_writable=True)
                self.assertTrue(ok_all)
                self.assertEqual(code_all, 'ready')
                self.assertEqual(self.client.get('/ready').status_code, 200)
                for d in (props_dir, proofs_dir, recovery_dir):
                    leftovers = [f for f in os.listdir(d) if f.startswith('.probe_')]
                    self.assertEqual(leftovers, [], f"Leftover probe files in {d}: {leftovers}")

                # 8. Missing payment_proofs/ -> readiness MUST fail (503) even though properties/ is writable
                shutil.rmtree(proofs_dir)
                ok_mp, code_mp = ApartmentService.verify_persistent_media_storage(create_dirs=False, require_writable=True)
                self.assertFalse(ok_mp)
                self.assertEqual(code_mp, 'payment_proofs_dir_missing')
                self.assertEqual(self.client.get('/ready').status_code, 503)
                os.makedirs(proofs_dir, exist_ok=True)
                self.assertEqual(self.client.get('/ready').status_code, 200)

                # 10a. Missing legacy_recovery/ -> readiness MUST fail (503) even though properties/ & payment_proofs/ are writable
                shutil.rmtree(recovery_dir)
                ok_mr, code_mr = ApartmentService.verify_persistent_media_storage(create_dirs=False, require_writable=True)
                self.assertFalse(ok_mr)
                self.assertEqual(code_mr, 'legacy_recovery_dir_missing')
                self.assertEqual(self.client.get('/ready').status_code, 503)
                os.makedirs(recovery_dir, exist_ok=True)
                self.assertEqual(self.client.get('/ready').status_code, 200)

                # 9. Unwritable payment_proofs/ (while properties/ genuinely passes real mkstemp probe) -> readiness MUST fail (503)
                orig_mkstemp = real_tempfile.mkstemp

                def _fail_only_proofs(*args, **kwargs):
                    target = kwargs.get('dir')
                    if target and os.path.realpath(target) == os.path.realpath(proofs_dir):
                        raise PermissionError(errno.EACCES, 'Permission denied', target)
                    return orig_mkstemp(*args, **kwargs)

                with patch('tempfile.mkstemp', side_effect=_fail_only_proofs):
                    ok_up, code_up = ApartmentService.verify_persistent_media_storage(create_dirs=False, require_writable=True)
                    self.assertFalse(ok_up)
                    self.assertEqual(code_up, 'permission_denied')
                    self.assertEqual(self.client.get('/ready').status_code, 503)
                # Confirm real probe in properties/ cleaned up its own temp file
                self.assertEqual([f for f in os.listdir(props_dir) if f.startswith('.probe_')], [])

                # 10b. Unwritable legacy_recovery/ (while properties/ and payment_proofs/ pass real mkstemp probes) -> readiness MUST fail (503)
                def _fail_only_recovery(*args, **kwargs):
                    target = kwargs.get('dir')
                    if target and os.path.realpath(target) == os.path.realpath(recovery_dir):
                        raise OSError(errno.EROFS, 'Read-only file system', target)
                    return orig_mkstemp(*args, **kwargs)

                with patch('tempfile.mkstemp', side_effect=_fail_only_recovery):
                    ok_ur, code_ur = ApartmentService.verify_persistent_media_storage(create_dirs=False, require_writable=True)
                    self.assertFalse(ok_ur)
                    self.assertEqual(code_ur, 'read_only_filesystem')
                    self.assertEqual(self.client.get('/ready').status_code, 503)
                self.assertEqual([f for f in os.listdir(props_dir) if f.startswith('.probe_')], [])
                self.assertEqual([f for f in os.listdir(proofs_dir) if f.startswith('.probe_')], [])

            # 12. Local development / isolated test mode still works cleanly without Railway env
            self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = False
            self.app.config['PRIVATE_VOLUME_MOUNT_PATH'] = None
            self.app.config['PRIVATE_MEDIA_ROOT'] = None
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('RAILWAY_VOLUME_MOUNT_PATH', None)
                os.environ.pop('PRIVATE_VOLUME_MOUNT_PATH', None)
                ok_loc, code_loc = ApartmentService.verify_persistent_media_storage(create_dirs=True, require_writable=True)
                self.assertTrue(ok_loc)
                self.assertEqual(code_loc, 'ready')
                self.assertEqual(self.client.get('/ready').status_code, 200)
        finally:
            self.app.config['PRIVATE_MEDIA_ROOT'] = orig_private_root
            self.app.config['EXPECTED_RAILWAY_VOLUME_MOUNT_PATH'] = orig_expected
            self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = orig_req
            self.app.config['PRIVATE_VOLUME_MOUNT_PATH'] = orig_priv_mount

        # ------------------------------------------------------------------
        # 5, 6 & 7. docker-entrypoint.sh hardening verification
        #   - Verifies validation happens before root mkdir/chown/chmod.
        #   - When a POSIX shell can run (Linux/Docker/CI), executes real
        #     docker-entrypoint.sh --validate-private-paths test matrix.
        # ------------------------------------------------------------------
        entrypoint_path = os.path.join(PROJECT_ROOT, 'docker-entrypoint.sh')
        with open(entrypoint_path, 'r', encoding='utf-8') as ep_f:
            ep_src = ep_f.read()

        self.assertIn('require_canonicalizer', ep_src)
        self.assertIn('realpath -m', ep_src)
        self.assertIn('has_dotdot_segment', ep_src)
        self.assertIn('is_inside_static_tree', ep_src)
        self.assertIn('chown -hRP 10001:10001', ep_src)
        self.assertLess(ep_src.index('validate_private_media_paths &&'), ep_src.index('mkdir -p'))

        if os.name == 'posix':
            sh_bin = shutil.which('sh')
            self.assertIsNotNone(sh_bin, "POSIX sh must be present for entrypoint validation tests")

            def _run_ep(env_overrides):
                env = os.environ.copy()
                for k in ('EXPECTED_RAILWAY_VOLUME_MOUNT_PATH', 'PRIVATE_VOLUME_MOUNT_PATH', 'PRIVATE_MEDIA_ROOT'):
                    env.pop(k, None)
                env.update(env_overrides)
                return subprocess.run(
                    [sh_bin, entrypoint_path, '--validate-private-paths'],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )

            # Valid layout accepted
            ok_ep = _run_ep({
                'EXPECTED_RAILWAY_VOLUME_MOUNT_PATH': '/app/instance',
                'PRIVATE_VOLUME_MOUNT_PATH': '/app/instance',
                'PRIVATE_MEDIA_ROOT': '/app/instance/private_uploads',
            })
            self.assertEqual(ok_ep.returncode, 0, ok_ep.stderr)

            # Invalid layouts MUST all be rejected (non-zero)
            invalid_cases = [
                {'EXPECTED_RAILWAY_VOLUME_MOUNT_PATH': ''},
                {'EXPECTED_RAILWAY_VOLUME_MOUNT_PATH': '/app/instance', 'PRIVATE_VOLUME_MOUNT_PATH': ''},
                {'EXPECTED_RAILWAY_VOLUME_MOUNT_PATH': '/app/instance', 'PRIVATE_VOLUME_MOUNT_PATH': '/data/other'},
                {'EXPECTED_RAILWAY_VOLUME_MOUNT_PATH': '/app/app/static/uploads', 'PRIVATE_VOLUME_MOUNT_PATH': '/app/app/static/uploads'},
                {'EXPECTED_RAILWAY_VOLUME_MOUNT_PATH': '/app/instance', 'PRIVATE_VOLUME_MOUNT_PATH': '/app/instance', 'PRIVATE_MEDIA_ROOT': '/app/instance/../app/static/uploads'},
                {'EXPECTED_RAILWAY_VOLUME_MOUNT_PATH': '/app/instance', 'PRIVATE_VOLUME_MOUNT_PATH': '/app/instance', 'PRIVATE_MEDIA_ROOT': '/app/./app/static/uploads'},
                {'EXPECTED_RAILWAY_VOLUME_MOUNT_PATH': '/app/instance', 'PRIVATE_VOLUME_MOUNT_PATH': '/app/instance', 'PRIVATE_MEDIA_ROOT': '/tmp/outside_mount'},
                {'EXPECTED_RAILWAY_VOLUME_MOUNT_PATH': '/app/instance', 'PRIVATE_VOLUME_MOUNT_PATH': '/app/instance', 'PRIVATE_MEDIA_ROOT': '/app/instance'},
            ]
            for bad_env in invalid_cases:
                res = _run_ep(bad_env)
                self.assertNotEqual(res.returncode, 0, f"Expected entrypoint rejection for {bad_env}")


if __name__ == '__main__':
    unittest.main()
