import csv
import hashlib
import hmac
import io
import json
import os
import unittest
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

from app import create_app
from app.extensions import db
from app.models import (
    Admin,
    Agent,
    Apartment,
    AuditLog,
    Availability,
    Booking,
    Commission,
    CorporateAuditLog,
    CorporateEnquiry,
    Notification,
    Payment,
    Receipt,
    Role,
    User,
)
from app.seed import seed_database
from app.services import BookingService, PaymentService
from tests.conftest import clean_test_db, seed_test_apartment


class TestPhase2TrackACorrectivePass(unittest.TestCase):
    """
    Focused regression & idempotency tests for the Phase 2 Track A Corrective Pass:
      1. Bank-transfer proof upload vs. explicit admin verification workflow
      2. Inventory locking, atomic management reservations, pending-hold protection
      3. Admin, Customer, and SuperAdmin status & financial reporting compatibility
      4. Payment idempotency, late/duplicate payment invariants, and 7%/3% referral rules

    Note: Tests run against in-memory SQLite (`sqlite:///:memory:`). SQLAlchemy
    `.with_for_update()` calls are executed cleanly on the ORM layer, but SQLite
    does not enforce MySQL InnoDB row-level locks. Live MySQL lock contention
    requires staging validation against MySQL/InnoDB.
    """

    def setUp(self):
        os.environ['TEST_DATABASE_URL'] = 'sqlite:///:memory:'
        self.app = create_app('testing')
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['PAYSTACK_SECRET_KEY'] = 'sk_test_phase2_corrective_secret'
        self.ctx = self.app.app_context()
        self.ctx.push()
        clean_test_db()
        db.create_all()
        seed_database(self.app)
        seed_test_apartment()
        self.client = self.app.test_client()

        self.booking_service = BookingService()
        self.payment_service = PaymentService()

        # Ensure roles exist
        self.admin_role = Role.query.filter_by(role_name='Admin').first()
        if not self.admin_role:
            self.admin_role = Role(role_name='Admin', hierarchy_level=3)
            db.session.add(self.admin_role)

        self.superadmin_role = Role.query.filter_by(role_name='SuperAdmin').first()
        if not self.superadmin_role:
            self.superadmin_role = Role(role_name='SuperAdmin', hierarchy_level=4)
            db.session.add(self.superadmin_role)

        self.customer_role = Role.query.filter_by(role_name='Customer').first()
        if not self.customer_role:
            self.customer_role = Role(role_name='Customer', hierarchy_level=1)
            db.session.add(self.customer_role)

        self.agent_role = Role.query.filter_by(role_name='Agent').first()
        if not self.agent_role:
            self.agent_role = Role(role_name='Agent', hierarchy_level=2)
            db.session.add(self.agent_role)
        db.session.commit()

        # Create Admin user
        self.admin_user = User.query.filter_by(email='corrective.admin@theheight.test').first()
        if not self.admin_user:
            self.admin_user = User(
                role_id=self.admin_role.role_id,
                full_name='Corrective Admin',
                email='corrective.admin@theheight.test',
                phone='08011110001',
                status='active'
            )
            self.admin_user.set_password('AdminPass123!')
            db.session.add(self.admin_user)
            db.session.flush()
        if not Admin.query.filter_by(user_id=self.admin_user.user_id).first():
            db.session.add(Admin(
                user_id=self.admin_user.user_id,
                can_manage_bookings=True,
                can_manage_payments=True,
                can_manage_apartments=True,
                can_manage_agents=True,
                is_active=True
            ))

        # Create SuperAdmin user
        self.superadmin_user = User.query.filter_by(email='corrective.super@theheight.test').first()
        if not self.superadmin_user:
            self.superadmin_user = User(
                role_id=self.superadmin_role.role_id,
                full_name='Corrective SuperAdmin',
                email='corrective.super@theheight.test',
                phone='08011110002',
                status='active'
            )
            self.superadmin_user.set_password('SuperPass123!')
            db.session.add(self.superadmin_user)

        # Create regular Customer user
        self.customer_user = User.query.filter_by(email='corrective.customer@theheight.test').first()
        if not self.customer_user:
            self.customer_user = User(
                role_id=self.customer_role.role_id,
                full_name='Corrective Guest',
                email='corrective.customer@theheight.test',
                phone='08011110003',
                status='active'
            )
            self.customer_user.set_password('GuestPass123!')
            db.session.add(self.customer_user)

        # Create Active Referral Agent
        self.agent_user = User.query.filter_by(email='corrective.agent@theheight.test').first()
        if not self.agent_user:
            self.agent_user = User(
                role_id=self.agent_role.role_id,
                full_name='Corrective Agent',
                email='corrective.agent@theheight.test',
                phone='08011110004',
                status='active'
            )
            self.agent_user.set_password('AgentPass123!')
            db.session.add(self.agent_user)
            db.session.flush()
            self.agent = Agent(
                user_id=self.agent_user.user_id,
                agent_code='AGTCORR01',
                commission_rate=7.00,
                status='active'
            )
            db.session.add(self.agent)
        else:
            self.agent = Agent.query.filter_by(user_id=self.agent_user.user_id).first()

        db.session.commit()
        self._uploaded_files = []

    def tearDown(self):
        for fpath in self._uploaded_files:
            if fpath and os.path.exists(fpath):
                try:
                    os.remove(fpath)
                except OSError:
                    pass
        clean_test_db()
        self.ctx.pop()

    def _login_user(self, user):
        from flask import g
        g.pop('_login_user', None)
        with self.client.session_transaction() as sess:
            sess.clear()
            sess['_user_id'] = str(user.user_id)
            sess['_fresh'] = True
            if getattr(user, 'is_superadmin', False):
                from app import stamp_superadmin_auth_session
                stamp_superadmin_auth_session(sess)

    def _create_booking(self, apt_id=None, day_offset=10, nights=2, email='guest@example.com', referral_code=None):
        apt = Apartment.query.get(apt_id) if apt_id else Apartment.query.first()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=day_offset)
        cout = cin + timedelta(days=nights)
        return self.booking_service.create_booking(
            apartment_id=apt.apartment_id,
            check_in_date=cin,
            check_out_date=cout,
            guest_name='Test Guest',
            guest_email=email,
            guest_phone='08012345678',
            referral_code=referral_code
        )

    def _sign_webhook(self, raw_bytes):
        secret = self.app.config['PAYSTACK_SECRET_KEY'].encode('utf-8')
        return hmac.new(secret, raw_bytes, hashlib.sha512).hexdigest()

    def _mock_paystack_verify(self, reference, amount_kobo, status='success'):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            'status': True,
            'message': 'Verification successful',
            'data': {
                'status': status,
                'reference': reference,
                'amount': amount_kobo,
                'currency': 'NGN'
            }
        }
        return resp

    # =========================================================================
    # 1. BANK TRANSFER VERIFICATION WORKFLOW
    # =========================================================================

    def test_bank_transfer_proof_upload_uses_server_total_and_leaves_booking_pending(self):
        from PIL import Image as PILImage
        booking, _ = self._create_booking(day_offset=12, nights=2, email=self.customer_user.email)
        booking.user_id = self.customer_user.user_id
        db.session.commit()
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)

        self._login_user(self.customer_user)

        # Valid in-memory PNG proof; client attempts to tamper with deposit_amount=1.00
        img_buf = io.BytesIO()
        PILImage.new('RGB', (16, 16), color=(10, 120, 200)).save(img_buf, format='PNG')
        img_buf.seek(0)
        valid_png = (img_buf, 'transfer_receipt.png')
        resp = self.client.post(
            f'/bookings/detail/{booking.booking_ref}',
            data={
                'payment_method': 'bank_transfer',
                'deposit_amount': '1.00',
                'payment_proof': valid_png
            },
            content_type='multipart/form-data'
        )
        self.assertEqual(resp.status_code, 302)

        refreshed_b = Booking.query.get(booking.booking_id)
        self.assertEqual(refreshed_b.status, 'pending')
        self.assertEqual(refreshed_b.payment_status, 'PENDING_PAYMENT')

        pay = Payment.query.filter_by(booking_id=booking.booking_id).first()
        self.assertIsNotNone(pay)
        self.assertEqual(pay.payment_method, 'bank_transfer')
        self.assertEqual(pay.status, 'pending')
        self.assertEqual(pay.verification_status, 'pending')
        self.assertAlmostEqual(float(pay.amount), expected_total, places=2)
        self.assertIsNotNone(pay.payment_proof_path)
        self.assertTrue(pay.payment_proof_path.startswith('private/payment_proofs/'))
        resolved_proof = PaymentService.resolve_payment_proof_disk_path(pay.payment_proof_path)
        if resolved_proof:
            self._uploaded_files.append(resolved_proof)

        # No receipt and no commission generated upon upload
        self.assertEqual(Receipt.query.filter_by(payment_id=pay.payment_id).count(), 0)
        self.assertEqual(Commission.query.filter_by(booking_id=booking.booking_id).count(), 0)

    def test_bank_transfer_missing_proof_rejected(self):
        booking, _ = self._create_booking(day_offset=14, nights=2, email='btnoproof@example.com')
        upload_dir = os.path.join(self.app.root_path, 'static', 'uploads', 'payments')
        pay, msg = self.payment_service.process_bank_transfer_deposit(booking.booking_id, 999999.00, None, upload_dir)
        self.assertIsNone(pay)
        self.assertIn('proof', msg.lower())
        self.assertEqual(Payment.query.filter_by(booking_id=booking.booking_id).count(), 0)

    def test_admin_confirm_rejects_unverified_bank_proof_while_explicit_verify_succeeds_idempotently(self):
        # Referral booking so we also verify 7% commission is NOT triggered at bank-transfer verification
        booking, _ = self._create_booking(
            day_offset=16, nights=2, email='btverify@example.com', referral_code='AGTCORR01'
        )
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)
        proof_pay = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='bank_transfer',
            payment_gateway='bank_transfer',
            transaction_ref='TXN-BT-VERIFY01',
            payment_proof_path='uploads/payments/bt_proof_01.png',
            status='pending',
            verification_status='pending'
        )
        db.session.add(proof_pay)
        db.session.commit()

        # Non-admin user cannot verify payment
        self._login_user(self.customer_user)
        unauth_resp = self.client.post(f'/admin/payments/{proof_pay.payment_id}/verify')
        self.assertIn(unauth_resp.status_code, (302, 403))
        self.assertEqual(Payment.query.get(proof_pay.payment_id).status, 'pending')

        # Log in as Admin
        self._login_user(self.admin_user)

        # Admin bookings page renders proof link and explicit Verify Payment Received button
        page_resp = self.client.get('/admin/bookings')
        self.assertEqual(page_resp.status_code, 200)
        html = page_resp.get_data(as_text=True)
        self.assertIn('View Uploaded Payment Proof', html)
        self.assertIn('Verify Payment Received', html)
        self.assertIn(f'/admin/payments/{proof_pay.payment_id}/verify', html)
        self.assertIn('Proof Uploaded (Unverified)', html)

        # Ordinary Confirm Booking MUST NOT auto-verify pending proof
        confirm_resp = self.client.post(
            f'/admin/bookings/{booking.booking_id}/status',
            data={'status': 'confirmed'}
        )
        self.assertEqual(confirm_resp.status_code, 302)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(proof_pay.payment_id).status, 'pending')
        self.assertEqual(Receipt.query.filter_by(payment_id=proof_pay.payment_id).count(), 0)

        # Explicit Admin Verification route verifies payment, confirms booking, blocks Availability, issues 1 receipt
        verify_resp = self.client.post(f'/admin/payments/{proof_pay.payment_id}/verify')
        self.assertEqual(verify_resp.status_code, 302)

        refreshed_p = Payment.query.get(proof_pay.payment_id)
        refreshed_b = Booking.query.get(booking.booking_id)
        self.assertEqual(refreshed_p.status, 'verified')
        self.assertEqual(refreshed_p.verification_status, 'verified')
        self.assertEqual(refreshed_p.verified_by, self.admin_user.user_id)
        self.assertIsNotNone(refreshed_p.receipt_number)
        self.assertEqual(refreshed_b.status, 'confirmed')
        self.assertEqual(refreshed_b.payment_status, 'VERIFIED')
        self.assertEqual(Receipt.query.filter_by(payment_id=proof_pay.payment_id).count(), 1)
        self.assertEqual(
            Availability.query.filter_by(
                apartment_id=booking.apartment_id, date=booking.check_in, status='booked'
            ).count(),
            1
        )
        # Audit log recorded
        self.assertGreaterEqual(
            AuditLog.query.filter_by(action='VERIFY_BANK_TRANSFER_PAYMENT').count(), 1
        )
        # Commission MUST NOT be generated yet (checkout-only business rule)
        self.assertEqual(Commission.query.filter_by(booking_id=booking.booking_id).count(), 0)
        self.assertFalse(refreshed_b.commission_generated)

        # Repeated explicit verification is strictly idempotent (still 1 receipt)
        repeat_resp = self.client.post(f'/admin/payments/{proof_pay.payment_id}/verify')
        self.assertEqual(repeat_resp.status_code, 302)
        self.assertEqual(Receipt.query.filter_by(payment_id=proof_pay.payment_id).count(), 1)

        # Complete stay checkout -> generates 7% commission on room total_price ONLY (excluding ₦50k caution fee)
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_in'})
        self.assertEqual(Commission.query.filter_by(booking_id=booking.booking_id).count(), 0)
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_out'})

        comms = Commission.query.filter_by(booking_id=booking.booking_id).all()
        self.assertEqual(len(comms), 1)
        expected_comm = round(float(booking.total_price) * 0.07, 2)
        self.assertAlmostEqual(float(comms[0].commission_amount), expected_comm, places=2)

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

    def test_verify_payment_rejects_failed_expired_mismatched_and_conflicting_attempts(self):
        studio = self._get_isolated_single_unit()
        booking, _ = self._create_booking(apt_id=studio.apartment_id, day_offset=20, nights=2, email='btrej@example.com')
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)

        # 1. Failed payment rejected
        failed_p = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='bank_transfer',
            transaction_ref='TXN-BT-FAIL',
            payment_proof_path='uploads/payments/fail.png',
            status='failed',
            verification_status='failed'
        )
        # 2. Expired payment rejected
        expired_p = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='bank_transfer',
            transaction_ref='TXN-BT-EXP',
            payment_proof_path='uploads/payments/exp.png',
            status='expired',
            verification_status='expired'
        )
        # 3. Amount-mismatched pending payment rejected
        short_p = Payment(
            booking_id=booking.booking_id,
            amount=expected_total - 10000.00,
            payment_method='bank_transfer',
            transaction_ref='TXN-BT-SHORT',
            payment_proof_path='uploads/payments/short.png',
            status='pending',
            verification_status='pending'
        )
        # 4. Proof-less bank transfer rejected
        noproof_p = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='bank_transfer',
            transaction_ref='TXN-BT-NOPROOF',
            payment_proof_path=None,
            status='pending',
            verification_status='pending'
        )
        db.session.add_all([failed_p, expired_p, short_p, noproof_p])
        db.session.commit()

        for bad_pay in (failed_p, expired_p, short_p, noproof_p):
            ok, _ = self.payment_service.verify_payment(bad_pay.payment_id, self.admin_user.user_id)
            self.assertFalse(ok)
            self.assertEqual(Receipt.query.filter_by(payment_id=bad_pay.payment_id).count(), 0)

        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')

        # 5. Valid pending payment rejected when dates are blocked (inventory conflict)
        valid_p = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='bank_transfer',
            transaction_ref='TXN-BT-CONF',
            payment_proof_path='uploads/payments/conf.png',
            status='pending',
            verification_status='pending'
        )
        db.session.add(valid_p)
        db.session.add(Availability(apartment_id=studio.apartment_id, date=booking.check_in, status='blocked'))
        db.session.commit()

        ok, msg = self.payment_service.verify_payment(valid_p.payment_id, self.admin_user.user_id)
        self.assertFalse(ok)
        self.assertIn('conflict', msg.lower())
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(valid_p.payment_id).status, 'pending')

    # =========================================================================
    # 2. INVENTORY LOCKING & ATOMICITY (MANAGEMENT RESERVATION & BLOCKING)
    # =========================================================================

    def test_management_reservation_atomic_confirm_and_rejects_blocked_unit(self):
        studio = self._get_isolated_single_unit()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=26)
        cout = today + timedelta(days=28)

        self._login_user(self.admin_user)

        # Succeeds atomically on free dates
        resp = self.client.post(
            '/admin/bookings/management-reservation',
            data={
                'apartment_id': studio.apartment_id,
                'booking_type': 'regular',
                'guest_name': 'VIP Management Guest',
                'guest_email': 'vip.mgmt@example.com',
                'guest_phone': '08055551111',
                'guest_count': 2,
                'check_in': cin.strftime('%Y-%m-%d'),
                'check_out': cout.strftime('%Y-%m-%d'),
                'special_requests': 'Early check-in'
            }
        )
        self.assertEqual(resp.status_code, 302)
        created = Booking.query.filter_by(guest_email='vip.mgmt@example.com').first()
        self.assertIsNotNone(created)
        self.assertEqual(created.status, 'confirmed')
        self.assertEqual(created.payment_status, 'VERIFIED')
        self.assertEqual(
            Availability.query.filter_by(apartment_id=studio.apartment_id, date=cin, status='booked').count(), 1
        )
        self.assertGreaterEqual(
            AuditLog.query.filter_by(action='CREATE_MANAGEMENT_RESERVATION').count(), 1
        )

        # Second overlapping management reservation on the exact same unit MUST be rejected without leaving partial rows
        before_count = Booking.query.count()
        resp2 = self.client.post(
            '/admin/bookings/management-reservation',
            data={
                'apartment_id': studio.apartment_id,
                'booking_type': 'regular',
                'guest_name': 'Overlap Guest',
                'guest_email': 'overlap.mgmt@example.com',
                'guest_phone': '08055552222',
                'guest_count': 2,
                'check_in': cin.strftime('%Y-%m-%d'),
                'check_out': cout.strftime('%Y-%m-%d')
            }
        )
        self.assertEqual(resp2.status_code, 302)
        self.assertEqual(Booking.query.count(), before_count)
        self.assertIsNone(Booking.query.filter_by(guest_email='overlap.mgmt@example.com').first())

    def test_block_property_dates_refuses_active_pending_hold_and_allows_after_expiry(self):
        studio = self._get_isolated_single_unit()
        booking, _ = self._create_booking(apt_id=studio.apartment_id, day_offset=32, nights=2, email='pendhold@example.com')
        self.assertEqual(booking.status, 'pending')

        self._login_user(self.admin_user)

        # Active unexpired pending hold MUST prevent date blocking
        resp = self.client.post(
            '/admin/bookings/block-dates',
            data={
                'apartment_id': studio.apartment_id,
                'check_in': booking.check_in.strftime('%Y-%m-%d'),
                'check_out': booking.check_out.strftime('%Y-%m-%d'),
                'reason': 'Maintenance while guest paying'
            }
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(
            Availability.query.filter_by(apartment_id=studio.apartment_id, date=booking.check_in, status='blocked').count(),
            0
        )

        # Once the pending booking is stale (> 30 minutes old), blocking expires it first and succeeds atomically
        booking.created_at = datetime.utcnow() - timedelta(minutes=45)
        db.session.commit()

        resp2 = self.client.post(
            '/admin/bookings/block-dates',
            data={
                'apartment_id': studio.apartment_id,
                'check_in': booking.check_in.strftime('%Y-%m-%d'),
                'check_out': booking.check_out.strftime('%Y-%m-%d'),
                'reason': 'Maintenance after expiry'
            }
        )
        self.assertEqual(resp2.status_code, 302)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'EXPIRED')
        self.assertEqual(
            Availability.query.filter_by(apartment_id=studio.apartment_id, date=booking.check_in, status='blocked').count(),
            1
        )

    # =========================================================================
    # 3. STATUS COMPATIBILITY: SUPERADMIN REPORTING, ADMIN UI & CUSTOMER UI
    # =========================================================================

    def test_superadmin_revenue_excludes_conflict_and_duplicate_charges_while_preserving_export_visibility(self):
        b1, _ = self._create_booking(day_offset=40, nights=2, email='rev1@example.com')
        b2, _ = self._create_booking(day_offset=44, nights=2, email='rev2@example.com')

        # 1. Cleanly verified payment (SHOULD count in total_revenue)
        clean_pay = Payment(
            booking_id=b1.booking_id,
            amount=120000.00,
            payment_method='paystack',
            transaction_ref='PAY-REV-CLEAN',
            status='verified',
            verification_status='verified'
        )
        # 2. Duplicate charge on b1 (MUST NOT count in earned booking revenue)
        dup_pay = Payment(
            booking_id=b1.booking_id,
            amount=120000.00,
            payment_method='paystack',
            transaction_ref='PAY-REV-DUP',
            status='duplicate_charge',
            verification_status='duplicate_review'
        )
        # 3. Late payment inventory_conflict on b2 (status='verified', verification_status='inventory_conflict')
        # MUST NOT count in earned booking revenue
        conflict_pay = Payment(
            booking_id=b2.booking_id,
            amount=150000.00,
            payment_method='paystack',
            transaction_ref='PAY-REV-CONFLICT',
            status='verified',
            verification_status='inventory_conflict'
        )
        # 4. Cancelled conflict payment (MUST NOT count in earned booking revenue)
        cancel_conflict_pay = Payment(
            booking_id=b2.booking_id,
            amount=150000.00,
            payment_method='paystack',
            transaction_ref='PAY-REV-CANCELCONF',
            status='verified',
            verification_status='cancelled_conflict'
        )
        db.session.add_all([clean_pay, dup_pay, conflict_pay, cancel_conflict_pay])
        db.session.commit()

        # Verify SuperAdmin dashboard calculation matches strict earned revenue rule
        verified_only = Payment.query.filter_by(status='verified', verification_status='verified').all()
        self.assertAlmostEqual(sum(float(p.amount) for p in verified_only), 120000.00, places=2)

        # Verify SuperAdmin dashboard route renders 200 and revenue CSV classifies all 4 rows explicitly
        self._login_user(self.superadmin_user)
        dash_resp = self.client.get('/superadmin/dashboard')
        self.assertEqual(dash_resp.status_code, 200)

        csv_resp = self.client.get('/admin/reports/export?type=revenue')
        self.assertEqual(csv_resp.status_code, 200)
        rows = list(csv.DictReader(io.StringIO(csv_resp.get_data(as_text=True))))
        by_id = {int(r['Payment ID']): r for r in rows}

        self.assertEqual(by_id[clean_pay.payment_id]['Revenue Classification'], 'Earned Booking Revenue')
        self.assertEqual(
            by_id[conflict_pay.payment_id]['Revenue Classification'],
            'Conflict Review (Excluded from Earned Revenue)'
        )
        self.assertEqual(
            by_id[cancel_conflict_pay.payment_id]['Revenue Classification'],
            'Conflict Review (Excluded from Earned Revenue)'
        )
        self.assertEqual(
            by_id[dup_pay.payment_id]['Revenue Classification'],
            'Duplicate Charge Review (Excluded from Earned Revenue)'
        )

    def test_admin_manage_bookings_badges_filters_scalar_receipt_and_export(self):
        # Booking A: first payment failed, second payment verified with receipt, third duplicate_charge
        b_paid, _ = self._create_booking(day_offset=50, nights=2, email='adminui1@example.com')
        b_paid.status = 'confirmed'
        b_paid.payment_status = 'VERIFIED'
        p_fail = Payment(
            booking_id=b_paid.booking_id,
            amount=float(b_paid.total_amount),
            payment_method='paystack',
            transaction_ref='PAY-UI-FAIL01',
            status='failed',
            verification_status='failed'
        )
        p_ok = Payment(
            booking_id=b_paid.booking_id,
            amount=float(b_paid.total_amount),
            payment_method='paystack',
            transaction_ref='PAY-UI-OK01',
            status='verified',
            verification_status='verified'
        )
        p_dup = Payment(
            booking_id=b_paid.booking_id,
            amount=float(b_paid.total_amount),
            payment_method='paystack',
            transaction_ref='PAY-UI-DUP01',
            status='duplicate_charge',
            verification_status='duplicate_review'
        )
        db.session.add_all([p_fail, p_ok, p_dup])
        db.session.flush()
        rc = Receipt(payment_id=p_ok.payment_id, receipt_number='RCP-UI-SCALAR1')
        db.session.add(rc)

        # Booking B: EXPIRED with VERIFIED_CONFLICT
        b_conf, _ = self._create_booking(day_offset=55, nights=2, email='adminui2@example.com')
        b_conf.status = 'EXPIRED'
        b_conf.payment_status = 'VERIFIED_CONFLICT'
        p_conf = Payment(
            booking_id=b_conf.booking_id,
            amount=float(b_conf.total_amount),
            payment_method='paystack',
            transaction_ref='PAY-UI-CONF01',
            status='verified',
            verification_status='inventory_conflict'
        )
        db.session.add(p_conf)
        db.session.commit()

        self._login_user(self.admin_user)

        # Unfiltered page renders scalar receipt link from p_ok (NOT p_fail!), duplicate badge, and conflict badge
        resp = self.client.get('/admin/bookings')
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn('RCP-UI-SCALAR1', html)
        self.assertIn('Duplicate Charge Review', html)
        self.assertIn('Verified — Conflict Review', html)
        self.assertIn('Expired', html)

        # Filter by payment_status=VERIFIED_CONFLICT returns b_conf only
        f_resp = self.client.get('/admin/bookings?payment_status=VERIFIED_CONFLICT')
        self.assertEqual(f_resp.status_code, 200)
        f_html = f_resp.get_data(as_text=True)
        self.assertIn(b_conf.booking_ref, f_html)
        self.assertNotIn(b_paid.booking_ref, f_html)

        # Filter by status=expired returns b_conf only
        e_resp = self.client.get('/admin/bookings?status=expired')
        self.assertEqual(e_resp.status_code, 200)
        e_html = e_resp.get_data(as_text=True)
        self.assertIn(b_conf.booking_ref, e_html)
        self.assertNotIn(b_paid.booking_ref, e_html)

        # Bookings CSV export surfaces Payment Review Status
        exp_resp = self.client.get('/admin/bookings/export')
        self.assertEqual(exp_resp.status_code, 200)
        exp_rows = {r['Booking Reference']: r for r in csv.DictReader(io.StringIO(exp_resp.get_data(as_text=True)))}
        self.assertIn('duplicate_charge', exp_rows[b_paid.booking_ref]['Payment Review Status'])
        self.assertIn('inventory_conflict', exp_rows[b_conf.booking_ref]['Payment Review Status'])

    def test_customer_booking_detail_never_prompts_verified_conflict_or_expired_to_pay_again(self):
        # 1. VERIFIED_CONFLICT booking
        b_conf, _ = self._create_booking(day_offset=60, nights=2, email='custconf@example.com')
        b_conf.status = 'EXPIRED'
        b_conf.payment_status = 'VERIFIED_CONFLICT'
        b_conf.user_id = self.customer_user.user_id
        p_conf = Payment(
            booking_id=b_conf.booking_id,
            amount=float(b_conf.total_amount),
            payment_method='paystack',
            transaction_ref='PAY-CUST-CONF01',
            status='verified',
            verification_status='inventory_conflict'
        )
        db.session.add(p_conf)
        db.session.commit()

        self._login_user(self.customer_user)

        resp = self.client.get(f'/bookings/detail/{b_conf.booking_ref}')
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn('Manual Resolution In Progress', html)
        self.assertIn('Please do not pay again', html)
        self.assertIn('Verified — Under Resolution', html)
        self.assertNotIn('Proceed to Secure Payment', html)
        self.assertNotIn('Retry Payment', html)

        # 2. Plain EXPIRED / TIMED_OUT booking
        b_exp, _ = self._create_booking(day_offset=64, nights=2, email=self.customer_user.email)
        b_exp.user_id = self.customer_user.user_id
        b_exp.status = 'EXPIRED'
        b_exp.payment_status = 'TIMED_OUT'
        db.session.commit()

        exp_resp = self.client.get(f'/bookings/detail/{b_exp.booking_ref}')
        self.assertEqual(exp_resp.status_code, 200)
        exp_html = exp_resp.get_data(as_text=True)
        self.assertIn('Reservation Expired', exp_html)
        self.assertNotIn('Proceed to Secure Payment', exp_html)

        # 3. PAYMENT_FAILED booking (still active pending hold) shows Retry Payment
        b_fail, _ = self._create_booking(day_offset=68, nights=2, email=self.customer_user.email)
        b_fail.user_id = self.customer_user.user_id
        b_fail.payment_status = 'PAYMENT_FAILED'
        db.session.commit()

        fail_resp = self.client.get(f'/bookings/detail/{b_fail.booking_ref}')
        self.assertEqual(fail_resp.status_code, 200)
        fail_html = fail_resp.get_data(as_text=True)
        self.assertIn('Payment Verification Failed', fail_html)
        self.assertIn('Retry Payment', fail_html)

    # =========================================================================
    # 4. FOCUSED PAYMENT IDEMPOTENCY & SIMULATED FAILURE ROLLBACK
    # =========================================================================

    @patch('app.services.requests.get')
    def test_repeated_paystack_callback_and_webhook_strictly_idempotent(self, mock_get):
        booking, _ = self._create_booking(
            day_offset=72, nights=2, email='idempay@example.com', referral_code='AGTCORR01'
        )
        booking.user_id = self.customer_user.user_id
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)
        pay = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='paystack',
            transaction_ref='PAY-IDEM-CBWH1',
            paystack_reference='PAY-IDEM-CBWH1',
            status='pending',
            verification_status='pending'
        )
        db.session.add(pay)
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.customer_user.user_id)
            sess['_fresh'] = True

        mock_get.return_value = self._mock_paystack_verify('PAY-IDEM-CBWH1', int(round(expected_total * 100)))

        # 1. First callback verifies & confirms
        cb1 = self.client.get('/payments/verify/PAY-IDEM-CBWH1')
        self.assertEqual(cb1.status_code, 302)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')
        self.assertEqual(Receipt.query.filter_by(payment_id=pay.payment_id).count(), 1)
        self.assertEqual(Commission.query.filter_by(booking_id=booking.booking_id).count(), 0)

        # 2. Second callback + duplicate signed webhook are idempotent and do not re-hit Paystack
        mock_get.reset_mock()
        cb2 = self.client.get('/payments/verify/PAY-IDEM-CBWH1')
        self.assertEqual(cb2.status_code, 302)

        raw_body = json.dumps({'event': 'charge.success', 'data': {'reference': 'PAY-IDEM-CBWH1'}}).encode('utf-8')
        wh = self.client.post(
            '/payments/webhook/paystack',
            data=raw_body,
            content_type='application/json',
            headers={'X-Paystack-Signature': self._sign_webhook(raw_body)}
        )
        self.assertEqual(wh.status_code, 200)
        mock_get.assert_not_called()
        self.assertEqual(Receipt.query.filter_by(payment_id=pay.payment_id).count(), 1)
        self.assertEqual(Commission.query.filter_by(booking_id=booking.booking_id).count(), 0)

    def test_verify_payment_rolls_back_atomically_on_internal_db_error(self):
        booking, _ = self._create_booking(day_offset=76, nights=2, email='rollback@example.com')
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)
        proof_pay = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='bank_transfer',
            transaction_ref='TXN-BT-ROLLBACK',
            payment_proof_path='uploads/payments/rb.png',
            status='pending',
            verification_status='pending'
        )
        db.session.add(proof_pay)
        db.session.commit()

        with patch.object(db.session, 'commit', side_effect=RuntimeError('Simulated DB crash')):
            ok, msg = self.payment_service.verify_payment(proof_pay.payment_id, self.admin_user.user_id)
            self.assertFalse(ok)
            self.assertIn('error', msg.lower())

        # Verify rollback left booking pending, payment pending, and 0 receipts / Availability rows
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(proof_pay.payment_id).status, 'pending')
        self.assertEqual(Receipt.query.filter_by(payment_id=proof_pay.payment_id).count(), 0)
        self.assertEqual(
            Availability.query.filter_by(apartment_id=booking.apartment_id, date=booking.check_in).count(), 0
        )

    # =========================================================================
    # 5. INNODB STALE-SNAPSHOT PREVENTION & LOCKING CURRENT READS
    # =========================================================================

    def test_stale_snapshot_reset_and_mysql_for_update_sql_compilation(self):
        """
        Verifies both pillars of the InnoDB REPEATABLE READ stale-snapshot fix:
          1. _reset_clean_read_transaction() closes an open read-only transaction before
             locking, while NEVER rolling back uncommitted ORM writes.
          2. MySQL dialect compilation of inventory conflict queries under for_update=True
             emits FOR UPDATE locking current reads on apartments, bookings, and availabilities.
        Note: SQLite tests verify ORM/SQL generation and transaction-boundary mechanics,
        but do not replace a live MySQL/InnoDB two-session concurrency test.
        """
        from sqlalchemy.dialects import mysql

        studio = self._get_isolated_single_unit()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=80)
        cout = today + timedelta(days=82)

        # 1a. Open a read-only transaction via SELECT; _reset_clean_read_transaction() must close it
        _ = Apartment.query.first()
        self.assertTrue(db.session().in_transaction())
        BookingService._reset_clean_read_transaction()
        self.assertFalse(db.session().in_transaction())

        # 1b. Pending AND already-flushed uncommitted ORM writes MUST NOT be rolled back
        pending_avail = Availability(apartment_id=studio.apartment_id, date=cin, status='blocked')
        db.session.add(pending_avail)
        self.assertTrue(bool(db.session.new))
        BookingService._reset_clean_read_transaction()
        self.assertIn(pending_avail, db.session.new)
        db.session.flush()
        self.assertFalse(bool(db.session.new))
        BookingService._reset_clean_read_transaction()
        self.assertTrue(db.session().in_transaction())
        self.assertIsNotNone(
            Availability.query.filter_by(apartment_id=studio.apartment_id, date=cin, status='blocked').first()
        )
        db.session.rollback()

        # 2. Verify MySQL dialect compiles FOR UPDATE for locking current reads
        mysql_dialect = mysql.dialect()
        apt_sql = str(
            Apartment.query.filter_by(apartment_id=studio.apartment_id)
            .with_for_update().statement.compile(dialect=mysql_dialect)
        )
        booking_sql = str(
            Booking.query.filter(
                Booking.apartment_id == studio.apartment_id,
                Booking.status.in_(['confirmed', 'pending']),
                Booking.check_in < cout,
                Booking.check_out > cin
            ).order_by(Booking.booking_id.asc()).with_for_update().statement.compile(dialect=mysql_dialect)
        )
        avail_sql = str(
            Availability.query.filter(
                Availability.apartment_id == studio.apartment_id,
                Availability.status == 'blocked',
                Availability.date >= cin,
                Availability.date < cout
            ).order_by(Availability.availability_id.asc()).with_for_update().statement.compile(dialect=mysql_dialect)
        )
        self.assertIn('FOR UPDATE', apt_sql)
        self.assertIn('FOR UPDATE', booking_sql)
        self.assertIn('FOR UPDATE', avail_sql)

    @patch('app.services.requests.get')
    def test_paystack_verification_observes_competing_commit_during_api_call(self, mock_get):
        """
        Exercises the exact stale-snapshot race window in verify_paystack_payment_detailed():
        1. Booking A enters verify_paystack_payment_detailed() (initial read opens transaction).
        2. During the external Paystack HTTP call (before Apartment lock is acquired),
           Booking B commits a confirmed reservation for the exact same physical unit & dates.
        3. After resuming and acquiring Apartment -> Booking -> Payment locks, Booking A
           MUST observe Booking B's newly committed conflict and flag VERIFIED_CONFLICT
           instead of double-booking from a stale pre-HTTP snapshot.
        """
        studio = self._get_isolated_single_unit()
        booking_a, _ = self._create_booking(
            apt_id=studio.apartment_id, day_offset=85, nights=2, email='race_a@example.com'
        )
        expected_total = round(float(booking_a.final_amount) + float(booking_a.caution_fee), 2)
        pay_a = Payment(
            booking_id=booking_a.booking_id,
            amount=expected_total,
            payment_method='paystack',
            transaction_ref='PAY-RACE-SNAP-A',
            paystack_reference='PAY-RACE-SNAP-A',
            status='pending',
            verification_status='pending'
        )
        db.session.add(pay_a)
        db.session.commit()

        # Track that pre-HTTP read transaction was cleanly closed before requests.get ran
        txn_open_during_http = []

        def competing_commit_during_paystack_call(*args, **kwargs):
            txn_open_during_http.append(db.session().in_transaction())
            # Simulate a competing worker committing Booking B while Request A waited on HTTP / lock
            booking_b = Booking(
                apartment_id=studio.apartment_id,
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
                guest_name='Competing Winner B',
                guest_email='race_b@example.com',
                guest_phone='08088887777'
            )
            db.session.add(booking_b)
            db.session.commit()
            return self._mock_paystack_verify('PAY-RACE-SNAP-A', int(round(expected_total * 100)))

        mock_get.side_effect = competing_commit_during_paystack_call

        res = self.payment_service.verify_paystack_payment_detailed('PAY-RACE-SNAP-A')
        self.assertEqual(txn_open_during_http, [False])
        self.assertFalse(res['success'])
        self.assertEqual(res['outcome'], 'inventory_conflict')

        refreshed_a = Booking.query.get(booking_a.booking_id)
        refreshed_p = Payment.query.get(pay_a.payment_id)
        self.assertEqual(refreshed_a.status, 'CONFLICT_REVIEW')
        self.assertEqual(refreshed_a.payment_status, 'VERIFIED_CONFLICT')
        self.assertEqual(refreshed_p.status, 'verified')
        self.assertEqual(refreshed_p.verification_status, 'inventory_conflict')
        self.assertEqual(Receipt.query.filter_by(payment_id=pay_a.payment_id).count(), 0)

    def test_competing_reservations_interleaved_pre_lock_only_one_succeeds(self):
        """
        Simulates a competing reservation committing right after Guest A's pre-lock read
        (and right before Guest A acquires the Apartment FOR UPDATE lock). Guest A's
        create_booking() resets the clean read transaction and uses locking current reads,
        so Guest A sees the newly committed booking and is rejected (no double booking).
        """
        studio = self._get_isolated_single_unit()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=90)
        cout = today + timedelta(days=92)

        original_reset = BookingService._reset_clean_read_transaction
        injected = {'done': False}

        def inject_competing_commit_before_lock():
            original_reset()
            if not injected['done']:
                injected['done'] = True
                # Competing Guest B commits while Guest A waited to acquire Apartment lock
                competing = Booking(
                    apartment_id=studio.apartment_id,
                    check_in=cin,
                    check_out=cout,
                    guest_count=1,
                    total_price=float(studio.price_per_night) * 2,
                    final_amount=float(studio.price_per_night) * 2,
                    caution_fee=50000.00,
                    total_amount=float(studio.price_per_night) * 2 + 50000.00,
                    status='confirmed',
                    booking_status='CONFIRMED',
                    payment_status='VERIFIED',
                    guest_name='Winner Guest B',
                    guest_email='winner_b@example.com',
                    guest_phone='08077776666'
                )
                db.session.add(competing)
                db.session.commit()

        with patch.object(BookingService, '_reset_clean_read_transaction', side_effect=inject_competing_commit_before_lock):
            b_a, msg = self.booking_service.create_booking(
                apartment_id=studio.apartment_id,
                check_in_date=cin,
                check_out_date=cout,
                guest_name='Loser Guest A',
                guest_email='loser_a@example.com',
                guest_phone='08066665555'
            )

        self.assertIsNone(b_a)
        self.assertIn('fully booked', msg.lower())
        overlapping = Booking.query.filter_by(apartment_id=studio.apartment_id, check_in=cin, check_out=cout).all()
        self.assertEqual(len(overlapping), 1)
        self.assertEqual(overlapping[0].guest_email, 'winner_b@example.com')

    # =========================================================================
    # 6. CORPORATE BOOKING CONVERSION IDEMPOTENCY & ROLLBACK SAFETY
    # =========================================================================

    def test_corporate_conversion_idempotent_and_rejects_different_apartment_id(self):
        apts = Apartment.query.filter_by(status='available').order_by(Apartment.apartment_id.asc()).all()
        self.assertGreaterEqual(len(apts), 2)
        apt_1, apt_2 = apts[0], apts[1]

        today = datetime.utcnow().date()
        cin = today + timedelta(days=95)
        cout = today + timedelta(days=97)

        enquiry = CorporateEnquiry(
            company_name='Zenith Holdings Ltd',
            contact_person='Adebayo Cole',
            phone='08044445555',
            email='corp@zenith.test',
            check_in=cin,
            check_out=cout,
            apartment_id=apt_1.apartment_id,
            quoted_amount=240000.00,
            caution_fee=50000.00,
            status='awaiting_payment'
        )
        db.session.add(enquiry)
        db.session.commit()

        self._login_user(self.admin_user)

        # 1. First conversion succeeds on apt_1 (booking confirmed, payment strictly PENDING, 0 receipts)
        r1 = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt_1.apartment_id, 'gross_amount': '240000.00', 'discount': '0.00'}
        )
        self.assertEqual(r1.status_code, 302)

        enq_after_1 = CorporateEnquiry.query.get(enquiry.enquiry_id)
        self.assertIsNotNone(enq_after_1.booking_id)
        self.assertEqual(enq_after_1.status, 'awaiting_payment')
        self.assertEqual(enq_after_1.payment_status, 'PENDING')
        self.assertEqual(enq_after_1.apartment_id, apt_1.apartment_id)
        orig_booking_id = enq_after_1.booking_id

        created_b = Booking.query.get(orig_booking_id)
        self.assertEqual(created_b.status, 'confirmed')
        self.assertEqual(created_b.payment_status, 'PENDING_PAYMENT')
        self.assertIsNone(created_b.payment_reference)

        self.assertEqual(Booking.query.filter_by(source='corporate').count(), 1)
        corp_pay = Payment.query.filter_by(payment_method='corporate_bank_transfer').all()
        self.assertEqual(len(corp_pay), 1)
        self.assertEqual(corp_pay[0].status, 'pending')
        self.assertIsNone(corp_pay[0].paystack_reference)
        self.assertEqual(Receipt.query.count(), 0)

        # 2. Repeat conversion with SAME apartment_id -> rejected/idempotent
        r2 = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt_1.apartment_id, 'gross_amount': '240000.00'}
        )
        self.assertEqual(r2.status_code, 302)
        self.assertEqual(Booking.query.filter_by(source='corporate').count(), 1)
        self.assertEqual(CorporateEnquiry.query.get(enquiry.enquiry_id).booking_id, orig_booking_id)

        # 3. Repeat conversion with DIFFERENT available apartment_id -> MUST NOT create second booking or overwrite booking_id
        r3 = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt_2.apartment_id, 'gross_amount': '240000.00'}
        )
        self.assertEqual(r3.status_code, 302)

        enq_after_3 = CorporateEnquiry.query.get(enquiry.enquiry_id)
        self.assertEqual(enq_after_3.booking_id, orig_booking_id)
        self.assertEqual(enq_after_3.apartment_id, apt_1.apartment_id)
        self.assertEqual(Booking.query.filter_by(source='corporate').count(), 1)
        self.assertEqual(Payment.query.filter_by(payment_method='corporate_bank_transfer').count(), 1)
        self.assertEqual(Receipt.query.count(), 0)
        # apt_2 must remain untouched / unbooked
        self.assertEqual(Availability.query.filter_by(apartment_id=apt_2.apartment_id, date=cin).count(), 0)

        # 4. Explicit bank-transfer verification issues exactly 1 receipt and repeated verification is idempotent
        v1 = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/verify-payment',
            data={'payment_reference': 'GTB-CORP-IDEM01', 'received_amount': '290000.00'}
        )
        self.assertEqual(v1.status_code, 302)
        self.assertEqual(CorporateEnquiry.query.get(enquiry.enquiry_id).status, 'confirmed')
        self.assertEqual(CorporateEnquiry.query.get(enquiry.enquiry_id).payment_status, 'VERIFIED')
        self.assertEqual(Receipt.query.count(), 1)

        v2 = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/verify-payment',
            data={'payment_reference': 'GTB-CORP-IDEM02', 'received_amount': '290000.00'}
        )
        self.assertEqual(v2.status_code, 302)
        self.assertEqual(Receipt.query.count(), 1)

    def test_concurrent_corporate_conversion_race_creates_only_one_booking(self):
        """
        Simulates two competing corporate conversion requests for the same enquiry_id
        targeting different apartments: Request 1 commits while Request 2 waited before
        acquiring its locks. Request 2 re-reads CorporateEnquiry under lock, sees
        booking_id/confirmed, and rolls back without creating a duplicate booking.
        """
        apts = Apartment.query.filter_by(status='available').order_by(Apartment.apartment_id.asc()).all()
        apt_1, apt_2 = apts[0], apts[1]
        today = datetime.utcnow().date()
        cin = today + timedelta(days=102)
        cout = today + timedelta(days=104)

        enquiry = CorporateEnquiry(
            company_name='Concurrent Corp',
            contact_person='Chidi Obi',
            phone='08033339999',
            email='race@concurrentcorp.test',
            check_in=cin,
            check_out=cout,
            apartment_id=apt_1.apartment_id,
            quoted_amount=200000.00,
            caution_fee=50000.00,
            status='awaiting_payment'
        )
        db.session.add(enquiry)
        db.session.commit()

        self._login_user(self.admin_user)

        original_reset = BookingService._reset_clean_read_transaction
        raced = {'done': False}

        def simulate_request_1_winning_before_lock():
            original_reset()
            if not raced['done']:
                raced['done'] = True
                winner_booking = Booking(
                    apartment_id=apt_1.apartment_id,
                    check_in=cin,
                    check_out=cout,
                    guest_count=2,
                    total_price=200000.00,
                    final_amount=200000.00,
                    caution_fee=50000.00,
                    total_amount=250000.00,
                    status='confirmed',
                    booking_status='Confirmed',
                    payment_status='VERIFIED',
                    booking_ref='THA-CORP-WIN01',
                    guest_name='Concurrent Corp (Chidi Obi)',
                    guest_email='race@concurrentcorp.test',
                    guest_phone='08033339999',
                    source='corporate'
                )
                db.session.add(winner_booking)
                db.session.flush()
                enq_row = CorporateEnquiry.query.get(enquiry.enquiry_id)
                enq_row.booking_id = winner_booking.booking_id
                enq_row.apartment_id = apt_1.apartment_id
                enq_row.status = 'confirmed'
                enq_row.payment_status = 'VERIFIED'
                db.session.commit()

        # Request 2 arrives targeting apt_2 after initial_enquiry was read, while Request 1 wins right before lock
        with patch.object(BookingService, '_reset_clean_read_transaction', side_effect=simulate_request_1_winning_before_lock):
            r2 = self.client.post(
                f'/admin/corporate/{enquiry.enquiry_id}/convert',
                data={'apartment_id': apt_2.apartment_id, 'payment_reference': 'PAY-CORP-RACE2'}
            )
            self.assertEqual(r2.status_code, 302)

        self.assertEqual(Booking.query.filter_by(source='corporate').count(), 1)
        enq_final = CorporateEnquiry.query.get(enquiry.enquiry_id)
        self.assertEqual(enq_final.apartment_id, apt_1.apartment_id)
        self.assertEqual(Booking.query.get(enq_final.booking_id).booking_ref, 'THA-CORP-WIN01')
        self.assertEqual(Availability.query.filter_by(apartment_id=apt_2.apartment_id, date=cin).count(), 0)

    def test_corporate_conversion_rolls_back_atomically_on_mid_transaction_failure(self):
        """
        Injects an exception partway through convert_corporate_booking_route() (after
        Booking, Payment, Receipt, Availability, and enquiry status updates have been
        staged/flushed, right when adding CorporateAuditLog). Verifies complete rollback
        with zero partial records and enquiry left unconfirmed.
        """
        apt = Apartment.query.filter_by(status='available').first()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=110)
        cout = today + timedelta(days=112)

        enquiry = CorporateEnquiry(
            company_name='Rollback Corp',
            contact_person='Ngozi Eze',
            phone='08022228888',
            email='rollback@corp.test',
            check_in=cin,
            check_out=cout,
            apartment_id=apt.apartment_id,
            quoted_amount=180000.00,
            caution_fee=50000.00,
            status='awaiting_payment'
        )
        db.session.add(enquiry)
        db.session.commit()

        self._login_user(self.admin_user)

        real_add = db.session.add

        def fail_on_audit_log(obj):
            if isinstance(obj, CorporateAuditLog):
                raise RuntimeError('Simulated mid-conversion failure during audit write')
            return real_add(obj)

        with patch.object(db.session, 'add', side_effect=fail_on_audit_log):
            resp = self.client.post(
                f'/admin/corporate/{enquiry.enquiry_id}/convert',
                data={'apartment_id': apt.apartment_id, 'payment_reference': 'PAY-CORP-FAILRB'}
            )
            self.assertEqual(resp.status_code, 302)

        # Complete atomic rollback: zero partial Booking, Payment, Receipt, Availability, or AuditLog rows
        self.assertEqual(Booking.query.filter_by(source='corporate').count(), 0)
        self.assertEqual(Payment.query.filter_by(payment_method='corporate_bank_transfer').count(), 0)
        self.assertEqual(Receipt.query.count(), 0)
        self.assertEqual(Availability.query.filter_by(apartment_id=apt.apartment_id, date=cin).count(), 0)
        self.assertEqual(CorporateAuditLog.query.filter_by(enquiry_id=enquiry.enquiry_id).count(), 0)

        # Enquiry MUST remain unconfirmed with booking_id=None
        refreshed_enq = CorporateEnquiry.query.get(enquiry.enquiry_id)
        self.assertIsNone(refreshed_enq.booking_id)
        self.assertEqual(refreshed_enq.status, 'awaiting_payment')

    # =========================================================================
    # 7. PHASE B HARDENING — ACTIVE-ACCOUNT AUTH, CORPORATE STATE GUARD,
    #    SAFE EARLY-RETURN CLEANUP & DIRECT HTTP AUTHORIZATION MATRIX
    # =========================================================================

    def _logout_client(self):
        from flask import g
        g.pop('_login_user', None)
        with self.client.session_transaction() as sess:
            sess.clear()

    def test_phase_b_active_account_authorization_blocks_suspended_and_deactivated_admins(self):
        apt = Apartment.query.filter_by(status='available').first()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=118)
        cout = today + timedelta(days=120)

        enquiry = CorporateEnquiry(
            company_name='Auth Check Corp',
            contact_person='Femi Ade',
            phone='08011112233',
            email='auth@corp.test',
            check_in=cin,
            check_out=cout,
            apartment_id=apt.apartment_id,
            quoted_amount=160000.00,
            caution_fee=50000.00,
            status='awaiting_payment'
        )
        db.session.add(enquiry)
        db.session.commit()

        booking, _ = self._create_booking(day_offset=125, nights=2, email='authpay@example.com')
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)
        pending_pay = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='bank_transfer',
            transaction_ref='TXN-AUTH-SUSP01',
            payment_proof_path='uploads/payments/auth_susp.png',
            status='pending',
            verification_status='pending'
        )
        db.session.add(pending_pay)
        db.session.commit()

        # 1. Suspend admin AFTER session login -> must be blocked from privileged routes
        self._login_user(self.admin_user)
        self.admin_user.status = 'suspended'
        db.session.commit()

        r_conv_html = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt.apartment_id, 'payment_reference': 'PAY-SUSP-1'}
        )
        self.assertEqual(r_conv_html.status_code, 302)
        self.assertIsNone(CorporateEnquiry.query.get(enquiry.enquiry_id).booking_id)

        r_conv_json = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt.apartment_id, 'payment_reference': 'PAY-SUSP-2'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_conv_json.status_code, 403)
        self.assertIsNone(CorporateEnquiry.query.get(enquiry.enquiry_id).booking_id)

        r_pay_json = self.client.post(
            f'/admin/payments/{pending_pay.payment_id}/verify',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_pay_json.status_code, 403)
        self.assertEqual(Payment.query.get(pending_pay.payment_id).status, 'pending')

        # 2. Deactivated admin -> blocked
        self.admin_user.status = 'deactivated'
        db.session.commit()
        r_deact = self.client.get('/admin/bookings', headers={'Accept': 'application/json'})
        self.assertEqual(r_deact.status_code, 403)

        # 3. Admin with active User.status='active' but Admin.is_active=False -> blocked
        self.admin_user.status = 'active'
        admin_prof = Admin.query.filter_by(user_id=self.admin_user.user_id).first()
        if admin_prof is None:
            admin_prof = Admin(user_id=self.admin_user.user_id, is_active=False)
            db.session.add(admin_prof)
        else:
            admin_prof.is_active = False
        db.session.commit()
        r_prof_inact = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt.apartment_id, 'payment_reference': 'PAY-PROF-INACT'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_prof_inact.status_code, 403)
        self.assertIsNone(CorporateEnquiry.query.get(enquiry.enquiry_id).booking_id)

        # 4. Suspended SuperAdmin (even with can_override=True) -> blocked
        self.superadmin_role.can_override = True
        self.superadmin_user.status = 'suspended'
        db.session.commit()
        self._login_user(self.superadmin_user)
        r_super_susp = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt.apartment_id, 'payment_reference': 'PAY-SUPER-SUSP'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_super_susp.status_code, 403)
        self.assertIsNone(CorporateEnquiry.query.get(enquiry.enquiry_id).booking_id)

        # 5. Restored active admin -> allowed to convert and verify payment cleanly
        self.admin_user.status = 'active'
        admin_prof.is_active = True
        self.superadmin_user.status = 'active'
        db.session.commit()
        self._login_user(self.admin_user)

        r_ok_conv = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt.apartment_id, 'payment_reference': 'PAY-ACTIVE-OK'}
        )
        self.assertEqual(r_ok_conv.status_code, 302)
        self.assertIsNotNone(CorporateEnquiry.query.get(enquiry.enquiry_id).booking_id)

        r_ok_pay = self.client.post(f'/admin/payments/{pending_pay.payment_id}/verify')
        self.assertEqual(r_ok_pay.status_code, 302)
        self.assertEqual(Payment.query.get(pending_pay.payment_id).status, 'verified')

    def test_phase_b_corporate_conversion_direct_http_authorization_matrix(self):
        """
        Direct HTTP-level authorization matrix on POST /admin/corporate/<id>/convert
        and POST /admin/payments/<id>/verify through actual Flask routing & decorators:
          1. Unauthenticated -> rejected (302 / 401 JSON)
          2. Authenticated Customer -> rejected (302 / 403 JSON)
          3. Authenticated Agent -> rejected (302 / 403 JSON)
          4. Suspended Admin -> rejected (302 / 403 JSON)
          5. Active Admin -> permitted to execute conversion & verification
        """
        apt = Apartment.query.filter_by(status='available').first()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=132)
        cout = today + timedelta(days=134)

        enquiry = CorporateEnquiry(
            company_name='Matrix Corp',
            contact_person='Tunde Bakare',
            phone='08099990011',
            email='matrix@corp.test',
            check_in=cin,
            check_out=cout,
            apartment_id=apt.apartment_id,
            quoted_amount=220000.00,
            caution_fee=50000.00,
            status='awaiting_payment'
        )
        db.session.add(enquiry)
        db.session.commit()

        booking, _ = self._create_booking(day_offset=138, nights=2, email='matrixpay@example.com')
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee), 2)
        bt_pay = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='bank_transfer',
            transaction_ref='TXN-MATRIX-BT01',
            payment_proof_path='uploads/payments/matrix.png',
            status='pending',
            verification_status='pending'
        )
        db.session.add(bt_pay)
        db.session.commit()

        # 1. Unauthenticated user -> rejected
        self._logout_client()
        r_anon = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt.apartment_id, 'payment_reference': 'PAY-ANON'}
        )
        self.assertEqual(r_anon.status_code, 302)
        self.assertIn('/login', r_anon.location)
        r_anon_json = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_anon_json.status_code, 401)
        r_anon_pay = self.client.post(
            f'/admin/payments/{bt_pay.payment_id}/verify',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_anon_pay.status_code, 401)

        # 2. Authenticated Customer -> rejected
        self._login_user(self.customer_user)
        r_cust = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt.apartment_id, 'payment_reference': 'PAY-CUST'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_cust.status_code, 403)
        r_cust_pay = self.client.post(
            f'/admin/payments/{bt_pay.payment_id}/verify',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_cust_pay.status_code, 403)

        # 3. Authenticated Agent -> rejected
        self._login_user(self.agent_user)
        r_agent = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt.apartment_id, 'payment_reference': 'PAY-AGENT'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_agent.status_code, 403)
        r_agent_pay = self.client.post(
            f'/admin/payments/{bt_pay.payment_id}/verify',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_agent_pay.status_code, 403)

        # 4. Suspended Admin -> rejected
        self.admin_user.status = 'suspended'
        db.session.commit()
        self._login_user(self.admin_user)
        r_susp = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt.apartment_id, 'payment_reference': 'PAY-SUSP'},
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_susp.status_code, 403)

        # Zero unauthorized side effects across steps 1-4
        self.assertEqual(Booking.query.filter_by(source='corporate').count(), 0)
        self.assertIsNone(CorporateEnquiry.query.get(enquiry.enquiry_id).booking_id)
        self.assertEqual(Payment.query.get(bt_pay.payment_id).status, 'pending')

        # 5. Active Admin -> permitted
        self.admin_user.status = 'active'
        db.session.commit()
        self._login_user(self.admin_user)

        r_admin = self.client.post(
            f'/admin/corporate/{enquiry.enquiry_id}/convert',
            data={'apartment_id': apt.apartment_id, 'payment_reference': 'PAY-ADMIN-OK'}
        )
        self.assertEqual(r_admin.status_code, 302)
        self.assertEqual(Booking.query.filter_by(source='corporate').count(), 1)
        self.assertIsNotNone(CorporateEnquiry.query.get(enquiry.enquiry_id).booking_id)

        r_admin_pay = self.client.post(f'/admin/payments/{bt_pay.payment_id}/verify')
        self.assertEqual(r_admin_pay.status_code, 302)
        self.assertEqual(Payment.query.get(bt_pay.payment_id).status, 'verified')

    def test_phase_b_corporate_conversion_rejects_rejected_and_cancelled_enquiries(self):
        apt = Apartment.query.filter_by(status='available').first()
        today = datetime.utcnow().date()

        blocked_statuses = ['rejected', 'cancelled', 'canceled', 'Rejected', 'Cancelled']
        enquiries = []
        for idx, st in enumerate(blocked_statuses):
            cin = today + timedelta(days=145 + idx * 3)
            cout = cin + timedelta(days=2)
            enq = CorporateEnquiry(
                company_name=f'Blocked Corp {idx}',
                contact_person='Blocked Contact',
                phone='08055550000',
                email=f'blocked{idx}@corp.test',
                check_in=cin,
                check_out=cout,
                apartment_id=apt.apartment_id,
                quoted_amount=150000.00,
                caution_fee=50000.00,
                status=st
            )
            db.session.add(enq)
            enquiries.append(enq)

        # Eligible enquiry that MUST still convert cleanly
        eligible_cin = today + timedelta(days=170)
        eligible_cout = eligible_cin + timedelta(days=2)
        eligible_enq = CorporateEnquiry(
            company_name='Eligible Corp',
            contact_person='Valid Contact',
            phone='08055559999',
            email='eligible@corp.test',
            check_in=eligible_cin,
            check_out=eligible_cout,
            apartment_id=apt.apartment_id,
            quoted_amount=190000.00,
            caution_fee=50000.00,
            status='awaiting_payment'
        )
        db.session.add(eligible_enq)
        db.session.commit()

        self._login_user(self.admin_user)

        for enq in enquiries:
            resp = self.client.post(
                f'/admin/corporate/{enq.enquiry_id}/convert',
                data={'apartment_id': apt.apartment_id, 'payment_reference': f'PAY-BLK-{enq.enquiry_id}'}
            )
            self.assertEqual(resp.status_code, 302)
            refreshed = CorporateEnquiry.query.get(enq.enquiry_id)
            self.assertIsNone(refreshed.booking_id)
            self.assertEqual(refreshed.status, enq.status)
            self.assertEqual(Availability.query.filter_by(apartment_id=apt.apartment_id, date=enq.check_in).count(), 0)

        self.assertEqual(Booking.query.filter_by(source='corporate').count(), 0)

        # Eligible enquiry converts cleanly (booking confirmed, payment pending verification)
        ok_resp = self.client.post(
            f'/admin/corporate/{eligible_enq.enquiry_id}/convert',
            data={'apartment_id': apt.apartment_id, 'gross_amount': '190000.00'}
        )
        self.assertEqual(ok_resp.status_code, 302)
        refreshed_ok = CorporateEnquiry.query.get(eligible_enq.enquiry_id)
        self.assertIsNotNone(refreshed_ok.booking_id)
        self.assertEqual(refreshed_ok.status, 'awaiting_payment')
        self.assertEqual(refreshed_ok.payment_status, 'PENDING')
        ok_booking = Booking.query.get(refreshed_ok.booking_id)
        self.assertEqual(ok_booking.status, 'confirmed')
        self.assertEqual(ok_booking.payment_status, 'PENDING_PAYMENT')
        self.assertEqual(Booking.query.filter_by(source='corporate').count(), 1)

    def test_phase_b_create_booking_early_return_cleanup_and_orm_usability(self):
        """
        Verifies Correction C across every post-lock early-return path in BookingService.create_booking():
          1. not assigned_unit (fully booked) -> releases lock transaction (in_transaction() == False).
          2. reusable_booking -> releases lock transaction while returned Booking remains attached & readable.
          3. not category_units (all units unavailable) -> releases lock transaction.
          4. Valid pending/flushed caller writes are NEVER rolled back by early-return cleanup.
          5. commit=False keeps the locked transaction open for the caller.
        """
        studio = self._get_isolated_single_unit()
        today = datetime.utcnow().date()
        cin = today + timedelta(days=180)
        cout = cin + timedelta(days=2)

        # Create initial pending booking (normal path)
        b1, _ = self.booking_service.create_booking(
            apartment_id=studio.apartment_id,
            check_in_date=cin,
            check_out_date=cout,
            guest_name='Early Return Guest',
            guest_email='earlyret@example.com',
            guest_phone='08012340000'
        )
        self.assertIsNotNone(b1)
        b1_id = b1.booking_id
        b1_ref = b1.booking_ref

        # Path 1: not assigned_unit (different guest on same dates) -> returns None & closes transaction
        b_none, msg_full = self.booking_service.create_booking(
            apartment_id=studio.apartment_id,
            check_in_date=cin,
            check_out_date=cout,
            guest_name='Other Guest',
            guest_email='other_early@example.com',
            guest_phone='08012340001'
        )
        self.assertIsNone(b_none)
        self.assertIn('fully booked', msg_full.lower())
        self.assertFalse(db.session().in_transaction())

        # Path 2: reusable_booking (same guest & exact dates) -> closes lock transaction AND stays attached & readable
        b_reuse, msg_reuse = self.booking_service.create_booking(
            apartment_id=studio.apartment_id,
            check_in_date=cin,
            check_out_date=cout,
            guest_name='Early Return Guest',
            guest_email='earlyret@example.com',
            guest_phone='08012340000'
        )
        self.assertIsNotNone(b_reuse)
        self.assertFalse(db.session().in_transaction())
        self.assertIn(b_reuse, db.session)
        self.assertEqual(b_reuse.booking_id, b1_id)
        self.assertEqual(b_reuse.booking_ref, b1_ref)
        self.assertEqual(b_reuse.status, 'pending')
        self.assertEqual(b_reuse.apartment.apartment_id, studio.apartment_id)

        # Path 3: valid uncommitted caller writes are preserved on early return
        unrelated_date = today + timedelta(days=195)
        caller_avail = Availability(apartment_id=studio.apartment_id, date=unrelated_date, status='blocked')
        db.session.add(caller_avail)
        db.session.flush()
        b_none2, _ = self.booking_service.create_booking(
            apartment_id=studio.apartment_id,
            check_in_date=cin,
            check_out_date=cout,
            guest_name='Other Guest 2',
            guest_email='other_early2@example.com',
            guest_phone='08012340002'
        )
        self.assertIsNone(b_none2)
        self.assertTrue(db.session().in_transaction())
        self.assertIsNotNone(
            Availability.query.filter_by(apartment_id=studio.apartment_id, date=unrelated_date, status='blocked').first()
        )
        db.session.rollback()

        # Path 4: commit=False keeps transaction open for caller on reusable_booking / creation
        b_no_commit, _ = self.booking_service.create_booking(
            apartment_id=studio.apartment_id,
            check_in_date=today + timedelta(days=200),
            check_out_date=today + timedelta(days=202),
            guest_name='NoCommit Guest',
            guest_email='nocommit@example.com',
            guest_phone='08012340003',
            commit=False
        )
        self.assertIsNotNone(b_no_commit)
        self.assertTrue(db.session().in_transaction())
        db.session.rollback()

        # Path 5: not category_units (all units in studio category marked unavailable) -> closes lock transaction
        for u in Apartment.query.filter_by(category_id=studio.category_id).all():
            u.status = 'unavailable'
        db.session.commit()

        b_no_units, msg_no_units = self.booking_service.create_booking(
            apartment_id=studio.apartment_id,
            check_in_date=today + timedelta(days=210),
            check_out_date=today + timedelta(days=212),
            guest_name='NoUnits Guest',
            guest_email='nounits@example.com',
            guest_phone='08012340004'
        )
        self.assertIsNone(b_no_units)
        self.assertIn('no active physical units', msg_no_units.lower())
        self.assertFalse(db.session().in_transaction())


if __name__ == '__main__':
    unittest.main()
