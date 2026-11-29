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
    AgentCommission,
    Apartment,
    Booking,
    Commission,
    CommissionAuditLog,
    Payment,
    Receipt,
    Role,
    User,
)
from app.seed import seed_database
from app.services import BookingService, CommissionService, PaymentService
from tests.conftest import clean_test_db, seed_test_apartment


class CommissionCheckoutTriggerTestCase(unittest.TestCase):
    TEST_SECRET = 'sk_test_commission_trigger_secret_987654'

    def setUp(self):
        self.app = create_app('testing')
        self.app.config['SECRET_KEY'] = 'commission-trigger-test-key'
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
        self.agent = self._create_active_agent()
        self.admin_user = User.query.filter_by(email='admin@theheightapartment.com').first()

    def tearDown(self):
        clean_test_db()
        self.app_context.pop()

    def _create_active_agent(self):
        agent_role = Role.query.filter_by(role_name='Agent').first()
        user = User(
            full_name='Accredited Referral Agent',
            email='agent.ref@example.com',
            phone='08030001111',
            role_id=agent_role.role_id,
            status='active'
        )
        user.set_password('AgentPass123!')
        db.session.add(user)
        db.session.flush()

        agent = Agent(
            user_id=user.user_id,
            agent_code='AGT-THA-REF703',
            status='active',
            pending_commission=0.00,
            total_earnings=0.00
        )
        db.session.add(agent)
        db.session.commit()
        return agent

    def _login_as_admin(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin_user.user_id)
            sess['_fresh'] = True

    def _create_booking(self, day_offset=5, nights=2, with_referral=True, guest_email=None):
        apt = Apartment.query.first()
        today = datetime.utcnow().date()
        booking, _ = self.booking_service.create_booking(
            apartment_id=apt.apartment_id,
            check_in_date=today + timedelta(days=day_offset),
            check_out_date=today + timedelta(days=day_offset + nights),
            guest_name='Referred Guest',
            guest_email=guest_email or f'guest_{day_offset}@example.com',
            guest_phone='08055556666',
            guest_count=2,
            referral_code=self.agent.agent_code if with_referral else ''
        )
        return booking

    def _attach_and_verify_paystack(self, booking, tx_ref):
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee or 50000.0), 2)
        expected_kobo = int(round(expected_total * 100))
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

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {'content-type': 'application/json'}
        mock_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'success',
                'reference': tx_ref,
                'amount': expected_kobo,
                'currency': 'NGN'
            }
        }

        with patch('app.services.requests.get', return_value=mock_resp):
            result = self.payment_service.verify_paystack_payment_detailed(tx_ref)
        return result, payment

    # ------------------------------------------------------------------
    # 1 & 2. Payment Verification Must NOT Generate Commission
    # ------------------------------------------------------------------

    def test_01_paystack_payment_verification_does_not_generate_commission(self):
        booking = self._create_booking(day_offset=4, nights=2, with_referral=True)
        result, payment = self._attach_and_verify_paystack(booking, 'PAY-THA-NOCOM01')

        self.assertTrue(result['success'])
        self.assertEqual(result['outcome'], 'verified')

        refreshed = Booking.query.get(booking.booking_id)
        refreshed_agent = Agent.query.get(self.agent.agent_id)

        self.assertEqual(refreshed.status, 'confirmed')
        self.assertEqual(refreshed.payment_status, 'VERIFIED')
        self.assertEqual(refreshed.agent_id, self.agent.agent_id)
        self.assertFalse(refreshed.commission_generated)
        self.assertEqual(Commission.query.count(), 0)
        self.assertEqual(AgentCommission.query.count(), 0)
        self.assertEqual(float(refreshed_agent.pending_commission), 0.00)
        self.assertEqual(Receipt.query.filter_by(payment_id=payment.payment_id).count(), 1)

    def test_02_verify_payment_manual_method_does_not_generate_commission(self):
        booking = self._create_booking(day_offset=8, nights=2, with_referral=True)
        payment = Payment(
            booking_id=booking.booking_id,
            amount=float(booking.final_amount) + float(booking.caution_fee or 50000.0),
            payment_method='bank_transfer',
            transaction_ref='TXN-BANK-NOCOM1',
            payment_proof_path='uploads/payments/test_nocom1.png',
            status='pending',
            verification_status='pending'
        )
        db.session.add(payment)
        db.session.commit()

        ok, _ = self.payment_service.verify_payment(payment.payment_id, self.admin_user.user_id)
        self.assertTrue(ok)

        refreshed = Booking.query.get(booking.booking_id)
        self.assertEqual(refreshed.status, 'confirmed')
        self.assertEqual(refreshed.payment_status, 'VERIFIED')
        self.assertFalse(refreshed.commission_generated)
        self.assertEqual(Commission.query.count(), 0)
        self.assertEqual(AgentCommission.query.count(), 0)
        self.assertEqual(float(Agent.query.get(self.agent.agent_id).pending_commission), 0.00)

    def test_03_webhook_charge_success_alone_does_not_generate_commission(self):
        booking = self._create_booking(day_offset=12, nights=2, with_referral=True)
        expected_total = round(float(booking.final_amount) + float(booking.caution_fee or 50000.0), 2)
        expected_kobo = int(round(expected_total * 100))
        payment = Payment(
            booking_id=booking.booking_id,
            amount=expected_total,
            payment_method='paystack',
            transaction_ref='PAY-THA-WHNOCOM',
            paystack_reference='PAY-THA-WHNOCOM',
            status='pending',
            verification_status='pending'
        )
        db.session.add(payment)
        db.session.commit()

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {'content-type': 'application/json'}
        mock_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'success',
                'reference': 'PAY-THA-WHNOCOM',
                'amount': expected_kobo,
                'currency': 'NGN'
            }
        }
        raw_body = json.dumps({
            'event': 'charge.success',
            'data': {'reference': 'PAY-THA-WHNOCOM'}
        }).encode('utf-8')
        sig = hmac.new(self.TEST_SECRET.encode('utf-8'), raw_body, hashlib.sha512).hexdigest()

        with patch('app.services.requests.get', return_value=mock_resp):
            resp = self.client.post(
                '/payments/webhook/paystack',
                data=raw_body,
                content_type='application/json',
                headers={'X-Paystack-Signature': sig}
            )

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')
        self.assertEqual(Commission.query.count(), 0)
        self.assertEqual(float(Agent.query.get(self.agent.agent_id).pending_commission), 0.00)

    # ------------------------------------------------------------------
    # 3, 11, 12, 13. Checkout Generates 7% Commission (Caution Excluded, 3% Discount Preserved)
    # ------------------------------------------------------------------

    def test_04_checkout_of_verified_referred_booking_generates_7pct_commission_excluding_caution(self):
        booking = self._create_booking(day_offset=16, nights=2, with_referral=True)
        accommodation_fee = float(booking.total_price)  # 2 nights * apartment rate
        caution_fee = float(booking.caution_fee)
        self.assertEqual(caution_fee, 50000.00)

        # Verify 3% customer referral discount is preserved at booking creation
        expected_discount = round(accommodation_fee * 0.03, 2)
        expected_net_accommodation = round(accommodation_fee - expected_discount, 2)
        self.assertEqual(float(booking.discount_percentage), 3.00)
        self.assertEqual(float(booking.discount_amount), expected_discount)
        self.assertEqual(float(booking.final_amount), expected_net_accommodation)

        # Step 1: Verify Paystack payment -> still zero commission
        result, _ = self._attach_and_verify_paystack(booking, 'PAY-THA-CHKOK01')
        self.assertTrue(result['success'])
        self.assertEqual(Commission.query.count(), 0)

        # Step 2: Admin checks guest in -> still zero commission
        self._login_as_admin()
        in_resp = self.client.post(
            f'/admin/bookings/{booking.booking_id}/status',
            data={'status': 'checked_in'}
        )
        self.assertEqual(in_resp.status_code, 302)
        self.assertEqual(Commission.query.count(), 0)

        # Step 3: Admin completes checkout -> 7% commission generated on accommodation fee ONLY
        out_resp = self.client.post(
            f'/admin/bookings/{booking.booking_id}/status',
            data={'status': 'checked_out'}
        )
        self.assertEqual(out_resp.status_code, 302)

        refreshed = Booking.query.get(booking.booking_id)
        refreshed_agent = Agent.query.get(self.agent.agent_id)
        comm = Commission.query.filter_by(booking_id=booking.booking_id).first()
        legacy = AgentCommission.query.filter_by(booking_id=booking.booking_id).first()

        expected_commission = round(accommodation_fee * 0.07, 2)
        wrong_commission_with_caution = round((accommodation_fee + caution_fee) * 0.07, 2)

        self.assertEqual(refreshed.status, 'checked_out')
        self.assertIsNotNone(refreshed.checked_out_at)
        self.assertTrue(refreshed.commission_generated)
        self.assertIsNotNone(comm)
        self.assertIsNotNone(legacy)
        self.assertEqual(float(comm.commission_percentage), 7.00)
        self.assertEqual(float(comm.commission_amount), expected_commission)
        self.assertNotEqual(float(comm.commission_amount), wrong_commission_with_caution)
        self.assertEqual(float(comm.booking_amount), accommodation_fee)
        self.assertEqual(float(comm.discount_amount), expected_discount)
        self.assertEqual(comm.commission_status, 'PENDING')
        self.assertEqual(float(refreshed_agent.pending_commission), expected_commission)
        self.assertEqual(float(refreshed_agent.total_earnings), 0.00)
        self.assertEqual(CommissionAuditLog.query.filter_by(commission_id=comm.commission_id).count(), 1)

    # ------------------------------------------------------------------
    # 4, 5, 6. Ineligible Checkout Scenarios Generate NO Commission
    # ------------------------------------------------------------------

    def test_05_checkout_without_agent_referral_generates_no_commission(self):
        booking = self._create_booking(day_offset=20, nights=2, with_referral=False)
        self.assertIsNone(booking.agent_id)
        result, _ = self._attach_and_verify_paystack(booking, 'PAY-THA-NOREF01')
        self.assertTrue(result['success'])

        self._login_as_admin()
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_in'})
        resp = self.client.post(
            f'/admin/bookings/{booking.booking_id}/status',
            data={'status': 'checked_out'}
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'checked_out')
        self.assertEqual(Commission.query.count(), 0)
        self.assertEqual(AgentCommission.query.count(), 0)

    def test_06_checkout_of_unpaid_booking_generates_no_commission(self):
        booking = self._create_booking(day_offset=24, nights=2, with_referral=True)
        self.assertEqual(booking.payment_status, 'PENDING_PAYMENT')

        self._login_as_admin()
        resp = self.client.post(
            f'/admin/bookings/{booking.booking_id}/status',
            data={'status': 'checked_out'}
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(Commission.query.count(), 0)
        self.assertEqual(AgentCommission.query.count(), 0)
        self.assertEqual(float(Agent.query.get(self.agent.agent_id).pending_commission), 0.00)

    def test_07_checkout_of_cancelled_booking_rejected_and_generates_no_commission(self):
        booking = self._create_booking(day_offset=28, nights=2, with_referral=True)
        result, _ = self._attach_and_verify_paystack(booking, 'PAY-THA-CANC001')
        self.assertTrue(result['success'])

        self._login_as_admin()
        cancel_resp = self.client.post(
            f'/admin/bookings/{booking.booking_id}/status',
            data={'status': 'cancelled'}
        )
        self.assertEqual(cancel_resp.status_code, 302)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'cancelled')

        # Attempting to check out a cancelled booking must not transition or award commission
        checkout_resp = self.client.post(
            f'/admin/bookings/{booking.booking_id}/status',
            data={'status': 'checked_out'}
        )
        self.assertEqual(checkout_resp.status_code, 302)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'cancelled')
        self.assertEqual(Commission.query.count(), 0)
        self.assertEqual(AgentCommission.query.count(), 0)
        self.assertEqual(float(Agent.query.get(self.agent.agent_id).pending_commission), 0.00)

    # ------------------------------------------------------------------
    # 7, 8, 9. Defensive Commission Service Guards
    # ------------------------------------------------------------------

    def test_08_direct_commission_generation_before_checkout_declined(self):
        booking = self._create_booking(day_offset=32, nights=2, with_referral=True)
        result, _ = self._attach_and_verify_paystack(booking, 'PAY-THA-PRECHK1')
        self.assertTrue(result['success'])

        # Booking is confirmed (not checked out) -> must decline
        comm, msg = CommissionService.generate_commission_for_booking(
            booking_id=booking.booking_id,
            payment_reference='PAY-THA-PRECHK1'
        )
        self.assertIsNone(comm)
        self.assertIn('checkout', msg.lower())
        self.assertEqual(Commission.query.count(), 0)

        # Booking is checked_in (still not checked out) -> must decline
        booking.status = 'checked_in'
        db.session.commit()
        comm2, msg2 = CommissionService.generate_commission_for_booking(
            booking_id=booking.booking_id,
            payment_reference='PAY-THA-PRECHK1'
        )
        self.assertIsNone(comm2)
        self.assertIn('checkout', msg2.lower())
        self.assertEqual(Commission.query.count(), 0)

    def test_09_commission_approval_and_mark_paid_before_checkout_rejected(self):
        booking = self._create_booking(day_offset=36, nights=2, with_referral=True)
        result, _ = self._attach_and_verify_paystack(booking, 'PAY-THA-PREAPPR')
        self.assertTrue(result['success'])

        # Simulate a pre-existing legacy/premature PENDING referral commission before checkout
        premature_comm = Commission(
            commission_reference='COM-THA-PRE00001',
            booking_id=booking.booking_id,
            agent_id=self.agent.agent_id,
            referral_code=self.agent.agent_code,
            payment_reference='PAY-THA-PREAPPR',
            booking_amount=float(booking.total_price),
            discount_percentage=3.00,
            discount_amount=float(booking.discount_amount),
            net_booking_amount=float(booking.final_amount),
            commission_percentage=7.00,
            commission_amount=round(float(booking.total_price) * 0.07, 2),
            commission_status='PENDING',
            payment_status='PENDING',
            commission_type='REFERRAL'
        )
        db.session.add(premature_comm)
        db.session.commit()

        # Approve before checkout -> rejected
        ok_approve, msg_approve = CommissionService.update_commission_status(
            commission_id=premature_comm.commission_id,
            new_status='APPROVED',
            performed_by_user_id=self.admin_user.user_id
        )
        self.assertFalse(ok_approve)
        self.assertIn('checkout', msg_approve.lower())
        self.assertEqual(Commission.query.get(premature_comm.commission_id).commission_status, 'PENDING')

        # Mark Paid before checkout -> rejected
        ok_paid, msg_paid = CommissionService.update_commission_status(
            commission_id=premature_comm.commission_id,
            new_status='PAID',
            performed_by_user_id=self.admin_user.user_id
        )
        self.assertFalse(ok_paid)
        self.assertIn('checkout', msg_paid.lower())
        self.assertEqual(Commission.query.get(premature_comm.commission_id).commission_status, 'PENDING')

        # Also rejected via admin HTTP route
        self._login_as_admin()
        route_resp = self.client.post(
            f'/admin/commissions/{premature_comm.commission_id}/status',
            data={'status': 'PAID'}
        )
        self.assertEqual(route_resp.status_code, 302)
        self.assertEqual(Commission.query.get(premature_comm.commission_id).commission_status, 'PENDING')

        # Cancelling a premature/ineligible commission MUST still be permitted for admin control
        ok_cancel, _ = CommissionService.update_commission_status(
            commission_id=premature_comm.commission_id,
            new_status='CANCELLED',
            performed_by_user_id=self.admin_user.user_id
        )
        self.assertTrue(ok_cancel)
        self.assertEqual(Commission.query.get(premature_comm.commission_id).commission_status, 'CANCELLED')

    # ------------------------------------------------------------------
    # 10. Repeated Checkout Idempotency & Balance Protection
    # ------------------------------------------------------------------

    def test_10_repeated_checkout_does_not_duplicate_commission_or_balance(self):
        booking = self._create_booking(day_offset=40, nights=2, with_referral=True)
        result, _ = self._attach_and_verify_paystack(booking, 'PAY-THA-DUPCHK1')
        self.assertTrue(result['success'])

        expected_commission = round(float(booking.total_price) * 0.07, 2)
        self._login_as_admin()

        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_in'})

        for _ in range(3):
            resp = self.client.post(
                f'/admin/bookings/{booking.booking_id}/status',
                data={'status': 'checked_out'}
            )
            self.assertEqual(resp.status_code, 302)

        # Also test direct repeated service call
        c_again, msg_again = CommissionService.generate_commission_for_booking(
            booking_id=booking.booking_id,
            payment_reference='PAY-THA-DUPCHK1'
        )
        self.assertIsNotNone(c_again)
        self.assertIn('already exists', msg_again.lower())

        self.assertEqual(Commission.query.filter_by(booking_id=booking.booking_id).count(), 1)
        self.assertEqual(AgentCommission.query.filter_by(booking_id=booking.booking_id).count(), 1)
        self.assertEqual(float(Agent.query.get(self.agent.agent_id).pending_commission), expected_commission)

    # ------------------------------------------------------------------
    # 14. Manual Payout Recordkeeping After Checkout & Admin Portal Preserved
    # ------------------------------------------------------------------

    @patch('app.services.requests.post')
    def test_11_post_checkout_manual_approve_and_mark_paid_with_no_automated_transfer(self, mock_post):
        booking = self._create_booking(day_offset=44, nights=2, with_referral=True)
        result, _ = self._attach_and_verify_paystack(booking, 'PAY-THA-MANPAY1')
        self.assertTrue(result['success'])

        expected_commission = round(float(booking.total_price) * 0.07, 2)
        self._login_as_admin()

        # Check in then complete checkout
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_in'})
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_out'})
        comm = Commission.query.filter_by(booking_id=booking.booking_id).first()
        self.assertIsNotNone(comm)

        # Admin page renders cleanly
        page_resp = self.client.get('/admin/commissions')
        self.assertEqual(page_resp.status_code, 200)
        self.assertIn(comm.commission_reference, page_resp.get_data(as_text=True))

        # Manual Approve
        ok_a, _ = CommissionService.update_commission_status(
            commission_id=comm.commission_id,
            new_status='APPROVED',
            performed_by_user_id=self.admin_user.user_id
        )
        self.assertTrue(ok_a)
        self.assertEqual(Commission.query.get(comm.commission_id).commission_status, 'APPROVED')

        # Manual Mark Paid (recordkeeping only — zero external API/transfer calls)
        ok_p, _ = CommissionService.update_commission_status(
            commission_id=comm.commission_id,
            new_status='PAID',
            performed_by_user_id=self.admin_user.user_id,
            remarks='Manual bank transfer completed by Finance.'
        )
        self.assertTrue(ok_p)
        mock_post.assert_not_called()

        refreshed_comm = Commission.query.get(comm.commission_id)
        refreshed_agent = Agent.query.get(self.agent.agent_id)
        self.assertEqual(refreshed_comm.commission_status, 'PAID')
        self.assertEqual(refreshed_comm.payment_status, 'SUCCESS')
        self.assertIsNotNone(refreshed_comm.paid_at)
        self.assertEqual(float(refreshed_agent.pending_commission), 0.00)
        self.assertEqual(float(refreshed_agent.total_earnings), expected_commission)

    def test_12_inspection_approval_before_checkout_cannot_bypass_commission_eligibility(self):
        from app.models import Inspection
        booking = self._create_booking(day_offset=48, nights=2, with_referral=True)
        result, _ = self._attach_and_verify_paystack(booking, 'PAY-THA-INSPBY1')
        self.assertTrue(result['success'])

        # Submit an inspection while booking is only 'confirmed' (NOT checked out)
        inspection = Inspection(
            booking_id=booking.booking_id,
            inspector_id=self.admin_user.user_id,
            damage_found=False,
            recommendation='full_refund',
            approval_status='pending'
        )
        db.session.add(inspection)
        db.session.commit()

        self._login_as_admin()
        resp = self.client.post(f'/admin/inspections/{inspection.inspection_id}/approve')
        self.assertEqual(resp.status_code, 302)

        refreshed = Booking.query.get(booking.booking_id)
        # Inspection approval must NOT falsely mark a non-checked-out booking as completed
        self.assertEqual(refreshed.status, 'confirmed')
        self.assertIsNone(refreshed.checked_out_at)
        self.assertEqual(Commission.query.count(), 0)

        # Commission generation must still be rejected
        comm, msg = CommissionService.generate_commission_for_booking(
            booking_id=booking.booking_id,
            payment_reference='PAY-THA-INSPBY1'
        )
        self.assertIsNone(comm)
        self.assertIn('checkout', msg.lower())

    def test_13_completed_status_without_checkout_timestamp_cannot_generate_commission(self):
        booking = self._create_booking(day_offset=52, nights=2, with_referral=True)
        result, _ = self._attach_and_verify_paystack(booking, 'PAY-THA-NOTIME1')
        self.assertTrue(result['success'])

        # Force status='completed' without checked_out_at -> defense-in-depth must still reject
        booking.status = 'completed'
        booking.checked_out_at = None
        db.session.commit()

        comm, msg = CommissionService.generate_commission_for_booking(
            booking_id=booking.booking_id,
            payment_reference='PAY-THA-NOTIME1'
        )
        self.assertIsNone(comm)
        self.assertIn('checkout', msg.lower())
        self.assertEqual(Commission.query.count(), 0)


if __name__ == '__main__':
    unittest.main()
