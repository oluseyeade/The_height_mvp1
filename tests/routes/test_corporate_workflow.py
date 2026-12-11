import csv
import io
import os
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

os.environ.setdefault('TEST_DATABASE_URL', 'sqlite:///:memory:')

from app import create_app
from app.extensions import db
from app.models import (
    Admin,
    Agent,
    AgentCommission,
    Apartment,
    AuditLog,
    Availability,
    Booking,
    Category,
    Commission,
    CorporateAuditLog,
    CorporateEnquiry,
    CorporateQuote,
    Payment,
    Property,
    PropertySettings,
    Receipt,
    Role,
    User,
)
from app.services import ApartmentService, BookingService, EmailService, PaymentService


class CorporateBookingWorkflowTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app('testing')
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['PAYSTACK_SECRET_KEY'] = 'sk_test_corporate_guard_key'
        self.app.config['MAIL_SUPPRESS_SEND'] = True
        self.app.config['MAIL_USERNAME'] = 'info@theheightapartments.com'
        self.app.config['MAIL_DEFAULT_SENDER'] = 'info@theheightapartments.com'
        self.app.config['MAIL_PASSWORD'] = 'SUPER_SECRET_TEST_PW_999'

        self.ctx = self.app.app_context()
        self.ctx.push()
        db.drop_all()
        db.create_all()

        self.client = self.app.test_client()
        self.booking_service = BookingService()
        self.payment_service = PaymentService()
        self.apt_service = ApartmentService()

        # Roles
        self.superadmin_role = Role(role_name='SuperAdmin', hierarchy_level=4, can_override=True)
        self.admin_role = Role(role_name='Admin', hierarchy_level=3)
        self.agent_role = Role(role_name='Agent', hierarchy_level=2)
        self.customer_role = Role(role_name='Customer', hierarchy_level=1)
        db.session.add_all([self.superadmin_role, self.admin_role, self.agent_role, self.customer_role])
        db.session.flush()

        # Users
        self.superadmin = User(
            full_name='Super Admin',
            email='super@theheight.test',
            phone='08010000001',
            role_id=self.superadmin_role.role_id,
            status='active'
        )
        self.superadmin.set_password('Password123!')

        self.admin_a = User(
            full_name='Admin One',
            email='admin1@theheight.test',
            phone='08010000002',
            role_id=self.admin_role.role_id,
            status='active'
        )
        self.admin_a.set_password('Password123!')

        self.admin_b = User(
            full_name='Admin Two',
            email='admin2@theheight.test',
            phone='08010000003',
            role_id=self.admin_role.role_id,
            status='active'
        )
        self.admin_b.set_password('Password123!')

        self.agent_user = User(
            full_name='Test Agent',
            email='agent@theheight.test',
            phone='08010000004',
            role_id=self.agent_role.role_id,
            status='active'
        )
        self.agent_user.set_password('Password123!')

        self.customer_user = User(
            full_name='Regular Customer',
            email='cust@theheight.test',
            phone='08010000005',
            role_id=self.customer_role.role_id,
            status='active'
        )
        self.customer_user.set_password('Password123!')

        db.session.add_all([self.superadmin, self.admin_a, self.admin_b, self.agent_user, self.customer_user])
        db.session.flush()

        # Provision explicit Admin profiles (delegated bookings & payments permissions)
        db.session.add_all([
            Admin(
                user_id=self.admin_a.user_id,
                can_manage_bookings=True,
                can_manage_payments=True,
                can_manage_apartments=False,
                can_manage_agents=False,
                is_active=True
            ),
            Admin(
                user_id=self.admin_b.user_id,
                can_manage_bookings=True,
                can_manage_payments=True,
                can_manage_apartments=False,
                can_manage_agents=False,
                is_active=True
            ),
        ])

        self.agent = Agent(
            user_id=self.agent_user.user_id,
            agent_code='AGTCORP01',
            status='active',
            commission_rate=7.00
        )
        db.session.add(self.agent)

        # Property, Settings, Categories & Apartments
        self.prop = Property(name='The Height Apartments', address='Ikeja, Lagos')
        db.session.add(self.prop)
        db.session.flush()

        self.prop_settings = PropertySettings(
            property_id=self.prop.property_id,
            company_name='The Height Apartments',
            caution_fee_amount=50000.00,
            bank_name='GTBank',
            account_number='0123456789',
            account_name='The Height Apartments Ltd'
        )
        db.session.add(self.prop_settings)

        self.cat_3br = Category(name='3-Bedrooms', sort_order=1, is_active=True)
        self.cat_2br = Category(name='2-Bedrooms', sort_order=2, is_active=True)
        db.session.add_all([self.cat_3br, self.cat_2br])
        db.session.flush()

        self.apt_3br_1 = Apartment(
            property_id=self.prop.property_id,
            category_id=self.cat_3br.category_id,
            title='King Suite 3BR',
            description='Executive 3-Bedroom Suite',
            price_per_night=150000.00,
            bedrooms=3,
            bathrooms=3,
            capacity=6,
            status='available'
        )
        self.apt_3br_2 = Apartment(
            property_id=self.prop.property_id,
            category_id=self.cat_3br.category_id,
            title='Queen Suite 3BR',
            description='Executive 3-Bedroom Suite Unit 2',
            price_per_night=150000.00,
            bedrooms=3,
            bathrooms=3,
            capacity=6,
            status='available'
        )
        self.apt_2br_1 = Apartment(
            property_id=self.prop.property_id,
            category_id=self.cat_2br.category_id,
            title='Prince Suite 2BR',
            description='Premium 2-Bedroom Suite',
            price_per_night=100000.00,
            bedrooms=2,
            bathrooms=2,
            capacity=4,
            status='available'
        )
        db.session.add_all([self.apt_3br_1, self.apt_3br_2, self.apt_2br_1])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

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

    def _create_enquiry(self, day_offset=10, nights=4, company='Acme Oil Nigeria Ltd', assigned_to=None, quoted_amount=0.0):
        today = datetime.utcnow().date()
        cin = today + timedelta(days=day_offset)
        cout = cin + timedelta(days=nights)
        enq = CorporateEnquiry(
            company_name=company,
            contact_person='Ada Okafor',
            phone='08090001234',
            email='ada@acmeoil.test',
            check_in=cin,
            check_out=cout,
            length_of_stay=nights,
            guest_count=4,
            suite_count=1,
            quoted_amount=quoted_amount,
            caution_fee=50000.00,
            assigned_to=assigned_to,
            status='new',
            payment_status='PENDING'
        )
        db.session.add(enq)
        db.session.commit()
        return enq

    # =========================================================================
    # 1-3. ENQUIRY SUBMISSION, VALIDATION, READ-ONLY AVAILABILITY & INVALID DATES
    # =========================================================================

    def test_01_corporate_enquiry_submission_validation_and_non_confirming_email(self):
        today = datetime.utcnow().date()
        cin = (today + timedelta(days=15)).isoformat()
        cout = (today + timedelta(days=19)).isoformat()

        # Public corporate page must not expose misleading unpersisted apartment_preference dropdown or card payment wording
        page_resp = self.client.get('/corporate/')
        self.assertEqual(page_resp.status_code, 200)
        page_html = page_resp.get_data(as_text=True)
        self.assertNotIn('name="apartment_preference"', page_html)
        self.assertIn('info@theheightapartments.com', page_html)
        self.assertNotIn('secure online payment', page_html.lower())

        # Invalid enquiry rejected (past date / missing fields)
        bad_resp = self.client.post('/corporate/enquire', data={
            'company_name': 'X',
            'contact_person': 'A',
            'email': 'not-an-email',
            'phone': '123',
            'check_in': (today - timedelta(days=2)).isoformat(),
            'check_out': cin
        })
        self.assertEqual(bad_resp.status_code, 302)
        self.assertEqual(CorporateEnquiry.query.count(), 0)

        # Valid enquiry persisted with mandatory caution fee & non-confirming Zoho acknowledgement email
        with patch.object(EmailService, 'send_email', return_value=(True, 'sent')) as mock_send:
            ok_resp = self.client.post('/corporate/enquire', data={
                'company_name': 'Dangote Energy Services',
                'contact_person': 'Bola Adeyemi',
                'email': 'bola@dangote-energy.test',
                'phone': '08095551122',
                'check_in': cin,
                'check_out': cout,
                'guest_count': '3',
                'suite_count': '2',
                'budget_range': 'NGN 800k - 1.2M',
                'special_requests': 'Airport pickup required'
            })
            self.assertEqual(ok_resp.status_code, 302)
            mock_send.assert_called_once()
            sent_args = mock_send.call_args
            sent_text = sent_args.kwargs.get('text_body') or sent_args.args[2]
            self.assertIn('does NOT confirm suite availability', sent_text)

        enq = CorporateEnquiry.query.first()
        self.assertIsNotNone(enq)
        self.assertEqual(enq.length_of_stay, 4)
        self.assertEqual(enq.suite_count, 2)
        self.assertEqual(enq.budget_range, 'NGN 800k - 1.2M')
        self.assertAlmostEqual(float(enq.caution_fee), 50000.00, places=2)
        self.assertEqual(enq.status, 'new')
        self.assertEqual(enq.payment_status, 'PENDING')

    def test_02_public_availability_is_strictly_read_only_and_rejects_invalid_dates(self):
        today = datetime.utcnow().date()
        cin = today + timedelta(days=20)
        cout = today + timedelta(days=23)

        # Seed a stale pending website booking (> 30 min old) to prove public GET NEVER expires or mutates it
        stale_b = Booking(
            apartment_id=self.apt_3br_1.apartment_id,
            check_in=cin,
            check_out=cout,
            guest_count=2,
            total_price=450000.00,
            final_amount=450000.00,
            caution_fee=50000.00,
            total_amount=500000.00,
            status='pending',
            booking_status='Pending Payment',
            payment_status='PENDING_PAYMENT',
            guest_name='Stale Guest',
            guest_email='stale@example.com',
            guest_phone='08011110000',
            source='website',
            created_at=datetime.utcnow() - timedelta(hours=2)
        )
        # Seed a management-blocked date on apt_3br_2
        blocked_row = Availability(
            apartment_id=self.apt_3br_2.apartment_id,
            date=cin + timedelta(days=1),
            status='blocked'
        )
        db.session.add_all([stale_b, blocked_row])
        db.session.commit()

        before_bookings = Booking.query.count()
        before_avails = Availability.query.count()

        # Public GET MUST NOT call expire_stale_pending_bookings()
        with patch.object(BookingService, 'expire_stale_pending_bookings', side_effect=AssertionError("MUST NOT BE CALLED")):
            # Invalid date ranges rejected (400)
            r_inv1 = self.client.get(f'/corporate/availability?check_in={cout.isoformat()}&check_out={cin.isoformat()}')
            self.assertEqual(r_inv1.status_code, 400)
            r_inv2 = self.client.get(f'/corporate/availability?check_in={cin.isoformat()}&check_out={cin.isoformat()}')
            self.assertEqual(r_inv2.status_code, 400)
            r_past = self.client.get(f'/corporate/availability?check_in={(today - timedelta(days=1)).isoformat()}&check_out={cin.isoformat()}')
            self.assertEqual(r_past.status_code, 400)

            # Valid read-only availability check
            r_ok = self.client.get(f'/corporate/availability?check_in={cin.isoformat()}&check_out={cout.isoformat()}')
            self.assertEqual(r_ok.status_code, 200)
            data = r_ok.get_json()
            self.assertTrue(data['success'])
            by_cat = {c['category_id']: c for c in data['categories']}
            # apt_3br_2 is blocked; stale_b is older than 30 min so read-only query does not count it as blocking apt_3br_1 -> 1 of 2 free
            self.assertEqual(by_cat[self.cat_3br.category_id]['available_units_count'], 1)
            self.assertEqual(by_cat[self.cat_2br.category_id]['available_units_count'], 1)

            # Also verify HTML page availability query works read-only
            r_html = self.client.get(f'/corporate/?check_in={cin.isoformat()}&check_out={cout.isoformat()}')
            self.assertEqual(r_html.status_code, 200)

        # Verify ZERO database writes occurred (stale_b status unchanged, counts unchanged)
        self.assertEqual(Booking.query.count(), before_bookings)
        self.assertEqual(Availability.query.count(), before_avails)
        self.assertEqual(Booking.query.get(stale_b.booking_id).status, 'pending')

        # Invalid date range in service returns (0, []) instead of silently returning all units
        cnt_bad, units_bad = self.apt_service.get_category_availability(self.cat_3br.category_id, cout, cin)
        self.assertEqual(cnt_bad, 0)
        self.assertEqual(units_bad, [])

    # =========================================================================
    # 4-12. CORPORATE BOOKING CREATION, MANDATORY CAUTION FEE, FINANCIALS & PAYSTACK GUARD
    # =========================================================================

    def test_03_corporate_booking_creation_mandatory_caution_discount_and_pending_payment(self):
        enq = self._create_enquiry(day_offset=30, nights=5)
        self._login(self.admin_a)

        # 1. No arbitrary default accommodation rate -> missing/zero amount MUST be rejected
        r_no_rate = self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_3br_1.apartment_id
        })
        self.assertEqual(r_no_rate.status_code, 302)
        self.assertEqual(Booking.query.count(), 0)

        # 2. Attempting to waive/zero mandatory caution fee MUST be rejected
        r_zero_caution = self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_3br_1.apartment_id,
            'gross_amount': '500000.00',
            'discount': '50000.00',
            'caution_fee': '0'
        })
        self.assertEqual(r_zero_caution.status_code, 302)
        self.assertEqual(Booking.query.count(), 0)

        # 3. Discount >= gross MUST be rejected
        r_bad_disc = self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_3br_1.apartment_id,
            'gross_amount': '500000.00',
            'discount': '500000.00'
        })
        self.assertEqual(r_bad_disc.status_code, 302)
        self.assertEqual(Booking.query.count(), 0)

        # 4. Valid creation: Gross 500,000 - Discount 50,000 (10%) = Net 450,000 + Caution 50,000 = Total 500,000
        with patch.object(EmailService, 'send_booking_confirmation_email') as mock_conf_email:
            r_ok = self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
                'apartment_id': self.apt_3br_1.apartment_id,
                'gross_amount': '500000.00',
                'discount': '50000.00',
                'terms': 'Bank transfer 48 hours before arrival',
                'priority_notes': 'Early check-in at 11:00 AM'
            })
            self.assertEqual(r_ok.status_code, 302)
            # NO payment-confirmed email before bank transfer verification
            mock_conf_email.assert_not_called()

        refreshed_enq = CorporateEnquiry.query.get(enq.enquiry_id)
        self.assertIsNotNone(refreshed_enq.booking_id)
        self.assertEqual(refreshed_enq.status, 'awaiting_payment')
        self.assertEqual(refreshed_enq.payment_status, 'PENDING')
        self.assertIsNone(refreshed_enq.payment_reference)
        self.assertAlmostEqual(float(refreshed_enq.quoted_amount), 450000.00, places=2)
        self.assertAlmostEqual(float(refreshed_enq.caution_fee), 50000.00, places=2)
        self.assertAlmostEqual(float(refreshed_enq.total_amount), 500000.00, places=2)

        booking = Booking.query.get(refreshed_enq.booking_id)
        self.assertEqual(booking.source, 'corporate')
        self.assertIsNone(booking.agent_id)
        self.assertEqual(booking.status, 'confirmed')
        self.assertEqual(booking.payment_status, 'PENDING_PAYMENT')
        self.assertIsNone(booking.payment_reference)
        self.assertIsNone(booking.verified_at)
        self.assertAlmostEqual(float(booking.total_price), 500000.00, places=2)
        self.assertAlmostEqual(float(booking.apartment_fee), 500000.00, places=2)
        self.assertAlmostEqual(float(booking.discount_amount), 50000.00, places=2)
        self.assertAlmostEqual(float(booking.discount_percentage), 10.00, places=2)
        self.assertAlmostEqual(float(booking.final_amount), 450000.00, places=2)
        self.assertAlmostEqual(float(booking.caution_fee), 50000.00, places=2)
        self.assertAlmostEqual(float(booking.caution_fee_amount), 50000.00, places=2)
        self.assertAlmostEqual(float(booking.total_amount), 500000.00, places=2)

        # Pending Payment created with NO synthetic reference, NO paystack_reference, and NO Receipt
        payments = Payment.query.filter_by(booking_id=booking.booking_id).all()
        self.assertEqual(len(payments), 1)
        pay = payments[0]
        self.assertEqual(pay.payment_method, 'corporate_bank_transfer')
        self.assertEqual(pay.payment_gateway, 'corporate')
        self.assertEqual(pay.payment_source, 'corporate')
        self.assertEqual(pay.status, 'pending')
        self.assertEqual(pay.verification_status, 'pending')
        self.assertIsNone(pay.transaction_ref)
        self.assertIsNone(pay.paystack_reference)
        self.assertIsNone(pay.verified_by)
        self.assertIsNone(pay.verified_at)
        self.assertAlmostEqual(float(pay.amount), 500000.00, places=2)
        self.assertEqual(Receipt.query.count(), 0)

        # Inventory is immediately protected on Availability calendar
        self.assertEqual(
            Availability.query.filter_by(apartment_id=self.apt_3br_1.apartment_id, status='booked').count(),
            5
        )

        # Corporate booking MUST NOT enter Paystack checkout or website bank-transfer upload
        ps_res, ps_msg = self.payment_service.initialize_paystack_payment(booking.booking_ref)
        self.assertIsNone(ps_res)
        self.assertIn('corporate', ps_msg.lower())

        ps_http = self.client.post(
            f'/payments/paystack/initialize/{booking.booking_ref}',
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(ps_http.status_code, 400)

        bt_res, bt_msg = self.payment_service.process_bank_transfer_deposit(
            booking_id=booking.booking_id,
            amount=500000.00,
            proof_file=None,
            upload_folder='.'
        )
        self.assertIsNone(bt_res)
        self.assertIn('corporate', bt_msg.lower())

        # Booking detail page MUST clearly distinguish Confirmed vs Pending Payment and NEVER show Paystack CTA
        det_resp = self.client.get(f'/bookings/detail/{booking.booking_ref}')
        self.assertEqual(det_resp.status_code, 200)
        det_html = det_resp.get_data(as_text=True)
        self.assertIn('Payment Pending', det_html)
        self.assertNotIn('Proceed to Secure Payment', det_html)
        self.assertNotIn('Your payment of', det_html)

    def test_04_configured_property_settings_caution_fee_is_applied_server_side(self):
        # Verify configured PropertySettings.caution_fee_amount (> 0) is respected server-side
        self.prop_settings.caution_fee_amount = 75000.00
        db.session.commit()

        enq = self._create_enquiry(day_offset=40, nights=2)
        self._login(self.admin_a)
        resp = self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_2br_1.apartment_id,
            'gross_amount': '200000.00',
            'discount': '20000.00'
        })
        self.assertEqual(resp.status_code, 302)
        booking = Booking.query.filter_by(source='corporate').first()
        self.assertAlmostEqual(float(booking.caution_fee), 75000.00, places=2)
        self.assertAlmostEqual(float(booking.final_amount), 180000.00, places=2)
        self.assertAlmostEqual(float(booking.total_amount), 255000.00, places=2)

    # =========================================================================
    # 13-18. VERIFICATION, FAILURE ROLLBACK, IDEMPOTENCY, EXPIRY & CHECK-IN GUARDS
    # =========================================================================

    def test_05_corporate_bank_transfer_verification_failures_idempotency_receipt_and_no_commission(self):
        enq = self._create_enquiry(day_offset=50, nights=3)
        self._login(self.admin_a)

        self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_3br_1.apartment_id,
            'gross_amount': '400000.00',
            'discount': '40000.00'
        })
        booking = Booking.query.filter_by(source='corporate').first()
        pay = Payment.query.filter_by(booking_id=booking.booking_id).first()
        # Expected total: (400,000 - 40,000) + 50,000 = 410,000

        # 1. Corporate booking is excluded from 30-min website checkout expiry even if pending & > 30 min old
        booking.status = 'pending'
        booking.created_at = datetime.utcnow() - timedelta(hours=3)
        db.session.commit()
        self.booking_service.expire_stale_pending_bookings()
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'pending')
        self.assertEqual(Payment.query.get(pay.payment_id).status, 'pending')
        booking.status = 'confirmed'
        db.session.commit()

        # 2. Unpaid corporate booking MUST NOT be eligible for check-in
        ci_resp = self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_in'})
        self.assertEqual(ci_resp.status_code, 302)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')

        # 3. Failed verification (missing bank ref or wrong amount excluding caution fee) leaves payment pending & 0 receipts
        with patch.object(EmailService, 'send_booking_confirmation_email') as mock_mail_fail:
            r_no_ref = self.client.post(f'/admin/corporate/{enq.enquiry_id}/verify-payment', data={
                'payment_reference': '',
                'received_amount': '410000.00'
            })
            self.assertEqual(r_no_ref.status_code, 302)

            # Amount without caution fee (360,000 instead of 410,000) MUST fail!
            r_short_amt = self.client.post(f'/admin/corporate/{enq.enquiry_id}/verify-payment', data={
                'payment_reference': 'GTB-SHORT-001',
                'received_amount': '360000.00'
            })
            self.assertEqual(r_short_amt.status_code, 302)
            mock_mail_fail.assert_not_called()

        self.assertEqual(Payment.query.get(pay.payment_id).status, 'pending')
        self.assertEqual(Booking.query.get(booking.booking_id).payment_status, 'PENDING_PAYMENT')
        self.assertEqual(Receipt.query.count(), 0)

        # 4. Successful verification with genuine bank transfer ref & full amount (incl. mandatory caution fee)
        with patch.object(EmailService, 'send_email', return_value=(True, 'sent')) as mock_send:
            r_ver = self.client.post(f'/admin/corporate/{enq.enquiry_id}/verify-payment', data={
                'payment_reference': 'GTB-NIP-20260410-8899',
                'received_amount': '410000.00'
            })
            self.assertEqual(r_ver.status_code, 302)
            mock_send.assert_called_once()
            sent_html = mock_send.call_args.kwargs.get('html_body', '')
            self.assertIn('Negotiated Corporate Discount', sent_html)
            self.assertNotIn('Referral Discount', sent_html)
            self.assertIn('50,000.00', sent_html)

        v_pay = Payment.query.get(pay.payment_id)
        v_book = Booking.query.get(booking.booking_id)
        v_enq = CorporateEnquiry.query.get(enq.enquiry_id)
        self.assertEqual(v_pay.status, 'verified')
        self.assertEqual(v_pay.verification_status, 'verified')
        self.assertEqual(v_pay.transaction_ref, 'GTB-NIP-20260410-8899')
        self.assertIsNone(v_pay.paystack_reference)
        self.assertEqual(v_pay.verified_by, self.admin_a.user_id)
        self.assertIsNotNone(v_pay.verified_at)
        self.assertEqual(v_book.payment_status, 'VERIFIED')
        self.assertEqual(v_book.payment_reference, 'GTB-NIP-20260410-8899')
        self.assertIsNotNone(v_book.verified_at)
        self.assertEqual(v_enq.status, 'confirmed')
        self.assertEqual(v_enq.payment_status, 'VERIFIED')
        self.assertEqual(v_enq.payment_reference, 'GTB-NIP-20260410-8899')
        self.assertEqual(Receipt.query.count(), 1)
        rcpt = Receipt.query.first()
        self.assertTrue(rcpt.receipt_number.startswith('RCP-CORP-'))

        # 5. Receipt view itemizes Gross, Discount, Net Accommodation, Mandatory Caution Fee, and Total Paid
        rcpt_resp = self.client.get(f'/receipts/{rcpt.receipt_number}')
        self.assertEqual(rcpt_resp.status_code, 200)
        rcpt_html = rcpt_resp.get_data(as_text=True)
        self.assertIn('400,000.00', rcpt_html)
        self.assertIn('40,000.00', rcpt_html)
        self.assertIn('360,000.00', rcpt_html)
        self.assertIn('50,000.00', rcpt_html)
        self.assertIn('410,000.00', rcpt_html)
        self.assertIn('Non-Revenue Deposit', rcpt_html)

        # 6. Duplicate verification via BOTH endpoints is strictly idempotent (still 1 receipt)
        dup1 = self.client.post(f'/admin/corporate/{enq.enquiry_id}/verify-payment', data={
            'payment_reference': 'GTB-DUP-999',
            'received_amount': '410000.00'
        })
        dup2 = self.client.post(f'/admin/payments/{v_pay.payment_id}/verify', data={
            'payment_reference': 'GTB-DUP-888',
            'received_amount': '410000.00'
        })
        self.assertEqual(dup1.status_code, 302)
        self.assertEqual(dup2.status_code, 302)
        self.assertEqual(Receipt.query.count(), 1)
        self.assertEqual(Payment.query.get(pay.payment_id).transaction_ref, 'GTB-NIP-20260410-8899')

        # 7. Check-in and check-out succeed AFTER verification and NEVER trigger agent commissions
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_in'})
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'checked_in')
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_out'})
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'checked_out')
        self.assertEqual(Commission.query.filter_by(booking_id=booking.booking_id).count(), 0)
        self.assertEqual(AgentCommission.query.filter_by(booking_id=booking.booking_id).count(), 0)

    # =========================================================================
    # 19-20. SAFE CANCELLATION & MANAGEMENT-BLOCKED DATES PRESERVED
    # =========================================================================

    def test_06_safe_unpaid_cancellation_releases_only_own_booked_dates_and_preserves_blocked_dates(self):
        enq = self._create_enquiry(day_offset=65, nights=3)
        self._login(self.admin_a)

        # Add a management-blocked date adjacent to the stay on the same apartment
        mgmt_blocked_date = enq.check_out
        db.session.add(Availability(
            apartment_id=self.apt_3br_1.apartment_id,
            date=mgmt_blocked_date,
            status='blocked'
        ))
        db.session.commit()

        # Create corporate booking (Confirmed + PENDING_PAYMENT)
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_3br_1.apartment_id,
            'gross_amount': '300000.00',
            'discount': '0.00'
        })
        booking = Booking.query.filter_by(source='corporate').first()
        self.assertEqual(
            Availability.query.filter_by(apartment_id=self.apt_3br_1.apartment_id, status='booked').count(),
            3
        )

        # Cancel unpaid corporate booking safely
        c_resp = self.client.post(f'/admin/corporate/{enq.enquiry_id}/cancel-booking', data={
            'remarks': 'Client did not transfer within agreed window'
        })
        self.assertEqual(c_resp.status_code, 302)

        c_book = Booking.query.get(booking.booking_id)
        c_enq = CorporateEnquiry.query.get(enq.enquiry_id)
        c_pay = Payment.query.filter_by(booking_id=booking.booking_id).first()
        self.assertEqual(c_book.status, 'cancelled')
        self.assertEqual(c_book.payment_status, 'CANCELLED')
        self.assertEqual(c_enq.status, 'cancelled')
        self.assertEqual(c_enq.payment_status, 'CANCELLED')
        self.assertEqual(c_pay.status, 'cancelled')
        self.assertEqual(c_pay.verification_status, 'cancelled')

        # All 3 'booked' dates released, while management 'blocked' date is strictly preserved
        self.assertEqual(
            Availability.query.filter_by(apartment_id=self.apt_3br_1.apartment_id, status='booked').count(),
            0
        )
        self.assertEqual(
            Availability.query.filter_by(
                apartment_id=self.apt_3br_1.apartment_id,
                date=mgmt_blocked_date,
                status='blocked'
            ).count(),
            1
        )

        # Released dates are now bookable again by an individual customer
        new_b, msg = self.booking_service.create_booking(
            apartment_id=self.apt_3br_1.apartment_id,
            check_in_date=enq.check_in,
            check_out_date=enq.check_out,
            guest_name='New Website Guest',
            guest_email='newguest@example.com',
            guest_phone='08077771111'
        )
        self.assertIsNotNone(new_b, msg)

    # =========================================================================
    # 21-22. REPORTING & REVENUE INTEGRITY + RBAC + CSV FORMULA NEUTRALIZATION
    # =========================================================================

    def test_07_unpaid_corporate_booking_excluded_from_revenue_and_caution_liability_and_rbac_csv(self):
        # Create enquiry with formula-injection payload assigned to admin_a
        enq = self._create_enquiry(day_offset=80, nights=2, company='=HYPERLINK("http://evil")', assigned_to=self.admin_a.user_id)

        # RBAC: admin_b MUST NOT be able to convert or verify admin_a's assigned enquiry
        self._login(self.admin_b)
        r_forbid = self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_2br_1.apartment_id,
            'gross_amount': '220000.00'
        })
        self.assertEqual(r_forbid.status_code, 302)
        self.assertEqual(Booking.query.count(), 0)

        # admin_a creates confirmed unpaid corporate booking (Net 220,000 + Caution 50,000 = 270,000)
        self._login(self.admin_a)
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_2br_1.apartment_id,
            'gross_amount': '220000.00',
            'discount': '0.00'
        })

        # Check Corporate dashboard: Verified Room Revenue = 0.00, Pending Bank Transfers = 270,000.00
        corp_html = self.client.get('/admin/corporate').get_data(as_text=True)
        self.assertIn('₦0.00', corp_html)
        self.assertIn('₦270,000.00', corp_html)

        # Check SuperAdmin dashboard: total_revenue = 0.00 and caution_fee_liability = 0.00 while unpaid
        self._login(self.superadmin)
        sa_resp = self.client.get('/superadmin/dashboard')
        self.assertEqual(sa_resp.status_code, 200)
        self.assertEqual(
            sum(float(p.amount) for p in Payment.query.filter_by(status='verified', verification_status='verified').all()),
            0.0
        )

        # Verify CSV export neutralizes formula injection
        csv_resp = self.client.get('/admin/corporate/export')
        self.assertEqual(csv_resp.status_code, 200)
        rows = list(csv.DictReader(io.StringIO(csv_resp.get_data(as_text=True))))
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]['Company Name'].startswith("'=HYPERLINK"))

        # Verify bank transfer -> now revenue counts accommodation (220,000) on corporate portal & 270,000 in verified Payment
        self._login(self.admin_a)
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/verify-payment', data={
            'payment_reference': 'ACCESS-BANK-778899',
            'received_amount': '270000.00'
        })
        corp_html_after = self.client.get('/admin/corporate').get_data(as_text=True)
        self.assertIn('₦220,000.00', corp_html_after)

    # =========================================================================
    # 23-24. ORDINARY INDIVIDUAL BOOKING & PAYSTACK REGRESSION PRESERVED
    # =========================================================================

    def test_08_ordinary_individual_booking_referral_and_paystack_remain_intact(self):
        today = datetime.utcnow().date()
        cin = today + timedelta(days=95)
        cout = today + timedelta(days=97)

        b, msg = self.booking_service.create_booking(
            apartment_id=self.apt_2br_1.apartment_id,
            check_in_date=cin,
            check_out_date=cout,
            guest_name='Individual Guest',
            guest_email='indiv@example.com',
            guest_phone='08088881234',
            referral_code='AGTCORP01'
        )
        self.assertIsNotNone(b, msg)
        self.assertEqual(b.source, 'agent')
        self.assertEqual(b.agent_id, self.agent.agent_id)
        # 2 nights * 100,000 = 200,000; 3% referral discount = 6,000; net = 194,000; caution = 50,000; total = 244,000
        self.assertAlmostEqual(float(b.discount_amount), 6000.00, places=2)
        self.assertAlmostEqual(float(b.final_amount), 194000.00, places=2)
        self.assertAlmostEqual(float(b.caution_fee), 50000.00, places=2)
        self.assertAlmostEqual(float(b.total_amount), 244000.00, places=2)

        # Ordinary individual booking can still initialize Paystack checkout cleanly
        with patch('app.services.requests.post') as mock_post:
            mock_resp = unittest.mock.MagicMock()
            mock_resp.status_code = 200
            mock_resp.json.return_value = {
                'status': True,
                'message': 'Authorization URL created',
                'data': {'authorization_url': 'https://checkout.paystack.com/test_indiv'}
            }
            mock_post.return_value = mock_resp
            res, init_msg = self.payment_service.initialize_paystack_payment(b.booking_ref)
            self.assertTrue(res and res.get('success'), init_msg)

    def test_09_quotation_zoho_email_sanitized_warning_on_verify_and_paystack_verify_guard(self):
        enq = self._create_enquiry(day_offset=110, nights=3, assigned_to=self.admin_a.user_id)
        self._login(self.admin_a)

        # 1. Zero-caution waiver attempt on quotation MUST be rejected
        r_bad_q = self.client.post(f'/admin/corporate/{enq.enquiry_id}/quote', data={
            'amount': '350000.00',
            'discount': '50000.00',
            'caution_fee': '0'
        })
        self.assertEqual(r_bad_q.status_code, 302)
        self.assertEqual(CorporateQuote.query.count(), 0)

        # 2. Valid quotation sends email with itemized Gross, Discount, Net, Mandatory Caution Fee, Total Payable
        with patch.object(EmailService, 'send_email', return_value=(True, 'sent')) as mock_q_mail:
            r_ok_q = self.client.post(f'/admin/corporate/{enq.enquiry_id}/quote', data={
                'amount': '350000.00',
                'discount': '50000.00',
                'room_type': '3-Bedroom Executive Suite',
                'valid_days': '7',
                'terms': 'Bank transfer prior to check-in',
                'priority_notes': 'Airport pickup included',
                'send_email': '1'
            })
            self.assertEqual(r_ok_q.status_code, 302)
            mock_q_mail.assert_called_once()
            q_html = mock_q_mail.call_args.kwargs.get('html_body', '')
            self.assertIn('350,000.00', q_html)
            self.assertIn('50,000.00', q_html)
            self.assertIn('300,000.00', q_html)

        quote = CorporateQuote.query.filter_by(enquiry_id=enq.enquiry_id).first()
        self.assertIsNotNone(quote)
        self.assertEqual(quote.status, 'sent')
        self.assertEqual(CorporateEnquiry.query.get(enq.enquiry_id).status, 'quotation_sent')

        # 3. Convert using latest quote (Net 300,000 + Caution 50,000 = 350,000)
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_3br_1.apartment_id
        })
        booking = Booking.query.filter_by(source='corporate').first()
        pay = Payment.query.filter_by(booking_id=booking.booking_id).first()
        self.assertAlmostEqual(float(booking.total_price), 350000.00, places=2)
        self.assertAlmostEqual(float(booking.discount_amount), 50000.00, places=2)
        self.assertAlmostEqual(float(booking.final_amount), 300000.00, places=2)
        self.assertAlmostEqual(float(booking.caution_fee), 50000.00, places=2)
        self.assertAlmostEqual(float(booking.total_amount), 350000.00, places=2)

        # 4. Defense-in-depth: verify_paystack_payment_detailed rejects corporate payments even if queried directly
        pay.transaction_ref = 'SYNTH-PROBE-REF'
        db.session.commit()
        ps_ver = self.payment_service.verify_paystack_payment_detailed('SYNTH-PROBE-REF')
        self.assertFalse(ps_ver['success'])
        self.assertIn('corporate', ps_ver['message'].lower())
        pay.transaction_ref = None
        db.session.commit()

        # 5. Post-commit confirmation email failure during verification logs sanitized warning
        # without leaking MAIL_PASSWORD and without rolling back verified payment or receipt
        secret_pw = self.app.config['MAIL_PASSWORD']
        with patch.object(
            EmailService,
            'send_booking_confirmation_email',
            side_effect=RuntimeError(f"Corporate SMTP failure leaking {secret_pw}")
        ):
            with self.assertLogs(self.app.logger, level='WARNING') as corp_logs:
                r_ver = self.client.post(f'/admin/corporate/{enq.enquiry_id}/verify-payment', data={
                    'payment_reference': 'ZENITH-NIP-20261125-01',
                    'received_amount': '350000.00'
                })
        self.assertEqual(r_ver.status_code, 302)
        self.assertEqual(Payment.query.get(pay.payment_id).status, 'verified')
        self.assertEqual(Receipt.query.count(), 1)
        joined_logs = '\n'.join(corp_logs.output)
        self.assertIn('Post-commit corporate confirmation email error', joined_logs)
        self.assertNotIn(secret_pw, joined_logs)

        # 6. Check in corporate booking, then confirm generic status endpoint blocks cancelling a checked-in corporate booking
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_in'})
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'checked_in')
        self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'cancelled'})
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'checked_in')

    # =========================================================================
    # 25. REMEDIATION & AUDIT-LOG INTEGRITY TESTS (STATUS, QUOTE, ASSIGN,
    #     RECEIVED_AMOUNT, UNIFIED CANCELLATION, SUPERADMIN PORTAL & EXPORTS)
    # =========================================================================

    def test_10_corporate_status_transitions_rbac_bypass_blocking_and_durable_audit(self):
        enq = self._create_enquiry(day_offset=125, nights=3, assigned_to=self.admin_a.user_id)

        # 1. Authorised status transition: new -> under_review writes both CorporateAuditLog and AuditLog
        self._login(self.admin_a)
        r_ok = self.client.post(f'/admin/corporate/{enq.enquiry_id}/status', data={
            'status': 'under_review',
            'remarks': 'Initial corporate desk review'
        })
        self.assertEqual(r_ok.status_code, 302)
        self.assertEqual(CorporateEnquiry.query.get(enq.enquiry_id).status, 'under_review')
        al_ok = AuditLog.query.filter_by(module='CORPORATE', action='CORPORATE_STATUS_UNDER_REVIEW').first()
        self.assertIsNotNone(al_ok)
        self.assertEqual(al_ok.user_id, self.admin_a.user_id)
        self.assertIn("'new' -> 'under_review'", al_ok.description)
        self.assertIn(f"CORP-{enq.enquiry_id}", al_ok.description)

        # 2. Unauthorised Admin B status change rejected without mutating state + durable SECURITY AuditLog
        self._login(self.admin_b)
        r_deny = self.client.post(f'/admin/corporate/{enq.enquiry_id}/status', data={'status': 'rejected'})
        self.assertEqual(r_deny.status_code, 302)
        self.assertEqual(CorporateEnquiry.query.get(enq.enquiry_id).status, 'under_review')
        al_deny = AuditLog.query.filter_by(module='SECURITY', action='CORPORATE_STATUS_DENIED').first()
        self.assertIsNotNone(al_deny)
        self.assertEqual(al_deny.user_id, self.admin_b.user_id)

        # 3. Convert enquiry into a booking, then attempt direct-POST status downgrade back to 'new' -> BLOCKED + durable AuditLog
        self._login(self.admin_a)
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_3br_1.apartment_id,
            'gross_amount': '320000.00',
            'discount': '20000.00'
        })
        self.assertEqual(CorporateEnquiry.query.get(enq.enquiry_id).status, 'awaiting_payment')

        r_bypass = self.client.post(f'/admin/corporate/{enq.enquiry_id}/status', data={'status': 'new'})
        self.assertEqual(r_bypass.status_code, 302)
        self.assertEqual(CorporateEnquiry.query.get(enq.enquiry_id).status, 'awaiting_payment')
        al_rej = AuditLog.query.filter_by(module='CORPORATE', action='CORPORATE_STATUS_REJECTED').first()
        self.assertIsNotNone(al_rej)
        self.assertIn("'awaiting_payment' -> 'new'", al_rej.description)

    def test_11_corporate_quotation_before_after_audit_and_post_booking_rejection(self):
        enq = self._create_enquiry(day_offset=135, nights=3, assigned_to=self.admin_a.user_id)
        self._login(self.admin_a)

        # 1. First quotation: 0 -> 300,000 net (350,000 total)
        r1 = self.client.post(f'/admin/corporate/{enq.enquiry_id}/quote', data={
            'amount': '350000.00',
            'discount': '50000.00',
            'room_type': '3-Bedroom Suite',
            'valid_days': '7',
            'send_email': '0'
        })
        self.assertEqual(r1.status_code, 302)

        # 2. Revised quotation: 300,000 -> 280,000 net (350,000 -> 330,000 total) records before/after in AuditLog
        r2 = self.client.post(f'/admin/corporate/{enq.enquiry_id}/quote', data={
            'amount': '340000.00',
            'discount': '60000.00',
            'room_type': '3-Bedroom Suite',
            'valid_days': '10',
            'send_email': '0'
        })
        self.assertEqual(r2.status_code, 302)
        q_logs = AuditLog.query.filter_by(module='CORPORATE', action='PREPARE_CORPORATE_QUOTATION').order_by(AuditLog.log_id.asc()).all()
        self.assertEqual(len(q_logs), 2)
        self.assertIn('NGN 300,000.00 -> NGN 280,000.00', q_logs[1].description)
        self.assertIn('NGN 350,000.00 -> NGN 330,000.00', q_logs[1].description)

        # 3. Convert enquiry to booking, then direct POST to /quote MUST be rejected without overwriting amounts + durable AuditLog
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={'apartment_id': self.apt_3br_1.apartment_id})
        quote_count_before = CorporateQuote.query.count()

        r_after_book = self.client.post(f'/admin/corporate/{enq.enquiry_id}/quote', data={
            'amount': '999000.00',
            'discount': '0.00',
            'send_email': '0'
        })
        self.assertEqual(r_after_book.status_code, 302)
        self.assertEqual(CorporateQuote.query.count(), quote_count_before)
        self.assertAlmostEqual(float(CorporateEnquiry.query.get(enq.enquiry_id).quoted_amount), 280000.00, places=2)
        q_rej = AuditLog.query.filter_by(module='CORPORATE', action='CORPORATE_QUOTE_REJECTED').first()
        self.assertIsNotNone(q_rej)
        self.assertIn(f"CORP-{enq.enquiry_id}", q_rej.description)

    def test_12_corporate_assignment_role_validation_audit_metadata_and_atomic_rollback(self):
        enq = self._create_enquiry(day_offset=145, nights=2, assigned_to=None)
        self._login(self.admin_a)

        # 1. Attempting to assign to a Customer (non-admin) MUST be rejected + durable AuditLog
        r_non_admin = self.client.post(f'/admin/corporate/{enq.enquiry_id}/assign', data={
            'admin_id': str(self.customer_user.user_id)
        })
        self.assertEqual(r_non_admin.status_code, 302)
        self.assertIsNone(CorporateEnquiry.query.get(enq.enquiry_id).assigned_to)
        al_bad_assign = AuditLog.query.filter_by(module='CORPORATE', action='CORPORATE_ASSIGN_REJECTED').first()
        self.assertIsNotNone(al_bad_assign)

        # 2. Failed DB commit during valid assignment rolls back atomically (no partial commit)
        orig_add = db.session.add
        def boom_on_audit(obj):
            if isinstance(obj, AuditLog):
                raise RuntimeError("Simulated DB error during assignment audit")
            return orig_add(obj)
        with patch.object(db.session, 'add', side_effect=boom_on_audit):
            r_err = self.client.post(f'/admin/corporate/{enq.enquiry_id}/assign', data={
                'admin_id': str(self.admin_a.user_id)
            })
        self.assertEqual(r_err.status_code, 302)
        self.assertIsNone(CorporateEnquiry.query.get(enq.enquiry_id).assigned_to)
        self.assertEqual(CorporateEnquiry.query.get(enq.enquiry_id).status, 'new')
        self.assertEqual(CorporateAuditLog.query.filter_by(enquiry_id=enq.enquiry_id, action='ASSIGN_ADMIN').count(), 0)

        # 3. Valid assignment to active Admin succeeds and records before/after assignee in AuditLog + CorporateAuditLog
        r_ok = self.client.post(f'/admin/corporate/{enq.enquiry_id}/assign', data={
            'admin_id': str(self.admin_a.user_id)
        })
        self.assertEqual(r_ok.status_code, 302)
        refreshed = CorporateEnquiry.query.get(enq.enquiry_id)
        self.assertEqual(refreshed.assigned_to, self.admin_a.user_id)
        self.assertEqual(refreshed.status, 'under_review')
        al_assign = AuditLog.query.filter_by(module='CORPORATE', action='ASSIGN_CORPORATE_ADMIN').first()
        self.assertIsNotNone(al_assign)
        self.assertIn("'Unassigned'", al_assign.description)
        self.assertIn("'Admin One'", al_assign.description)

    def test_13_payment_verification_requires_received_amount_and_durably_audits_rejections(self):
        enq = self._create_enquiry(day_offset=155, nights=2, assigned_to=self.admin_a.user_id)
        self._login(self.admin_a)
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_2br_1.apartment_id,
            'gross_amount': '200000.00',
            'discount': '0.00'
        })
        booking = Booking.query.filter_by(source='corporate').first()
        pay = Payment.query.filter_by(booking_id=booking.booking_id).first()

        # 1. Omitting received_amount MUST be rejected (even with valid bank ref) & record durable AuditLog
        r_omit = self.client.post(f'/admin/corporate/{enq.enquiry_id}/verify-payment', data={
            'payment_reference': 'GTB-OMIT-AMT-01'
        })
        self.assertEqual(r_omit.status_code, 302)
        self.assertEqual(Payment.query.get(pay.payment_id).status, 'pending')
        self.assertEqual(Receipt.query.count(), 0)
        al_rej = AuditLog.query.filter_by(module='CORPORATE', action='VERIFY_CORPORATE_PAYMENT_REJECTED').first()
        self.assertIsNotNone(al_rej)
        self.assertEqual(al_rej.user_id, self.admin_a.user_id)
        self.assertIn('explicitly entered', al_rej.description)

        # 2. Providing exact received_amount (200,000 + 50,000 = 250,000) succeeds & audits received_amount
        with patch.object(EmailService, 'send_email', return_value=(True, 'sent')):
            r_ok = self.client.post(f'/admin/corporate/{enq.enquiry_id}/verify-payment', data={
                'payment_reference': 'GTB-VALID-AMT-01',
                'received_amount': '250000.00'
            })
        self.assertEqual(r_ok.status_code, 302)
        self.assertEqual(Payment.query.get(pay.payment_id).status, 'verified')
        al_ok = AuditLog.query.filter_by(module='CORPORATE', action='VERIFY_CORPORATE_PAYMENT').first()
        self.assertIsNotNone(al_ok)
        self.assertIn('received_amount=NGN 250,000.00', al_ok.description)
        self.assertIn('GTB-VALID-AMT-01', al_ok.description)

    def test_14_unified_cancellation_audit_superadmin_portal_visibility_and_export_auditing(self):
        # Create enquiry with formula-injection company name
        enq = self._create_enquiry(day_offset=165, nights=2, company=' =CMD("calc")', assigned_to=self.admin_a.user_id)
        self._login(self.admin_a)
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_2br_1.apartment_id,
            'gross_amount': '180000.00',
            'discount': '0.00'
        })
        booking = Booking.query.filter_by(source='corporate').first()

        # 1. Cancel corporate booking via Bookings Portal (/admin/bookings/<id>/status) -> unified AuditLog + CorporateAuditLog
        r_can = self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'cancelled'})
        self.assertEqual(r_can.status_code, 302)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'cancelled')
        self.assertEqual(CorporateEnquiry.query.get(enq.enquiry_id).status, 'cancelled')
        al_can = AuditLog.query.filter_by(module='CORPORATE', action='CANCEL_CORPORATE_BOOKING').first()
        self.assertIsNotNone(al_can)
        self.assertIn(booking.booking_ref, al_can.description)
        self.assertIn('released_dates=2', al_can.description)
        self.assertIn('Reason:', al_can.description)

        # 2. Rejected exports: Customer denied /admin/corporate/export & /admin/bookings/export; Admin denied /admin/reports/export
        self._login(self.customer_user)
        r_cust_exp = self.client.get('/admin/corporate/export')
        self.assertEqual(r_cust_exp.status_code, 302)
        self.assertIsNotNone(AuditLog.query.filter_by(module='SECURITY', action='CORPORATE_EXPORT_REJECTED').first())

        r_cust_bk_exp = self.client.get('/admin/bookings/export')
        self.assertEqual(r_cust_bk_exp.status_code, 302)
        self.assertIsNotNone(AuditLog.query.filter_by(module='SECURITY', action='BOOKINGS_EXPORT_REJECTED').first())

        self._login(self.admin_a)
        r_adm_sa_exp = self.client.get('/admin/reports/export?type=revenue')
        self.assertEqual(r_adm_sa_exp.status_code, 302)
        self.assertIsNotNone(AuditLog.query.filter_by(module='SECURITY', action='SUPERADMIN_REPORT_EXPORT_REJECTED').first())

        # Cross-admin corporate export rejected & audited
        r_cross_exp = self.client.get(f'/admin/corporate/export?assigned_to={self.admin_b.user_id}')
        self.assertEqual(r_cross_exp.status_code, 302)

        # 3. Successful Bookings CSV export: audited, uses 'Payment Reference' header, neutralizes formula payload
        bk_csv_resp = self.client.get('/admin/bookings/export')
        self.assertEqual(bk_csv_resp.status_code, 200)
        bk_reader = csv.DictReader(io.StringIO(bk_csv_resp.get_data(as_text=True)))
        self.assertIn('Payment Reference', bk_reader.fieldnames)
        self.assertNotIn('Paystack Reference', bk_reader.fieldnames)
        bk_rows = list(bk_reader)
        self.assertTrue(bk_rows[0]['Customer Name'].startswith("' =CMD"))
        self.assertIsNotNone(AuditLog.query.filter_by(module='BOOKINGS', action='EXPORT_BOOKINGS_CSV').first())

        # 4. Successful Corporate CSV export audited
        corp_csv_resp = self.client.get('/admin/corporate/export')
        self.assertEqual(corp_csv_resp.status_code, 200)
        self.assertIsNotNone(AuditLog.query.filter_by(module='CORPORATE', action='EXPORT_CORPORATE_CSV').first())

        # 5. SuperAdmin portal visibility: CORPORATE & SECURITY events searchable & filterable; CSV exports sanitized & audited
        self._login(self.superadmin)
        sa_audit_resp = self.client.get('/superadmin/audit_logs?module=CORPORATE')
        self.assertEqual(sa_audit_resp.status_code, 200)
        sa_audit_html = sa_audit_resp.get_data(as_text=True)
        self.assertIn('CANCEL_CORPORATE_BOOKING', sa_audit_html)
        self.assertIn('EXPORT_CORPORATE_CSV', sa_audit_html)

        sa_sec_resp = self.client.get('/superadmin/audit_logs?module=SECURITY')
        self.assertEqual(sa_sec_resp.status_code, 200)
        sa_sec_html = sa_sec_resp.get_data(as_text=True)
        self.assertIn('CORPORATE_EXPORT_REJECTED', sa_sec_html)

        # SuperAdmin revenue CSV includes Net Accommodation & Refundable Caution Fee columns and is audited
        rev_csv_resp = self.client.get('/admin/reports/export?type=revenue')
        self.assertEqual(rev_csv_resp.status_code, 200)
        rev_reader = csv.DictReader(io.StringIO(rev_csv_resp.get_data(as_text=True)))
        self.assertIn('Net Accommodation (NGN)', rev_reader.fieldnames)
        self.assertIn('Refundable Caution Fee (NGN)', rev_reader.fieldnames)
        self.assertIsNotNone(AuditLog.query.filter_by(module='SUPERADMIN', action='EXPORT_FINANCIAL_REPORT').first())

        # SuperAdmin audit-log CSV export neutralizes formula payloads and is audited
        AuditLog_formula = AuditLog(
            user_id=self.superadmin.user_id,
            action='FORMULA_TEST',
            activity_type='TEST',
            module='CORPORATE',
            description='=HYPERLINK("http://bad")',
            ip_address='127.0.0.1'
        )
        db.session.add(AuditLog_formula)
        db.session.commit()

        al_csv_resp = self.client.get('/superadmin/audit_logs/export')
        self.assertEqual(al_csv_resp.status_code, 200)
        al_rows = list(csv.DictReader(io.StringIO(al_csv_resp.get_data(as_text=True))))
        formula_row = next(r for r in al_rows if r['Action'] == 'FORMULA_TEST')
        self.assertTrue(formula_row['Description'].startswith("'=HYPERLINK"))
        self.assertIsNotNone(AuditLog.query.filter_by(module='SECURITY', action='EXPORT_AUDIT_LOGS_CSV').first())

    # =========================================================================
    # 26. FINAL AUDIT INTEGRITY CORRECTIONS REGRESSION TESTS
    #     (HISTORICAL AUDIT VISIBILITY, DURABLE AUDIT FAILURE HANDLING,
    #      ROLLBACK SAFETY, CSV SECURITY MATRIX, CAUTION-FEE EXPORT TRUTHFULNESS)
    # =========================================================================

    def test_15_historical_corporate_audit_visibility_deduplication_search_pagination_and_export(self):
        enq = self._create_enquiry(day_offset=175, nights=2, company='Legacy Audit Holdings', assigned_to=None)

        # 1. Seed 2 historical CorporateAuditLog rows directly with NO paired AuditLog rows
        old_ts_1 = datetime.utcnow() - timedelta(days=10)
        old_ts_2 = datetime.utcnow() - timedelta(days=9)
        hist_1 = CorporateAuditLog(
            enquiry_id=enq.enquiry_id,
            action='LEGACY_MANUAL_REVIEW',
            old_status='new',
            new_status='under_review',
            performed_by=self.admin_a.user_id,
            ip_address='10.0.0.5',
            remarks='Historical pre-remediation corporate audit entry alpha',
            created_at=old_ts_1
        )
        hist_2 = CorporateAuditLog(
            enquiry_id=enq.enquiry_id,
            action='STATUS_CHANGE_UNDER_REVIEW',
            old_status='new',
            new_status='under_review',
            performed_by=self.admin_a.user_id,
            ip_address='10.0.0.6',
            remarks='Historical pre-remediation status change beta',
            created_at=old_ts_2
        )
        db.session.add_all([hist_1, hist_2])
        db.session.commit()
        hist_1_id = hist_1.log_id
        hist_2_id = hist_2.log_id

        # 2. Perform live modern paired corporate actions (each writes BOTH CorporateAuditLog and AuditLog)
        self._login(self.admin_a)
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/assign', data={'admin_id': str(self.admin_a.user_id)})
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/quote', data={
            'amount': '220000.00',
            'discount': '20000.00',
            'room_type': '2-Bedroom Suite',
            'valid_days': '7',
            'send_email': '0'
        })
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={'apartment_id': self.apt_2br_1.apartment_id})
        with patch.object(EmailService, 'send_email', return_value=(True, 'sent')):
            self.client.post(f'/admin/corporate/{enq.enquiry_id}/verify-payment', data={
                'payment_reference': 'FBN-HIST-TEST-01',
                'received_amount': '250000.00'
            })

        # Sanity check: CorporateAuditLog has 2 historical + 4 modern paired = 6 rows; AuditLog has 4 paired rows
        orig_corp_count = CorporateAuditLog.query.count()
        orig_audit_count = AuditLog.query.count()
        self.assertEqual(orig_corp_count, 6)
        self.assertEqual(orig_audit_count, 4)

        # 3. SuperAdmin portal shows BOTH historical CorporateAuditLog rows AND 4 modern paired events with ZERO duplication
        self._login(self.superadmin)
        resp_all = self.client.get('/superadmin/audit_logs?module=CORPORATE&per_page=50')
        self.assertEqual(resp_all.status_code, 200)
        html_all = resp_all.get_data(as_text=True)
        self.assertIn(f'LOG-CORP-{hist_1_id}', html_all)
        self.assertIn(f'LOG-CORP-{hist_2_id}', html_all)
        self.assertIn('LEGACY_MANUAL_REVIEW', html_all)
        self.assertIn('Historical pre-remediation corporate audit entry alpha', html_all)
        # Modern paired actions must NOT appear twice under their legacy CorporateAuditLog action names
        self.assertIn('ASSIGN_CORPORATE_ADMIN', html_all)
        self.assertNotIn('>ASSIGN_ADMIN<', html_all)
        self.assertIn('PREPARE_CORPORATE_QUOTATION', html_all)
        self.assertNotIn('>PREPARE_QUOTATION<', html_all)
        self.assertEqual(html_all.count('CREATE_CORPORATE_BOOKING'), 1)
        self.assertEqual(html_all.count('VERIFY_CORPORATE_PAYMENT'), 1)

        # 4. Search & Pagination continue working across unified view
        resp_search = self.client.get('/superadmin/audit_logs?search=LEGACY_MANUAL_REVIEW')
        self.assertEqual(resp_search.status_code, 200)
        search_html = resp_search.get_data(as_text=True)
        self.assertIn(f'LOG-CORP-{hist_1_id}', search_html)
        self.assertNotIn(f'LOG-CORP-{hist_2_id}', search_html)

        resp_p1 = self.client.get('/superadmin/audit_logs?module=CORPORATE&page=1&per_page=2')
        resp_p3 = self.client.get('/superadmin/audit_logs?module=CORPORATE&page=3&per_page=2')
        self.assertEqual(resp_p1.status_code, 200)
        self.assertEqual(resp_p3.status_code, 200)
        p1_html = resp_p1.get_data(as_text=True)
        p3_html = resp_p3.get_data(as_text=True)
        self.assertIn('Page 1 of 3', p1_html)
        self.assertIn('Page 3 of 3', p3_html)
        # Oldest 2 historical records appear on page 3, not page 1
        self.assertNotIn(f'LOG-CORP-{hist_1_id}', p1_html)
        self.assertIn(f'LOG-CORP-{hist_1_id}', p3_html)
        self.assertIn(f'LOG-CORP-{hist_2_id}', p3_html)

        # 5. Unified CSV export includes historical rows and does NOT duplicate paired modern events
        csv_resp = self.client.get('/superadmin/audit_logs/export')
        self.assertEqual(csv_resp.status_code, 200)
        csv_rows = list(csv.DictReader(io.StringIO(csv_resp.get_data(as_text=True))))
        # Exactly 6 unique corporate events (4 modern AuditLog + 2 historical CorporateAuditLog)
        self.assertEqual(len(csv_rows), 6)
        log_ids = {r['Log ID'] for r in csv_rows}
        self.assertIn(f'CORP-{hist_1_id}', log_ids)
        self.assertIn(f'CORP-{hist_2_id}', log_ids)
        actions = [r['Action'] for r in csv_rows]
        self.assertEqual(actions.count('CREATE_CORPORATE_BOOKING'), 1)
        self.assertEqual(actions.count('VERIFY_CORPORATE_PAYMENT'), 1)
        self.assertEqual(actions.count('ASSIGN_CORPORATE_ADMIN'), 1)
        self.assertNotIn('ASSIGN_ADMIN', actions)

        # 6. Neither audit table was deleted, rewritten, or backfilled by reading/exporting
        self.assertEqual(CorporateAuditLog.query.count(), orig_corp_count)
        self.assertEqual(AuditLog.query.count(), orig_audit_count + 1)  # +1 for EXPORT_AUDIT_LOGS_CSV only

    def test_16_durable_audit_persistence_failure_blocks_exports_and_preserves_rejections(self):
        from sqlalchemy.orm import Session as OrmSession
        from app.services import AuditService

        enq = self._create_enquiry(day_offset=185, nights=2, company='FailClosed Corp', assigned_to=self.admin_a.user_id)
        self._login(self.admin_a)
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_2br_1.apartment_id,
            'gross_amount': '200000.00',
            'discount': '0.00'
        })
        booking = Booking.query.filter_by(source='corporate').first()
        pay = Payment.query.filter_by(booking_id=booking.booking_id).first()

        # 1. Real Session.commit failure inside record_durable_audit_event MUST return False & block CSV exports (503)
        with patch.object(OrmSession, 'commit', side_effect=RuntimeError('Simulated audit DB outage')):
            with self.assertLogs(self.app.logger, level='ERROR') as err_logs:
                r_corp_exp = self.client.get('/admin/corporate/export')
                r_bk_exp = self.client.get('/admin/bookings/export')
        self.assertEqual(r_corp_exp.status_code, 503)
        self.assertNotIn('text/csv', r_corp_exp.content_type)
        self.assertNotIn('FailClosed Corp', r_corp_exp.get_data(as_text=True))
        self.assertEqual(r_bk_exp.status_code, 503)
        self.assertNotIn('text/csv', r_bk_exp.content_type)
        self.assertNotIn(booking.booking_ref, r_bk_exp.get_data(as_text=True))
        joined_err = '\n'.join(err_logs.output)
        self.assertIn('Blocking export', joined_err)
        self.assertIn('Durable audit persistence failed', joined_err)

        # 2. SuperAdmin exports ALSO fail closed (503, no CSV) when durable audit returns False
        self._login(self.superadmin)
        with patch.object(AuditService, 'record_durable_audit_event', return_value=False):
            with self.assertLogs(self.app.logger, level='ERROR') as sa_err_logs:
                r_rep_exp = self.client.get('/admin/reports/export?type=revenue')
                r_al_exp = self.client.get('/superadmin/audit_logs/export')
        self.assertEqual(r_rep_exp.status_code, 503)
        self.assertNotIn('text/csv', r_rep_exp.content_type)
        self.assertNotIn(booking.booking_ref, r_rep_exp.get_data(as_text=True))
        self.assertEqual(r_al_exp.status_code, 503)
        self.assertNotIn('text/csv', r_al_exp.content_type)
        self.assertIn('Blocking export', '\n'.join(sa_err_logs.output))

        # 3. Security-sensitive rejections MUST REMAIN REJECTED even when durable audit persistence fails
        # (a) Unauthorised Admin B status update remains rejected with zero mutation
        self._login(self.admin_b)
        with patch.object(AuditService, 'record_durable_audit_event', return_value=False):
            with self.assertLogs(self.app.logger, level='WARNING') as warn_logs_a:
                r_unauth_st = self.client.post(f'/admin/corporate/{enq.enquiry_id}/status', data={'status': 'rejected'})
        self.assertEqual(r_unauth_st.status_code, 302)
        self.assertEqual(CorporateEnquiry.query.get(enq.enquiry_id).status, 'awaiting_payment')
        self.assertIn('without persisted durable audit record', '\n'.join(warn_logs_a.output))

        # (b) Payment verification omitting received_amount remains rejected with zero mutation
        self._login(self.admin_a)
        with patch.object(AuditService, 'record_durable_audit_event', return_value=False):
            with self.assertLogs(self.app.logger, level='WARNING') as warn_logs_b:
                r_bad_pay = self.client.post(f'/admin/corporate/{enq.enquiry_id}/verify-payment', data={
                    'payment_reference': 'GTB-FAIL-AUDIT-01'
                })
        self.assertEqual(r_bad_pay.status_code, 302)
        self.assertEqual(Payment.query.get(pay.payment_id).status, 'pending')
        self.assertEqual(Receipt.query.count(), 0)
        self.assertIn('VERIFY_CORPORATE_PAYMENT_REJECTED', '\n'.join(warn_logs_b.output))

        # (c) Unpaid corporate check-in remains rejected with zero mutation
        with patch.object(AuditService, 'record_durable_audit_event', return_value=False):
            with self.assertLogs(self.app.logger, level='WARNING') as warn_logs_c:
                r_bad_ci = self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_in'})
        self.assertEqual(r_bad_ci.status_code, 302)
        self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')
        self.assertIn('CORPORATE_CHECKIN_REJECTED', '\n'.join(warn_logs_c.output))

        # (d) Customer export attempt remains rejected even if audit persistence fails
        self._login(self.customer_user)
        with patch.object(AuditService, 'record_durable_audit_event', return_value=False):
            with self.assertLogs(self.app.logger, level='WARNING') as warn_logs_d:
                r_cust = self.client.get('/admin/corporate/export')
        self.assertEqual(r_cust.status_code, 302)
        self.assertNotIn('FailClosed Corp', r_cust.get_data(as_text=True))
        self.assertIn('CORPORATE_EXPORT_REJECTED', '\n'.join(warn_logs_d.output))

    def test_17_rollback_safety_no_lazy_orm_reads_after_rollback_on_rejection_paths(self):
        from sqlalchemy import event

        enq = self._create_enquiry(day_offset=195, nights=2, company='Rollback Safe Ltd', assigned_to=self.admin_a.user_id)
        self._login(self.admin_a)
        self.client.post(f'/admin/corporate/{enq.enquiry_id}/convert', data={
            'apartment_id': self.apt_2br_1.apartment_id,
            'gross_amount': '190000.00',
            'discount': '0.00'
        })
        booking = Booking.query.filter_by(source='corporate').first()

        # Track SQL statements & rollbacks during unpaid corporate check-in rejection
        events_log = []

        def on_exec(conn, cursor, statement, parameters, context, executemany):
            events_log.append(('SQL', statement.strip()))

        def on_rollback(conn):
            events_log.append(('ROLLBACK', 'ROLLBACK'))

        event.listen(db.engine, 'before_cursor_execute', on_exec)
        event.listen(db.engine, 'rollback', on_rollback)
        try:
            r_ci = self.client.post(f'/admin/bookings/{booking.booking_id}/status', data={'status': 'checked_in'})
            ci_events = list(events_log)
            self.assertEqual(r_ci.status_code, 302)
            self.assertEqual(Booking.query.get(booking.booking_id).status, 'confirmed')

            # Find the rejection ROLLBACK index (last rollback inside the POST)
            rb_indices = [i for i, (kind, _) in enumerate(ci_events) if kind == 'ROLLBACK']
            self.assertTrue(len(rb_indices) >= 1)
            last_rb = rb_indices[-1]
            post_rb_booking_selects = [
                stmt for kind, stmt in ci_events[last_rb + 1:]
                if kind == 'SQL' and stmt.upper().startswith('SELECT') and 'FROM bookings' in stmt
            ]
            self.assertEqual(
                post_rb_booking_selects,
                [],
                f"Unexpected lazy SELECT on bookings after rollback: {post_rb_booking_selects}"
            )

            # Cancel booking, then test converting a cancelled enquiry has zero lazy SELECT after rollback
            enq_can = self._create_enquiry(day_offset=205, nights=2, company='Cancelled Enq Corp', assigned_to=self.admin_a.user_id)
            enq_can.status = 'cancelled'
            db.session.commit()

            events_log.clear()
            r_conv = self.client.post(f'/admin/corporate/{enq_can.enquiry_id}/convert', data={
                'apartment_id': self.apt_2br_1.apartment_id,
                'gross_amount': '190000.00',
                'discount': '0.00'
            })
            conv_events = list(events_log)
            self.assertEqual(r_conv.status_code, 302)
            self.assertIsNone(CorporateEnquiry.query.get(enq_can.enquiry_id).booking_id)
            rb_indices_2 = [i for i, (kind, _) in enumerate(conv_events) if kind == 'ROLLBACK']
            self.assertTrue(len(rb_indices_2) >= 1)
            post_rb_enq_selects = [
                stmt for kind, stmt in conv_events[rb_indices_2[-1] + 1:]
                if kind == 'SQL' and stmt.upper().startswith('SELECT') and 'FROM corporate_enquiries' in stmt
            ]
            self.assertEqual(
                post_rb_enq_selects,
                [],
                f"Unexpected lazy SELECT on corporate_enquiries after rollback: {post_rb_enq_selects}"
            )

            # Cancel corporate booking twice: idempotent second call must not lazy-read bookings after rollback
            ok1, _ = self.booking_service.cancel_corporate_booking(booking.booking_id, self.admin_a.user_id)
            self.assertTrue(ok1)
            events_log.clear()
            ok2, msg2 = self.booking_service.cancel_corporate_booking(booking.booking_id, self.admin_a.user_id)
            can2_events = list(events_log)
            self.assertTrue(ok2)
            self.assertIn('already cancelled', msg2.lower())
            rb_indices_3 = [i for i, (kind, _) in enumerate(can2_events) if kind == 'ROLLBACK']
            self.assertTrue(len(rb_indices_3) >= 1)
            post_rb_bk_3 = [
                stmt for kind, stmt in can2_events[rb_indices_3[-1] + 1:]
                if kind == 'SQL' and stmt.upper().startswith('SELECT') and 'FROM bookings' in stmt
            ]
            self.assertEqual(post_rb_bk_3, [])
        finally:
            event.remove(db.engine, 'before_cursor_execute', on_exec)
            event.remove(db.engine, 'rollback', on_rollback)

    def test_18_csv_security_sanitize_csv_cell_matrix_and_negative_financial_preservation(self):
        from decimal import Decimal
        from app.services import AuditService

        s = AuditService.sanitize_csv_cell

        # 1. Formula prefixes neutralized
        for payload in ('=SUM(A1:A2)', '+1+1', '-2+3', '-CMD("calc")', '@SUM(1,2)'):
            self.assertEqual(s(payload), "'" + payload, f"Failed to neutralize formula prefix: {payload!r}")

        # 2. Leading whitespace bypasses neutralized
        for payload in ('  =CMD("calc")', '   +1+1', '  -2+3', '  @HYPERLINK("http://x")', ' -500.00'):
            self.assertEqual(s(payload), "'" + payload, f"Failed to neutralize leading-whitespace payload: {payload!r}")

        # 3. Tab and carriage-return prefixes neutralized
        for payload in ('\t=1+1', '\tordinary', '\r=1+1', '\rordinary'):
            self.assertEqual(s(payload), "'" + payload, f"Failed to neutralize TAB/CR payload: {payload!r}")

        # 4. Newline edge cases
        for payload in ('\n=1+1', '\n+1+1', '\n-CMD()', '\n@SUM(1)', '\nleading_lf'):
            self.assertEqual(s(payload), "'" + payload, f"Failed to neutralize LF payload: {payload!r}")
        # Ordinary multiline text starting with a safe letter remains intact
        self.assertEqual(s('Line 1\nLine 2'), 'Line 1\nLine 2')

        # 5. Ordinary text & empty/None preserved unchanged
        self.assertEqual(s('Acme Corp Ltd'), 'Acme Corp Ltd')
        self.assertEqual(s('corp@example.com'), 'corp@example.com')
        self.assertEqual(s('CORP-42'), 'CORP-42')
        self.assertEqual(s(''), '')
        self.assertEqual(s(None), '')

        # 6. Legitimate negative financial values (int, float, Decimal, strict numeric literal) NOT corrupted
        self.assertEqual(s(-500), -500)
        self.assertEqual(s(-500.25), -500.25)
        self.assertEqual(s(Decimal('-50000.00')), Decimal('-50000.00'))
        self.assertEqual(s('-50000.00'), '-50000.00')
        self.assertEqual(s('-0.50'), '-0.50')
        self.assertEqual(s(Decimal('150000.00')), Decimal('150000.00'))

        # 7. End-to-end export check with leading-LF formula payload
        enq = self._create_enquiry(day_offset=215, nights=2, company='\n=CMD("calc")', assigned_to=self.admin_a.user_id)
        self._login(self.admin_a)
        resp = self.client.get('/admin/corporate/export')
        self.assertEqual(resp.status_code, 200)
        rows = list(csv.DictReader(io.StringIO(resp.get_data(as_text=True))))
        row = next(r for r in rows if r['Request ID'] == f'CORP-{enq.enquiry_id}')
        self.assertEqual(row['Company Name'], '\'\n=CMD("calc")')

    def test_19_caution_fee_export_truthfulness_for_valid_custom_and_legacy_zero_records(self):
        # 1. Valid corporate booking with custom configured PropertySettings caution fee (75,000.00)
        self.prop_settings.caution_fee_amount = 75000.00
        db.session.commit()

        enq_valid = self._create_enquiry(day_offset=225, nights=2, company='Custom Caution Corp', assigned_to=self.admin_a.user_id)
        self._login(self.admin_a)
        self.client.post(f'/admin/corporate/{enq_valid.enquiry_id}/convert', data={
            'apartment_id': self.apt_2br_1.apartment_id,
            'gross_amount': '200000.00',
            'discount': '0.00'
        })
        booking_valid = Booking.query.filter_by(source='corporate').first()

        # 2. Legacy/anomalous zero-caution corporate enquiry & booking (simulating pre-remediation data)
        enq_zero = self._create_enquiry(day_offset=235, nights=2, company='Legacy Zero Caution Corp', assigned_to=self.admin_a.user_id)
        enq_zero.quoted_amount = 180000.00
        enq_zero.caution_fee = 0.00
        enq_zero.total_amount = 180000.00

        enq_none = self._create_enquiry(day_offset=245, nights=2, company='Legacy Null Caution Corp', assigned_to=self.admin_a.user_id)
        enq_none.quoted_amount = 150000.00
        enq_none.caution_fee = None
        enq_none.total_amount = 150000.00

        legacy_booking = Booking(
            apartment_id=self.apt_3br_1.apartment_id,
            check_in=enq_zero.check_in,
            check_out=enq_zero.check_out,
            guest_count=2,
            total_price=180000.00,
            apartment_fee=180000.00,
            discount_amount=0.00,
            final_amount=180000.00,
            caution_fee=0.00,
            caution_fee_amount=0.00,
            total_amount=180000.00,
            payment_status='PENDING_PAYMENT',
            booking_status='Confirmed',
            booking_ref='THA-CORP-LEG000',
            status='confirmed',
            guest_name='Legacy Zero Caution Corp',
            guest_email='legacy@zero.com',
            guest_phone='08000000000',
            source='corporate'
        )
        db.session.add(legacy_booking)
        db.session.flush()
        legacy_pay = Payment(
            booking_id=legacy_booking.booking_id,
            amount=180000.00,
            payment_method='corporate_bank_transfer',
            payment_channel='bank_transfer',
            payment_gateway='corporate',
            payment_source='corporate',
            status='pending',
            verification_status='pending'
        )
        db.session.add(legacy_pay)
        db.session.commit()

        # 3. Corporate CSV exports exact stored caution fee (75000.00 for valid, 0.00 for legacy zero/None — NEVER fabricates 50000.00)
        corp_csv = self.client.get('/admin/corporate/export')
        self.assertEqual(corp_csv.status_code, 200)
        corp_rows = {r['Request ID']: r for r in csv.DictReader(io.StringIO(corp_csv.get_data(as_text=True)))}
        self.assertEqual(corp_rows[f'CORP-{enq_valid.enquiry_id}']['Mandatory Caution Fee (NGN)'], '75000.00')
        self.assertEqual(corp_rows[f'CORP-{enq_zero.enquiry_id}']['Mandatory Caution Fee (NGN)'], '0.00')
        self.assertEqual(corp_rows[f'CORP-{enq_none.enquiry_id}']['Mandatory Caution Fee (NGN)'], '0.00')

        # 4. SuperAdmin revenue CSV exports exact stored caution fee (75000.00 for valid, 0.00 for legacy zero — NEVER fabricates 50000.00)
        self._login(self.superadmin)
        rev_csv = self.client.get('/admin/reports/export?type=revenue')
        self.assertEqual(rev_csv.status_code, 200)
        rev_rows = {r['Booking Ref']: r for r in csv.DictReader(io.StringIO(rev_csv.get_data(as_text=True)))}
        self.assertEqual(rev_rows[booking_valid.booking_ref]['Refundable Caution Fee (NGN)'], '75000.00')
        self.assertEqual(rev_rows['THA-CORP-LEG000']['Refundable Caution Fee (NGN)'], '0.00')

        # 5. Mandatory caution-fee enforcement on payment verification remains strictly active (rejects 0.00 caution fee)
        ok_ver, msg_ver = self.payment_service.verify_corporate_bank_transfer_payment(
            payment_id=legacy_pay.payment_id,
            verified_by_user_id=self.admin_a.user_id,
            bank_reference='LEGACY-ZERO-REF',
            received_amount='180000.00'
        )
        self.assertFalse(ok_ver)
        self.assertIn('mandatory refundable caution fee', msg_ver.lower())

    def test_17_six_admin_portals_modals_relocated_outside_glass_card_and_preserve_forms(self):
        """
        Verifies all six admin/superadmin portals render row-level Bootstrap modals
        strictly outside .glass-card, .table-responsive, <table>, <tr>, and <td>
        while preserving every modal ID, trigger target, form action, CSRF input,
        and protected document link.
        """
        from html.parser import HTMLParser
        from flask import url_for
        from app.models import Agent, Inspection, Review

        class _PortalModalStructureParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.stack = []
                self.triggers = set()
                self.modals = {}
                self.trapped = []
                self._cur_modal = None
                self._cur_form = None

            def handle_starttag(self, tag, attrs):
                ad = dict(attrs)
                cls = ad.get('class', '')
                tokens = set(cls.split())

                if ad.get('data-bs-toggle') == 'modal' and ad.get('data-bs-target', '').startswith('#'):
                    self.triggers.add(ad['data-bs-target'][1:])

                if 'modal' in tokens and 'fade' in tokens:
                    mid = ad.get('id', '')
                    bad_ancestors = [
                        f"{t}.{c}" for t, c, _ in self.stack
                        if t in ('table', 'tr', 'td', 'th')
                        or any(k in c.split() for k in ('glass-card', 'table-responsive'))
                    ]
                    if bad_ancestors:
                        self.trapped.append((mid, bad_ancestors))
                    self.modals[mid] = {'forms': [], 'hrefs': []}
                    self._cur_modal = mid

                if self._cur_modal:
                    if tag == 'form':
                        self._cur_form = {
                            'action': ad.get('action', ''),
                            'method': (ad.get('method') or 'GET').upper(),
                            'has_csrf': False,
                        }
                        self.modals[self._cur_modal]['forms'].append(self._cur_form)
                    elif tag == 'input' and self._cur_form is not None and ad.get('name') == 'csrf_token':
                        self._cur_form['has_csrf'] = True
                    elif tag == 'a' and ad.get('href'):
                        self.modals[self._cur_modal]['hrefs'].append(ad['href'])

                if tag not in ('img', 'input', 'br', 'hr', 'meta', 'link', 'source'):
                    self.stack.append((tag, cls, ad.get('id', '')))

            def handle_endtag(self, tag):
                for i in range(len(self.stack) - 1, -1, -1):
                    if self.stack[i][0] == tag:
                        popped = self.stack[i:]
                        del self.stack[i:]
                        for pt, pcls, pid in popped:
                            if pt == 'form':
                                self._cur_form = None
                            if pid and pid == self._cur_modal:
                                self._cur_modal = None
                        break

        # Seed records across all 6 portals
        enq_open = self._create_enquiry(day_offset=260, nights=2, company='Modal Open Corp', assigned_to=self.admin_a.user_id)
        enq_booked = self._create_enquiry(day_offset=265, nights=2, company='Modal Booked Corp', assigned_to=self.admin_a.user_id)
        self._login(self.superadmin)
        self.client.post(f'/admin/corporate/{enq_booked.enquiry_id}/convert', data={
            'apartment_id': self.apt_2br_1.apartment_id,
            'gross_amount': '220000.00',
            'discount': '20000.00',
        })
        db.session.refresh(enq_booked)
        booking = Booking.query.get(enq_booked.booking_id)
        pay = Payment.query.filter_by(booking_id=booking.booking_id).first()
        pay.payment_proof_path = 'private/payment_proofs/sample_proof.pdf'

        agent_role = Role.query.filter_by(role_name='Agent').first() or Role.query.filter_by(role_name='Customer').first()
        agent_user = User(
            full_name='Modal Test Agent',
            email='modal.agent@theheight.test',
            phone='+2348011112222',
            role_id=agent_role.role_id,
            status='active',
        )
        agent_user.set_password('AgentPass123!')
        db.session.add(agent_user)
        db.session.flush()
        agent = Agent(user_id=agent_user.user_id, agent_code='AGT-MODAL01', status='active')
        db.session.add(agent)

        insp = Inspection(
            booking_id=booking.booking_id,
            inspector_id=self.superadmin.user_id,
            property_condition='good',
            furniture_status='intact',
            electronics_status='working',
            keys_status='returned',
            damage_found=False,
            estimated_repair_cost=0.00,
            recommendation='full_refund',
            approval_status='pending',
        )
        db.session.add(insp)

        rev = Review(
            user_id=agent_user.user_id,
            booking_id=booking.booking_id,
            apartment_id=self.apt_2br_1.apartment_id,
            rating=5,
            title='Excellent Stay',
            comment='Spotless corporate suite.',
            is_verified=True,
            is_public=True,
            status='published',
        )
        db.session.add(rev)
        db.session.commit()

        with self.app.test_request_context():
            sa_perm_url = url_for('superadmin_panel.update_admin_permissions', user_id=self.admin_a.user_id)
            sa_reset_url = url_for('superadmin_panel.reset_admin_password', user_id=self.admin_a.user_id)
            sa_create_url = url_for('superadmin_panel.create_admin')

        portal_expectations = [
            (
                '/admin/corporate',
                [
                    f'viewCorporateModal{enq_open.enquiry_id}',
                    f'sendQuoteModal{enq_open.enquiry_id}',
                    f'assignAdminModal{enq_open.enquiry_id}',
                    f'convertBookingModal{enq_open.enquiry_id}',
                    f'viewCorporateModal{enq_booked.enquiry_id}',
                    f'assignAdminModal{enq_booked.enquiry_id}',
                    f'verifyPaymentModal{enq_booked.enquiry_id}',
                ],
                {
                    f'sendQuoteModal{enq_open.enquiry_id}': f'/admin/corporate/{enq_open.enquiry_id}/quote',
                    f'assignAdminModal{enq_open.enquiry_id}': f'/admin/corporate/{enq_open.enquiry_id}/assign',
                    f'convertBookingModal{enq_open.enquiry_id}': f'/admin/corporate/{enq_open.enquiry_id}/convert',
                    f'verifyPaymentModal{enq_booked.enquiry_id}': f'/admin/corporate/{enq_booked.enquiry_id}/verify-payment',
                },
            ),
            (
                '/admin/bookings',
                [f'viewBookingModal{booking.booking_id}', 'makeManagementReservationModal', 'blockPropertyDatesModal'],
                {},
            ),
            (
                '/admin/agents',
                [f'viewAgentModal{agent.agent_id}'],
                {},
            ),
            (
                '/admin/inspections',
                [f'viewInspectionModal{insp.inspection_id}', 'submitInspectionModal'],
                {'submitInspectionModal': '/admin/inspections/submit'},
            ),
            (
                '/admin/reviews',
                [f'viewReviewModal{rev.review_id}', f'replyReviewModal{rev.review_id}'],
                {f'replyReviewModal{rev.review_id}': f'/admin/reviews/{rev.review_id}/reply'},
            ),
            (
                '/superadmin/admins',
                [f'managePermsModal{self.admin_a.user_id}', f'resetPasswordModal{self.admin_a.user_id}', 'createAdminModal'],
                {
                    f'managePermsModal{self.admin_a.user_id}': sa_perm_url,
                    f'resetPasswordModal{self.admin_a.user_id}': sa_reset_url,
                    'createAdminModal': sa_create_url,
                },
            ),
        ]

        for route_url, expected_ids, expected_actions in portal_expectations:
            resp = self.client.get(route_url)
            self.assertEqual(resp.status_code, 200, f'Expected 200 from {route_url}')
            parser = _PortalModalStructureParser()
            parser.feed(resp.get_data(as_text=True))

            self.assertEqual(parser.trapped, [], f'Found trapped modals in {route_url}: {parser.trapped}')
            for mid in expected_ids:
                self.assertIn(mid, parser.modals, f'Missing expected modal #{mid} in {route_url}')
            for trig in parser.triggers:
                self.assertIn(trig, parser.modals, f'Dangling modal trigger #{trig} in {route_url}')
            for mid, expected_action in expected_actions.items():
                forms = parser.modals[mid]['forms']
                self.assertTrue(any(f['action'] == expected_action and f['method'] == 'POST' and f['has_csrf'] for f in forms),
                                f'Modal #{mid} in {route_url} missing expected POST form {expected_action} with csrf_token')

            if route_url == '/admin/bookings':
                booking_modal_hrefs = parser.modals[f'viewBookingModal{booking.booking_id}']['hrefs']
                self.assertIn(f'/admin/payments/{pay.payment_id}/proof', booking_modal_hrefs)

        # Confirm .glass-card backdrop-filter styling was NOT weakened or removed
        css_path = os.path.join(os.path.dirname(__file__), '../../app/static/css/components.css')
        with open(css_path, encoding='utf-8') as f_css:
            css_text = f_css.read()
        self.assertIn('backdrop-filter: blur(16px);', css_text)


if __name__ == '__main__':
    unittest.main()
