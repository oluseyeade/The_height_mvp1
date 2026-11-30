import json
import os
import re
import subprocess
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
    Booking,
    Commission,
    CorporateEnquiry,
    Payment,
    PropertySettings,
    Role,
    User,
)
from app.seed import seed_database
from app.services import BookingService, PaymentService
from tests.conftest import clean_test_db, seed_test_apartment


class BookingUiAndCautionFixesTestCase(unittest.TestCase):
    TEST_SECRET = 'sk_test_booking_ui_caution_guard'

    def setUp(self):
        self.app = create_app('testing')
        self.app.config['SECRET_KEY'] = 'booking-ui-caution-test-key'
        self.app.config['PAYSTACK_SECRET_KEY'] = self.TEST_SECRET
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['MAIL_SUPPRESS_SEND'] = True
        self.app_context = self.app.app_context()
        self.app_context.push()
        clean_test_db()
        db.create_all()
        seed_database(self.app)
        seed_test_apartment()

        self.client = self.app.test_client()
        self.booking_service = BookingService()
        self.payment_service = PaymentService()

        # Ensure an ordinary ₦180,000/night apartment exists for authoritative numerical tests
        self.apt_180k = Apartment.query.filter_by(status='available').first()
        self.apt_180k.price_per_night = 180000.00
        db.session.commit()

        # Customer user
        cust_role = Role.query.filter_by(role_name='Customer').first()
        self.customer = User(
            full_name='Ordinary Customer',
            email='customer.ui@example.com',
            phone='08020001111',
            role_id=cust_role.role_id,
            status='active',
        )
        self.customer.set_password('CustomerPass123!')
        db.session.add(self.customer)

        # Active referral agent
        agent_role = Role.query.filter_by(role_name='Agent').first()
        self.agent_user = User(
            full_name='Referral Agent',
            email='agent.ui@example.com',
            phone='08030002222',
            role_id=agent_role.role_id,
            status='active',
        )
        self.agent_user.set_password('AgentPass123!')
        db.session.add(self.agent_user)
        db.session.flush()

        self.agent = Agent(
            user_id=self.agent_user.user_id,
            agent_code='AGT-UI-180K',
            status='active',
            pending_commission=0.00,
            total_earnings=0.00,
        )
        db.session.add(self.agent)
        db.session.commit()

        self.admin_user = User.query.filter_by(email='admin@theheightapartment.com').first()

    def tearDown(self):
        clean_test_db()
        self.app_context.pop()

    def _login_user(self, user):
        from flask import g
        g.pop('_login_user', None)
        with self.client.session_transaction() as sess:
            sess.clear()
            sess['_user_id'] = str(user.user_id)
            sess['_fresh'] = True

    def test_01_paystack_init_180k_suite_includes_50k_caution_fee_230k_total(self):
        today = datetime.utcnow().date()
        cin = today + timedelta(days=5)
        cout = today + timedelta(days=6)  # 1 night @ ₦180,000

        booking, msg = self.booking_service.create_booking(
            apartment_id=self.apt_180k.apartment_id,
            check_in_date=cin,
            check_out_date=cout,
            guest_name=self.customer.full_name,
            guest_email=self.customer.email,
            guest_phone=self.customer.phone,
            guest_count=2,
            user_id=self.customer.user_id,
        )
        self.assertIsNotNone(booking, msg)
        self.assertEqual(float(booking.total_price), 180000.00)
        self.assertEqual(float(booking.discount_amount), 0.00)
        self.assertEqual(float(booking.final_amount), 180000.00)
        self.assertEqual(float(booking.caution_fee), 50000.00)
        self.assertEqual(float(booking.total_amount), 230000.00)

        self._login_user(self.customer)
        mock_post_resp = MagicMock()
        mock_post_resp.status_code = 200
        mock_post_resp.json.return_value = {
            'status': True,
            'message': 'Authorization URL created',
            'data': {
                'authorization_url': 'https://checkout.paystack.com/test_230k',
                'access_code': 'ac_test_230k',
                'reference': 'PAY-TEST-230K',
            },
        }
        with patch('app.services.requests.post', return_value=mock_post_resp) as mock_post:
            resp = self.client.post(
                f'/payments/paystack/initialize/{booking.booking_ref}',
                headers={'Accept': 'application/json'},
            )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertTrue(body['success'])
        self.assertEqual(float(body['amount']), 230000.00)

        sent_payload = mock_post.call_args.kwargs.get('json') or {}
        self.assertEqual(sent_payload['amount'], 23000000)

        payment = Payment.query.filter_by(booking_id=booking.booking_id).first()
        self.assertIsNotNone(payment)
        self.assertEqual(float(payment.amount), 230000.00)

    def test_02_referral_discounts_accommodation_only_and_commission_excludes_caution(self):
        today = datetime.utcnow().date()
        cin = today + timedelta(days=9)
        cout = today + timedelta(days=10)  # 1 night @ ₦180,000

        booking, msg = self.booking_service.create_booking(
            apartment_id=self.apt_180k.apartment_id,
            check_in_date=cin,
            check_out_date=cout,
            guest_name=self.customer.full_name,
            guest_email=self.customer.email,
            guest_phone=self.customer.phone,
            guest_count=2,
            user_id=self.customer.user_id,
            referral_code=self.agent.agent_code,
        )
        self.assertIsNotNone(booking, msg)
        self.assertEqual(float(booking.total_price), 180000.00)
        self.assertEqual(float(booking.discount_amount), 5400.00)
        self.assertEqual(float(booking.final_amount), 174600.00)
        self.assertEqual(float(booking.caution_fee), 50000.00)
        self.assertEqual(float(booking.total_amount), 224600.00)

        self._login_user(self.customer)
        mock_post_resp = MagicMock()
        mock_post_resp.status_code = 200
        mock_post_resp.json.return_value = {
            'status': True,
            'message': 'Authorization URL created',
            'data': {
                'authorization_url': 'https://checkout.paystack.com/test_224600',
                'access_code': 'ac_test_224600',
                'reference': 'PAY-TEST-224600',
            },
        }
        with patch('app.services.requests.post', return_value=mock_post_resp) as mock_post:
            resp = self.client.post(
                f'/payments/paystack/initialize/{booking.booking_ref}',
                headers={'Accept': 'application/json'},
            )
        self.assertEqual(resp.status_code, 200)
        sent_payload = mock_post.call_args.kwargs.get('json') or {}
        self.assertEqual(sent_payload['amount'], 22460000)

        # Verify Paystack payment for exact combined ₦224,600 (22,460,000 kobo)
        payment = Payment.query.filter_by(booking_id=booking.booking_id).first()
        mock_get_resp = MagicMock()
        mock_get_resp.status_code = 200
        mock_get_resp.headers = {'content-type': 'application/json'}
        mock_get_resp.json.return_value = {
            'status': True,
            'data': {
                'status': 'success',
                'reference': payment.paystack_reference,
                'amount': 22460000,
                'currency': 'NGN',
            },
        }
        with patch('app.services.requests.get', return_value=mock_get_resp):
            v_res = self.payment_service.verify_paystack_payment_detailed(payment.paystack_reference)
        self.assertTrue(v_res['success'])

        # Check-in then Check-out as Admin to verify 7% commission is on ₦180,000 (₦12,600), not ₦230,000
        self._login_user(self.admin_user)
        in_resp = self.client.post(
            f'/admin/bookings/{booking.booking_id}/status',
            data={'status': 'checked_in'},
        )
        self.assertEqual(in_resp.status_code, 302)
        out_resp = self.client.post(
            f'/admin/bookings/{booking.booking_id}/status',
            data={'status': 'checked_out'},
        )
        self.assertEqual(out_resp.status_code, 302)
        db.session.expire_all()

        refreshed = Booking.query.get(booking.booking_id)
        self.assertEqual(refreshed.status, 'checked_out')
        comm = Commission.query.filter_by(booking_id=booking.booking_id).first()
        self.assertIsNotNone(comm)
        self.assertEqual(float(comm.booking_amount), 180000.00)
        self.assertEqual(float(comm.discount_amount), 5400.00)
        self.assertEqual(float(comm.commission_amount), 12600.00)

    def test_03_apartment_detail_caution_copy_totals_and_dynamic_calculator(self):
        today = datetime.utcnow().date()
        cin = (today + timedelta(days=12)).isoformat()
        cout = (today + timedelta(days=13)).isoformat()

        resp = self.client.get(
            f'/apartments/{self.apt_180k.apartment_id}?check_in={cin}&check_out={cout}'
        )
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        # Contradictory bank-transfer-only copy must be completely removed
        lower_html = html.lower()
        self.assertNotIn('paid separately via bank transfer', lower_html)
        self.assertNotIn('it is not included in your booking total', lower_html)
        self.assertNotIn('must be paid by bank transfer only', lower_html)
        self.assertNotIn('pay separately by bank transfer', lower_html)

        # Consistent totals: ₦180,000 accommodation + ₦50,000 caution = ₦230,000 total
        self.assertIn('Total Booking Payment:', html)
        self.assertIn('₦180,000.00', html)
        self.assertIn('₦50,000.00', html)
        self.assertIn('₦230,000.00', html)
        self.assertIn('data-nightly-rate="180000.0"', html)
        self.assertIn('data-caution-fee="50000.0"', html)
        self.assertIn('data-referral-rate="0.0"', html)
        self.assertIn('id="bookingDateError"', html)
        self.assertIn('validateAndRecalculate', html)
        self.assertIn('selectAllow', html)

        # With referral link: ₦180,000 - ₦5,400 + ₦50,000 = ₦224,600.00
        resp_ref = self.client.get(
            f'/apartments/{self.apt_180k.apartment_id}?ref={self.agent.agent_code}&check_in={cin}&check_out={cout}'
        )
        self.assertEqual(resp_ref.status_code, 200)
        html_ref = resp_ref.get_data(as_text=True)
        self.assertIn('data-referral-rate="0.03"', html_ref)
        self.assertIn('-₦5,400.00', html_ref)
        self.assertIn('₦174,600.00', html_ref)
        self.assertIn('₦224,600.00', html_ref)

    def test_04_booking_detail_page_and_emails_reflect_combined_total(self):
        today = datetime.utcnow().date()
        booking, _ = self.booking_service.create_booking(
            apartment_id=self.apt_180k.apartment_id,
            check_in_date=today + timedelta(days=15),
            check_out_date=today + timedelta(days=16),
            guest_name=self.customer.full_name,
            guest_email=self.customer.email,
            guest_phone=self.customer.phone,
            guest_count=2,
            user_id=self.customer.user_id,
        )
        self._login_user(self.customer)
        resp = self.client.get(f'/bookings/detail/{booking.booking_ref}')
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn('₦180,000.00', html)
        self.assertIn('₦50,000.00', html)
        self.assertIn('₦230,000.00', html)
        self.assertNotIn('paid separately via bank transfer', html.lower())

        # Render reservation_received email directly
        with self.app.test_request_context('/'):
            from flask import render_template
            email_html = render_template(
                'emails/reservation_received.html',
                booking=booking,
                total_payable=230000.00,
            )
            self.assertIn('180,000.00', email_html)
            self.assertIn('50,000.00', email_html)
            self.assertIn('230,000.00', email_html)

    def test_05_corporate_quote_and_bank_transfer_booking_include_caution_without_paystack(self):
        today = datetime.utcnow().date()
        cin = today + timedelta(days=20)
        cout = today + timedelta(days=23)

        enq = CorporateEnquiry(
            company_name='Acme Corp Nigeria',
            contact_person='Ada Lovelace',
            email='ada@acme.example.com',
            phone='08090001234',
            check_in=cin,
            check_out=cout,
            guest_count=2,
            suite_count=1,
            status='new',
        )
        db.session.add(enq)
        db.session.commit()

        self._login_user(self.admin_user)
        quote_resp = self.client.post(
            f'/admin/corporate/{enq.enquiry_id}/quote',
            data={
                'amount': '300000.00',
                'discount': '20000.00',
                'room_type': 'Executive Suite',
                'valid_days': '7',
                'terms': 'Bank transfer prior to check-in.',
            },
            follow_redirects=False,
        )
        self.assertEqual(quote_resp.status_code, 302)

        from app.models import CorporateQuote
        quote = CorporateQuote.query.filter_by(enquiry_id=enq.enquiry_id).first()
        self.assertIsNotNone(quote)
        self.assertEqual(float(quote.amount), 300000.00)
        self.assertEqual(float(quote.discount), 20000.00)
        self.assertEqual(float(quote.final_amount), 280000.00)
        mandatory_caution = BookingService.resolve_mandatory_caution_fee()
        self.assertEqual(float(mandatory_caution), 50000.00)
        # Net accommodation (300,000 - 20,000 = 280,000) + caution (50,000) = 330,000
        with self.app.test_request_context('/'):
            from flask import render_template
            corp_mail = render_template(
                'emails/corporate_quotation.html',
                enquiry=enq,
                quote=quote,
                gross_amount=300000.00,
                discount_amount=20000.00,
                net_amount=280000.00,
                caution_fee=mandatory_caution,
                total_payable=330000.00,
                prop_settings=PropertySettings.query.first(),
            )
            self.assertIn('Total Payable (Bank Transfer)', corp_mail)
            self.assertIn('330,000.00', corp_mail)

        # Convert corporate enquiry into bank-transfer booking (negotiated accommodation + caution)
        conv_resp = self.client.post(
            f'/admin/corporate/{enq.enquiry_id}/convert',
            data={
                'apartment_id': str(self.apt_180k.apartment_id),
                'negotiated_rate': '300000.00',
                'negotiated_discount': '20000.00',
                'payment_reference': 'CORP-TRF-UI-330K',
                'payment_notes': 'Corporate bank transfer test',
            },
            follow_redirects=False,
        )
        self.assertEqual(conv_resp.status_code, 302)
        db.session.refresh(enq)
        corp_booking = Booking.query.get(enq.booking_id)
        self.assertIsNotNone(corp_booking)
        self.assertEqual(corp_booking.source, 'corporate')
        self.assertEqual(float(corp_booking.final_amount), 280000.00)
        self.assertEqual(float(corp_booking.caution_fee), 50000.00)
        self.assertEqual(float(corp_booking.total_amount), 330000.00)

        detail_resp = self.client.get(f'/bookings/detail/{corp_booking.booking_ref}')
        self.assertEqual(detail_resp.status_code, 200)
        detail_html = detail_resp.get_data(as_text=True)
        self.assertIn('₦330,000.00', detail_html)
        self.assertIn('Bank Transfer', detail_html)
        self.assertNotIn('/payments/paystack/initialize', detail_html)

    def test_06_homepage_hero_validation_and_footer_mailto_link(self):
        resp = self.client.get('/')
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        self.assertIn('<a href="mailto:theheightapartments@icloud.com"', html)
        self.assertIn('theheightapartments@icloud.com</a>', html)
        self.assertIn('id="heroSearchForm"', html)
        self.assertIn('id="hero_check_in"', html)
        self.assertIn('id="hero_check_out"', html)
        self.assertIn('id="heroDateError"', html)
        self.assertIn('Check-in date cannot be in the past.', html)
        self.assertIn('Check-out date must be after check-in date.', html)

    def test_07_server_date_validation_corporate_contrast_and_cookie_whatsapp_css(self):
        # Server-side invalid date rejection preserved
        self._login_user(self.customer)
        past_cin = (datetime.utcnow().date() - timedelta(days=2)).isoformat()
        past_cout = (datetime.utcnow().date() - timedelta(days=1)).isoformat()
        resp_past = self.client.post(
            f'/bookings/create/{self.apt_180k.apartment_id}',
            data={
                'check_in': past_cin,
                'check_out': past_cout,
                'guest_name': 'Past Tester',
                'guest_email': self.customer.email,
                'guest_phone': '08012345678',
                'guest_count': '2',
            },
            follow_redirects=False,
        )
        self.assertEqual(resp_past.status_code, 302)
        self.assertEqual(Booking.query.filter_by(guest_name='Past Tester').count(), 0)

        # Corporate invalid date alert class & message
        corp_err_resp = self.client.get(f'/corporate/?check_in={past_cin}&check_out={past_cout}')
        self.assertEqual(corp_err_resp.status_code, 200)
        corp_html = corp_err_resp.get_data(as_text=True)
        self.assertIn('corporate-alert-danger', corp_html)
        self.assertIn('Check-in date cannot be in the past.', corp_html)

        # Verify CSS contrast & cookie/WhatsApp non-overlap positioning rules exist
        with open(os.path.join(PROJECT_ROOT, 'app', 'static', 'css', 'main.css'), encoding='utf-8') as f:
            main_css = f.read()
        with open(os.path.join(PROJECT_ROOT, 'app', 'static', 'css', 'components.css'), encoding='utf-8') as f:
            comp_css = f.read()

        self.assertIn('.glass-card .alert-danger', main_css)
        self.assertIn('#corporate-availability .alert-danger', main_css)
        self.assertIn('body.cookie-banner-visible .whatsapp-circular-btn', main_css)
        self.assertIn('#corporate-form .text-muted', main_css)
        self.assertIn('z-index: 1040;', comp_css)

        # Cookie consent helper present in rendered base HTML
        self.assertIn('syncFloatingWhatsAppOffset', corp_html)

    def test_08_node_executes_detail_and_hero_js_logic_cleanly(self):
        """
        Verify rendered JavaScript in detail.html and index.html parses cleanly and computes
        dates/pricing accurately without runtime errors when Node is available.
        """
        today = datetime.utcnow().date()
        cin = (today + timedelta(days=10)).isoformat()
        cout_1n = (today + timedelta(days=11)).isoformat()
        cout_3n = (today + timedelta(days=13)).isoformat()

        detail_html = self.client.get(
            f'/apartments/{self.apt_180k.apartment_id}?check_in={cin}&check_out={cout_1n}'
        ).get_data(as_text=True)
        index_html = self.client.get('/').get_data(as_text=True)

        # Extract last inline <script> from detail.html and index.html
        detail_scripts = re.findall(r'<script>\s*(document\.addEventListener\([\s\S]*?)\s*</script>', detail_html)
        index_scripts = re.findall(r'<script>\s*(document\.addEventListener\([\s\S]*?)\s*</script>', index_html)
        self.assertTrue(detail_scripts, 'Expected booking calculator script in detail.html')
        self.assertTrue(index_scripts, 'Expected hero date validation script in index.html')

        node_script = rf"""
const detailCode = {json.dumps(detail_scripts[-1])};
const indexCode = {json.dumps(index_scripts[-1])};

function makeClassList(initial) {{
  const set = new Set(initial || []);
  return {{
    add: (...cls) => cls.forEach(c => set.add(c)),
    remove: (...cls) => cls.forEach(c => set.delete(c)),
    contains: (c) => set.has(c),
    toggle: (c, force) => force ? set.add(c) : set.delete(c),
  }};
}}

function makeEl(id, attrs = {{}}) {{
  const listeners = {{}};
  return {{
    id,
    value: attrs.value || '',
    min: '',
    disabled: false,
    textContent: '',
    innerHTML: '',
    tagName: attrs.tagName || 'DIV',
    classList: makeClassList(attrs.classes || []),
    getAttribute: (k) => attrs[k] !== undefined ? String(attrs[k]) : null,
    addEventListener: (evt, fn) => {{ (listeners[evt] = listeners[evt] || []).push(fn); }},
    dispatch: (evt, evObj) => {{
      const event = Object.assign({{
        defaultPrevented: false,
        preventDefault() {{ this.defaultPrevented = true; }},
        stopImmediatePropagation() {{}},
      }}, evObj || {{}});
      (listeners[evt] || []).forEach(fn => fn(event));
      return event;
    }},
    scrollIntoView: () => {{}},
    focus: () => {{}},
  }};
}}

function runDetailTest(referralRate) {{
  const domListeners = {{}};
  const elements = {{
    bookingForm: makeEl('bookingForm', {{ tagName: 'FORM' }}),
    submitBookingBtn: makeEl('submitBookingBtn', {{ tagName: 'BUTTON' }}),
    check_in_input: makeEl('check_in_input', {{ tagName: 'INPUT', value: {json.dumps(cin)} }}),
    check_out_input: makeEl('check_out_input', {{ tagName: 'INPUT', value: {json.dumps(cout_1n)} }}),
    bookingDateError: makeEl('bookingDateError', {{ classes: ['d-none'] }}),
    bookingDateErrorText: makeEl('bookingDateErrorText'),
    bookingPriceBreakdown: makeEl('bookingPriceBreakdown', {{
      'data-nightly-rate': '180000.0',
      'data-caution-fee': '50000.0',
      'data-referral-rate': String(referralRate),
    }}),
    calcDuration: makeEl('calcDuration'),
    calcAccommodationSubtotal: makeEl('calcAccommodationSubtotal'),
    calcDiscountRow: makeEl('calcDiscountRow', {{ classes: referralRate > 0 ? [] : ['d-none'] }}),
    calcDiscountAmount: makeEl('calcDiscountAmount'),
    calcApartmentTotal: makeEl('calcApartmentTotal'),
    calcCautionFee: makeEl('calcCautionFee'),
    calcTotalPayable: makeEl('calcTotalPayable'),
  }};

  const doc = {{
    body: {{ style: {{}} }},
    activeElement: null,
    getElementById: (id) => elements[id] || null,
    querySelectorAll: () => [],
    addEventListener: (evt, fn) => {{ (domListeners[evt] = domListeners[evt] || []).push(fn); }},
  }};

  const fn = new Function('document', 'FullCalendar', detailCode);
  fn(doc, undefined);
  (domListeners['DOMContentLoaded'] || []).forEach(cb => cb());

  // 1. Initial calculation
  const initTotal = elements.calcTotalPayable.textContent;
  // 2. Dynamic update to 3 nights
  elements.check_out_input.value = {json.dumps(cout_3n)};
  elements.check_out_input.dispatch('change');
  const threeNightTotal = elements.calcTotalPayable.textContent;
  const threeNightDur = elements.calcDuration.textContent;
  const threeNightDiscount = elements.calcDiscountAmount.textContent;

  // 3. Invalid check_out <= check_in blocks submission without disabling button
  elements.check_out_input.value = elements.check_in_input.value;
  elements.check_out_input.dispatch('change');
  const invalidSubmitEv = elements.bookingForm.dispatch('submit');
  const errorHiddenWhenInvalid = elements.bookingDateError.classList.contains('d-none');
  const errorMsgWhenInvalid = elements.bookingDateErrorText.textContent;
  const btnDisabledOnInvalid = elements.submitBookingBtn.disabled;
  const checkOutMin = elements.check_out_input.min;

  return {{
    initTotal,
    threeNightTotal,
    threeNightDur,
    threeNightDiscount,
    defaultPrevented: invalidSubmitEv.defaultPrevented,
    errorHiddenWhenInvalid,
    errorMsgWhenInvalid,
    btnDisabledOnInvalid,
    checkOutMin,
  }};
}}

function runHeroTest() {{
  const domListeners = {{}};
  const elements = {{
    heroSearchForm: makeEl('heroSearchForm', {{ tagName: 'FORM' }}),
    hero_check_in: makeEl('hero_check_in', {{ tagName: 'INPUT', value: {json.dumps(cin)} }}),
    hero_check_out: makeEl('hero_check_out', {{ tagName: 'INPUT', value: {json.dumps(cin)} }}),
    heroDateError: makeEl('heroDateError', {{ classes: ['d-none'] }}),
    heroDateErrorText: makeEl('heroDateErrorText'),
  }};
  const doc = {{
    getElementById: (id) => elements[id] || null,
    addEventListener: (evt, fn) => {{ (domListeners[evt] = domListeners[evt] || []).push(fn); }},
  }};
  const fn = new Function('document', indexCode);
  fn(doc);
  (domListeners['DOMContentLoaded'] || []).forEach(cb => cb());
  const ev = elements.heroSearchForm.dispatch('submit');
  return {{
    defaultPrevented: ev.defaultPrevented,
    errorHidden: elements.heroDateError.classList.contains('d-none'),
    errorText: elements.heroDateErrorText.textContent,
    checkInMin: elements.hero_check_in.min,
    checkOutMin: elements.hero_check_out.min,
  }};
}}

console.log(JSON.stringify({{
  noRef: runDetailTest(0),
  withRef: runDetailTest(0.03),
  hero: runHeroTest(),
}}));
"""
        proc = subprocess.run(
            ['node', '-e', node_script],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f'Node JS execution failed: {proc.stderr}')
        out = json.loads(proc.stdout)

        # Check without referral: 1 night = ₦230,000.00, 3 nights = ₦590,000.00 (540k + 50k)
        self.assertEqual(out['noRef']['initTotal'], '₦230,000.00')
        self.assertEqual(out['noRef']['threeNightDur'], '3 Nights')
        self.assertEqual(out['noRef']['threeNightTotal'], '₦590,000.00')
        self.assertTrue(out['noRef']['defaultPrevented'])
        self.assertFalse(out['noRef']['errorHiddenWhenInvalid'])
        self.assertIn('after check-in', out['noRef']['errorMsgWhenInvalid'])
        self.assertFalse(out['noRef']['btnDisabledOnInvalid'])
        expected_min_out = (today + timedelta(days=11)).isoformat()
        self.assertEqual(out['noRef']['checkOutMin'], expected_min_out)

        # Check with 3% referral: 1 night = ₦224,600.00, 3 nights = 540,000 - 16,200 + 50,000 = ₦573,800.00
        self.assertEqual(out['withRef']['initTotal'], '₦224,600.00')
        self.assertEqual(out['withRef']['threeNightDiscount'], '-₦16,200.00')
        self.assertEqual(out['withRef']['threeNightTotal'], '₦573,800.00')

        # Check hero form blocks check_out <= check_in and updates min bounds
        self.assertTrue(out['hero']['defaultPrevented'])
        self.assertFalse(out['hero']['errorHidden'])
        self.assertIn('after check-in', out['hero']['errorText'])
        self.assertEqual(out['hero']['checkOutMin'], expected_min_out)


if __name__ == '__main__':
    unittest.main()
