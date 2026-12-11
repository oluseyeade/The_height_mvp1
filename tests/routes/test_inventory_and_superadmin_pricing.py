import os
import sys
import unittest
from datetime import datetime, timedelta

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from app.extensions import db
from app.models import Admin, Apartment, AuditLog, Booking, Category, Payment, Role, User
from app.seed import seed_database
from app.services import ApartmentService, BookingService
from tests.conftest import clean_test_db


class InventoryAndSuperAdminPricingTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app('testing')
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['MAIL_SUPPRESS_SEND'] = True
        self.app_context = self.app.app_context()
        self.app_context.push()
        clean_test_db()
        db.create_all()
        seed_database(self.app)
        self.client = self.app.test_client()
        self.apt_service = ApartmentService()
        self.booking_service = BookingService()

        self.superadmin = User.query.filter_by(email='superadmin@theheightapartment.com').first()
        self.admin = User.query.filter_by(email='admin@theheightapartment.com').first()
        admin_prof = Admin.query.filter_by(user_id=self.admin.user_id).first()
        admin_prof.can_manage_apartments = True
        admin_prof.can_manage_bookings = True
        admin_prof.can_manage_payments = True
        admin_prof.is_active = True

        cust_role = Role.query.filter_by(role_name='Customer').first()
        self.customer = User(
            full_name='Guest Tester',
            email='guest.inv@example.com',
            phone='08011112233',
            role_id=cust_role.role_id,
            status='active',
        )
        self.customer.set_password('GuestPass123!')
        db.session.add(self.customer)
        db.session.commit()

        self.cat_3br = Category.query.filter_by(name='3-Bedrooms').first()
        self.cat_2br = Category.query.filter_by(name='2-Bedrooms').first()
        self.units_3br = Apartment.query.filter_by(category_id=self.cat_3br.category_id).order_by(Apartment.apartment_id.asc()).all()
        self.units_2br = Apartment.query.filter_by(category_id=self.cat_2br.category_id).order_by(Apartment.apartment_id.asc()).all()

    def tearDown(self):
        clean_test_db()
        self.app_context.pop()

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

    def test_01_only_two_apartment_types_presented_with_white_text_gold_address_and_no_unit_counts(self):
        self.assertEqual(len(self.units_3br), 2)
        self.assertEqual(len(self.units_2br), 2)
        self.assertEqual(Apartment.query.count(), 4)

        for path in ('/', '/apartments/'):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200)
            html = resp.get_data(as_text=True)

            self.assertIn('3-Bedrooms Premium Apartment', html)
            self.assertIn('2-Bedrooms Premium Apartment', html)
            self.assertIn('Panoramic city views, private terrace, workstation &amp; king-size master suite with 24/7 power.', html)
            self.assertIn('Expansive living room, private terrace &amp; king-size master suite with 24/7 power.', html)
            self.assertIn('6 Olorunadaba Street, Off Hassan Oyo Street, Dopemu, Ikeja, Lagos.', html)

            # Disallowed suites and unit counters must never appear
            self.assertNotIn('1-Bedroom', html)
            self.assertNotIn('Studio Apartment', html)
            self.assertNotIn('(Unit 1)', html)
            self.assertNotIn('(Unit 2)', html)
            self.assertNotIn('2 Available', html)
            self.assertNotIn('2 units available', html)
            self.assertNotIn('2 rooms', html)

            # White text classes on name, description, and supporting text; gold on address
            self.assertIn('class="fw-bold text-white font-serif mb-1">3-Bedrooms Premium Apartment', html)
            self.assertIn('class="fw-bold text-white font-serif mb-1">2-Bedrooms Premium Apartment', html)
            self.assertIn('class="small text-white mb-3">Panoramic city views', html)
            self.assertIn('class="small text-white mb-3">Expansive living room', html)
            self.assertIn('class="small text-white"><i class="fas fa-bed text-gold me-1"></i>', html)
            self.assertIn('class="small text-gold fw-bold mb-2"', html)

        # Verify scoped white facility-pill rule exists in CSS
        with open(os.path.join(PROJECT_ROOT, 'app', 'static', 'css', 'main.css'), encoding='utf-8') as f:
            css_txt = f.read()
        self.assertIn('.room-card .facility-pill', css_txt)
        self.assertIn('color: #FFFFFF', css_txt)

    def test_02_two_unit_inventory_limit_enforced_by_backend_and_routes(self):
        today = datetime.utcnow().date()
        cin = (today + timedelta(days=10)).strftime('%Y-%m-%d')
        cout = (today + timedelta(days=12)).strftime('%Y-%m-%d')

        # Even if an extra historical/rogue 3rd unit row exists in DB, max_units=2 caps availability & booking
        extra_3br = Apartment(
            title='3-Bedrooms Rogue Extra Unit 3',
            description='Should never be bookable beyond 2-unit cap.',
            price_per_night=180000.00,
            bedrooms=3,
            bathrooms=3,
            category_id=self.cat_3br.category_id,
            status='available',
        )
        db.session.add(extra_3br)
        db.session.commit()

        avail_count, free_units = self.apt_service.get_category_availability(self.cat_3br.category_id, cin, cout)
        self.assertEqual(avail_count, 2)
        self.assertEqual(len(free_units), 2)
        self.assertNotIn(extra_3br.apartment_id, [u.apartment_id for u in free_units])

        # Direct booking attempt targeting extra 3rd unit MUST fail
        r_rogue = self.client.post(
            f'/bookings/create/{extra_3br.apartment_id}',
            data={
                'check_in': cin,
                'check_out': cout,
                'guest_name': 'Bypass Tester',
                'guest_email': 'bypass3@example.com',
                'guest_phone': '08022223333',
            },
            headers={'Accept': 'application/json'}
        )
        self.assertEqual(r_rogue.status_code, 409)
        b_rogue, msg_rogue = self.booking_service.create_booking(
            apartment_id=extra_3br.apartment_id,
            check_in_date=datetime.strptime(cin, '%Y-%m-%d').date(),
            check_out_date=datetime.strptime(cout, '%Y-%m-%d').date(),
            guest_name='Service Bypass',
            guest_email='sbypass@example.com',
            guest_phone='08022224444',
        )
        self.assertIsNone(b_rogue)
        self.assertIn('not available', msg_rogue.lower())

        # Book Unit 1 and Unit 2 of 3-Bedrooms via form route -> both succeed (2 units total)
        for idx, email in enumerate(('guest1@example.com', 'guest2@example.com'), start=1):
            r_ok = self.client.post(
                f'/bookings/create/{self.units_3br[0].apartment_id}',
                data={
                    'check_in': cin,
                    'check_out': cout,
                    'guest_name': f'Valid Guest {idx}',
                    'guest_email': email,
                    'guest_phone': '08033334444',
                },
            )
            self.assertEqual(r_ok.status_code, 302)
            self.assertIn('/bookings/detail/THA-', r_ok.location)

        # 3rd booking on overlapping dates MUST be rejected by backend & API availability
        r_api_full = self.client.get(
            f'/api/apartments/{self.units_3br[0].apartment_id}/check-availability?check_in={cin}&check_out={cout}'
        )
        self.assertEqual(r_api_full.status_code, 409)
        self.assertFalse(r_api_full.get_json()['available'])

        r_third = self.client.post(
            f'/bookings/create/{self.units_3br[0].apartment_id}',
            data={
                'check_in': cin,
                'check_out': cout,
                'guest_name': 'Overflow Guest 3',
                'guest_email': 'guest3@example.com',
                'guest_phone': '08033335555',
            },
        )
        self.assertEqual(r_third.status_code, 302)
        self.assertIn(f'/apartments/{self.units_3br[0].apartment_id}', r_third.location)
        self.assertIsNone(Booking.query.filter_by(guest_email='guest3@example.com').first())

        # Same 2-unit cap enforced for 2-Bedrooms
        for idx, email in enumerate(('br2_1@example.com', 'br2_2@example.com'), start=1):
            b, _ = self.booking_service.create_booking(
                apartment_id=self.units_2br[0].apartment_id,
                check_in_date=datetime.strptime(cin, '%Y-%m-%d').date(),
                check_out_date=datetime.strptime(cout, '%Y-%m-%d').date(),
                guest_name=f'2BR Guest {idx}',
                guest_email=email,
                guest_phone='08044445555',
            )
            self.assertIsNotNone(b)
        b_2br_3, msg_2br_3 = self.booking_service.create_booking(
            apartment_id=self.units_2br[1].apartment_id,
            check_in_date=datetime.strptime(cin, '%Y-%m-%d').date(),
            check_out_date=datetime.strptime(cout, '%Y-%m-%d').date(),
            guest_name='2BR Overflow',
            guest_email='br2_3@example.com',
            guest_phone='08044446666',
        )
        self.assertIsNone(b_2br_3)
        self.assertIn('fully booked', msg_2br_3.lower())

    def test_03_historical_or_other_apartment_categories_cannot_be_booked_directly(self):
        cat_1br = Category(name='1-Bedroom', description='Historical 1BR', is_active=True, sort_order=3)
        cat_studio = Category(name='Studio Apartment', description='Historical Studio', is_active=True, sort_order=4)
        db.session.add_all([cat_1br, cat_studio])
        db.session.flush()

        apt_1br = Apartment(
            title='1-Bedroom tastefully finished',
            description='Historical 1BR',
            price_per_night=65000.00,
            bedrooms=1,
            bathrooms=1,
            category_id=cat_1br.category_id,
            status='available',
            is_featured=True,
        )
        apt_studio = Apartment(
            title='Studio Apartment Premium',
            description='Historical Studio',
            price_per_night=45000.00,
            bedrooms=1,
            bathrooms=1,
            category_id=cat_studio.category_id,
            status='available',
            is_featured=True,
        )
        db.session.add_all([apt_1br, apt_studio])
        db.session.commit()

        # Hidden from public showcase and homepage
        showcase = self.apt_service.get_category_showcase()
        self.assertEqual([s['name'] for s in showcase], ['3-Bedrooms', '2-Bedrooms'])
        self.assertEqual(self.client.get('/apartments/?category=Studio+Apartment').get_data(as_text=True).count('Studio Apartment'), 0)

        today = datetime.utcnow().date()
        cin = today + timedelta(days=20)
        cout = today + timedelta(days=22)

        for disallowed in (apt_1br, apt_studio):
            # Direct detail page does NOT expose booking form
            r_det = self.client.get(f'/apartments/{disallowed.apartment_id}')
            self.assertEqual(r_det.status_code, 200)
            self.assertNotIn('id="bookingForm"', r_det.get_data(as_text=True))

            # Direct availability API returns 409
            r_api = self.client.get(f'/api/apartments/{disallowed.apartment_id}/check-availability')
            self.assertEqual(r_api.status_code, 409)
            self.assertFalse(r_api.get_json()['available'])

            # Direct POST /bookings/create returns 409 (JSON) or redirects away without creating a booking
            r_post_json = self.client.post(
                f'/bookings/create/{disallowed.apartment_id}',
                data={
                    'check_in': cin.isoformat(),
                    'check_out': cout.isoformat(),
                    'guest_name': 'Direct Probe',
                    'guest_email': 'probe@example.com',
                    'guest_phone': '08055556666',
                },
                headers={'Accept': 'application/json'}
            )
            self.assertEqual(r_post_json.status_code, 409)

            b_svc, msg_svc = self.booking_service.create_booking(
                apartment_id=disallowed.apartment_id,
                check_in_date=cin,
                check_out_date=cout,
                guest_name='Direct Service Probe',
                guest_email='sprobe@example.com',
                guest_phone='08055557777',
            )
            self.assertIsNone(b_svc)
            self.assertIn('not available', msg_svc.lower())

    def test_04_superadmin_price_adjustment_syncs_units_preserves_existing_bookings_and_blocks_non_superadmin(self):
        today = datetime.utcnow().date()
        cin1 = today + timedelta(days=30)
        cout1 = today + timedelta(days=32)  # 2 nights @ 180,000 = 360,000 + 50,000 caution = 410,000

        # Historical booking created BEFORE price adjustment
        hist_booking, _ = self.booking_service.create_booking(
            apartment_id=self.units_3br[0].apartment_id,
            check_in_date=cin1,
            check_out_date=cout1,
            guest_name='Historical Guest',
            guest_email='hist@example.com',
            guest_phone='08066667777',
            user_id=self.customer.user_id,
        )
        self.assertIsNotNone(hist_booking)
        hist_pay = Payment(
            booking_id=hist_booking.booking_id,
            user_id=self.customer.user_id,
            amount=410000.00,
            payment_method='paystack',
            transaction_ref='PAY-HIST-3BR',
            status='verified',
            verification_status='verified',
        )
        db.session.add(hist_pay)
        db.session.commit()

        # Non-SuperAdmin users (Customer & Operations Admin with apartment perm) MUST be denied
        for non_sa in (self.customer, self.admin):
            self._login(non_sa)
            r_deny = self.client.post(
                f'/admin/apartments/{self.units_3br[0].apartment_id}/price',
                data={'price_per_night': '250000'},
                headers={'Accept': 'application/json'}
            )
            self.assertEqual(r_deny.status_code, 403)
        self.assertEqual(float(Apartment.query.get(self.units_3br[0].apartment_id).price_per_night), 180000.00)

        # Operations Admin dashboard MUST NOT expose price controls
        self._login(self.admin)
        admin_html = self.client.get('/admin/').get_data(as_text=True)
        self.assertNotIn('id="pricing-section"', admin_html)

        # SuperAdmin dashboard DOES expose both apartment price controls
        self._login(self.superadmin)
        sa_html = self.client.get('/superadmin/').get_data(as_text=True)
        self.assertIn('id="pricing-section"', sa_html)
        self.assertIn('3-Bedrooms Premium Apartment', sa_html)
        self.assertIn('2-Bedrooms Premium Apartment', sa_html)

        # SuperAdmin increases 3-Bedrooms price (180k -> 210k) and decreases 2-Bedrooms price (135k -> 115k)
        r_inc = self.client.post(
            f'/admin/apartments/{self.units_3br[0].apartment_id}/price',
            data={'price_per_night': '210000.00', 'redirect_to': 'superadmin'},
        )
        self.assertEqual(r_inc.status_code, 302)
        self.assertIn('/superadmin/', r_inc.location)

        r_dec = self.client.post(
            f'/admin/apartments/{self.units_2br[0].apartment_id}/price',
            data={'price_per_night': '115000.00', 'redirect_to': 'superadmin'},
        )
        self.assertEqual(r_dec.status_code, 302)

        # Both units of each category synchronized + audit logs recorded
        for u in self.units_3br:
            self.assertEqual(float(Apartment.query.get(u.apartment_id).price_per_night), 210000.00)
        for u in self.units_2br:
            self.assertEqual(float(Apartment.query.get(u.apartment_id).price_per_night), 115000.00)
        self.assertEqual(AuditLog.query.filter_by(action='UPDATE_APARTMENT_PRICE').count(), 2)

        # Historical booking & payment remain completely untouched
        hist_reloaded = Booking.query.get(hist_booking.booking_id)
        pay_reloaded = Payment.query.get(hist_pay.payment_id)
        self.assertEqual(float(hist_reloaded.total_price), 360000.00)
        self.assertEqual(float(hist_reloaded.final_amount), 360000.00)
        self.assertEqual(float(hist_reloaded.total_amount), 410000.00)
        self.assertEqual(float(pay_reloaded.amount), 410000.00)

        # New guest booking & detail page reflect updated price + ₦50,000 caution fee
        detail_2br = self.client.get(f'/apartments/{self.units_2br[1].apartment_id}').get_data(as_text=True)
        self.assertIn('115,000.00', detail_2br)

        new_b, _ = self.booking_service.create_booking(
            apartment_id=self.units_2br[0].apartment_id,
            check_in_date=today + timedelta(days=40),
            check_out_date=today + timedelta(days=42),
            guest_name='Updated Price Guest',
            guest_email='newprice@example.com',
            guest_phone='08077778888',
        )
        self.assertIsNotNone(new_b)
        self.assertEqual(float(new_b.total_price), 230000.00)
        self.assertEqual(float(new_b.caution_fee), 50000.00)
        self.assertEqual(float(new_b.total_amount), 280000.00)

    def test_05_superadmin_price_endpoint_rejects_historical_inactive_and_non_bookable_apartments(self):
        cat_studio = Category(name='Studio Apartment', description='Historical Studio', is_active=True, sort_order=4)
        db.session.add(cat_studio)
        db.session.flush()

        apt_studio = Apartment(
            title='Studio Apartment Premium',
            description='Historical Studio',
            price_per_night=45000.00,
            bedrooms=1,
            bathrooms=1,
            category_id=cat_studio.category_id,
            status='available',
        )
        apt_inactive_2br = Apartment(
            title='2-Bedrooms Inactive Unit',
            description='Inactive unit',
            price_per_night=135000.00,
            bedrooms=2,
            bathrooms=2,
            category_id=self.cat_2br.category_id,
            status='unavailable',
        )
        apt_extra_3br = Apartment(
            title='3-Bedrooms Rogue Unit 3',
            description='Beyond 2-unit cap',
            price_per_night=180000.00,
            bedrooms=3,
            bathrooms=3,
            category_id=self.cat_3br.category_id,
            status='available',
        )
        db.session.add_all([apt_studio, apt_inactive_2br, apt_extra_3br])
        db.session.commit()

        self._login(self.superadmin)
        audit_before = AuditLog.query.filter_by(action='UPDATE_APARTMENT_PRICE').count()

        for disallowed_apt, original_price in (
            (apt_studio, 45000.00),
            (apt_inactive_2br, 135000.00),
            (apt_extra_3br, 180000.00),
        ):
            r_json = self.client.post(
                f'/admin/apartments/{disallowed_apt.apartment_id}/price',
                data={'price_per_night': '299000.00'},
                headers={'Accept': 'application/json'},
            )
            self.assertEqual(r_json.status_code, 400)
            self.assertFalse(r_json.get_json()['success'])
            self.assertIn('3-bedrooms and 2-bedrooms', r_json.get_json()['message'].lower())

            r_form = self.client.post(
                f'/admin/apartments/{disallowed_apt.apartment_id}/price',
                data={'price_per_night': '299000.00', 'redirect_to': 'superadmin'},
            )
            self.assertEqual(r_form.status_code, 302)
            self.assertEqual(float(Apartment.query.get(disallowed_apt.apartment_id).price_per_night), original_price)

        # Ensure 3-Bedrooms / 2-Bedrooms prices & audit logs were not touched by rejected attempts
        for u in self.units_3br:
            self.assertEqual(float(Apartment.query.get(u.apartment_id).price_per_night), 180000.00)
        for u in self.units_2br:
            self.assertEqual(float(Apartment.query.get(u.apartment_id).price_per_night), 135000.00)
        self.assertEqual(AuditLog.query.filter_by(action='UPDATE_APARTMENT_PRICE').count(), audit_before)


if __name__ == '__main__':
    unittest.main()
