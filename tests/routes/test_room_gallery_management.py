import io
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from datetime import date, timedelta
from unittest.mock import patch

from PIL import Image as PILImage

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from app.extensions import db
from app.models import (
    Admin,
    Apartment,
    ApartmentImage,
    AuditLog,
    Booking,
    Category,
    Role,
    SuperAdmin,
    User,
)
from app.services import ApartmentService, AuditService
from tests.conftest import clean_test_db


def _make_image_bytes(fmt='JPEG', size=(120, 90), color=(180, 140, 60)):
    buf = io.BytesIO()
    img = PILImage.new('RGB', size, color=color)
    img.save(buf, format=fmt)
    buf.seek(0)
    return buf.getvalue()


class RoomGalleryManagementTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app('testing')
        self.temp_instance = tempfile.mkdtemp(prefix='tha_gallery_test_')
        self.app.instance_path = self.temp_instance
        self.app_context = self.app.app_context()
        self.app_context.push()

        clean_test_db()
        if db.engine.url.drivername.startswith('sqlite'):
            db.drop_all()
        db.create_all()

        # Roles
        self.role_sa = Role(role_name='SuperAdmin', hierarchy_level=4, can_override=True)
        self.role_admin = Role(role_name='Admin', hierarchy_level=3, can_override=False)
        self.role_agent = Role(role_name='Agent', hierarchy_level=2, can_override=False)
        self.role_cust = Role(role_name='Customer', hierarchy_level=1, can_override=False)
        db.session.add_all([self.role_sa, self.role_admin, self.role_agent, self.role_cust])
        db.session.flush()

        # Users
        self.superadmin = User(
            full_name='Gallery SuperAdmin',
            email='sa_gal@test.com',
            phone='08000000001',
            role_id=self.role_sa.role_id,
            status='active'
        )
        self.superadmin.set_password('Pass@1234')

        self.admin_ok = User(
            full_name='Gallery Admin',
            email='adm_gal@test.com',
            phone='08000000002',
            role_id=self.role_admin.role_id,
            status='active'
        )
        self.admin_ok.set_password('Pass@1234')

        self.admin_no_apt = User(
            full_name='Restricted Admin',
            email='adm_noapt@test.com',
            phone='08000000003',
            role_id=self.role_admin.role_id,
            status='active'
        )
        self.admin_no_apt.set_password('Pass@1234')

        self.admin_inactive = User(
            full_name='Inactive Admin',
            email='adm_inact@test.com',
            phone='08000000004',
            role_id=self.role_admin.role_id,
            status='active'
        )
        self.admin_inactive.set_password('Pass@1234')

        self.customer = User(
            full_name='Regular Customer',
            email='cust_gal@test.com',
            phone='08000000005',
            role_id=self.role_cust.role_id,
            status='active'
        )
        self.customer.set_password('Pass@1234')

        db.session.add_all([self.superadmin, self.admin_ok, self.admin_no_apt, self.admin_inactive, self.customer])
        db.session.flush()

        db.session.add_all([
            SuperAdmin(user_id=self.superadmin.user_id),
            Admin(user_id=self.admin_ok.user_id, can_manage_apartments=True, is_active=True),
            Admin(user_id=self.admin_no_apt.user_id, can_manage_apartments=False, is_active=True),
            Admin(user_id=self.admin_inactive.user_id, can_manage_apartments=True, is_active=False),
        ])

        # Category & Apartments
        self.cat = Category(name='2-Bedrooms', description='Executive 2BR', sort_order=1, is_active=True)
        db.session.add(self.cat)
        db.session.flush()

        self.room_a = Apartment(
            title='Executive 2BR Suite A',
            description='Spacious executive suite in Ikeja.',
            category_id=self.cat.category_id,
            price_per_night=135000.00,
            bedrooms=2,
            bathrooms=2,
            capacity=4,
            status='available',
            is_featured=True
        )
        self.room_b = Apartment(
            title='Draft 2BR Suite B',
            description='Draft luxury suite awaiting photos.',
            category_id=self.cat.category_id,
            price_per_night=150000.00,
            bedrooms=2,
            bathrooms=2,
            capacity=4,
            status='draft',
            is_featured=False
        )
        db.session.add_all([self.room_a, self.room_b])
        db.session.commit()

        self.client = self.app.test_client()
        self.apt_service = ApartmentService()

    def tearDown(self):
        clean_test_db()
        self.app_context.pop()
        shutil.rmtree(self.temp_instance, ignore_errors=True)

    def _login(self, user):
        from flask import g
        g.pop('_login_user', None)
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.user_id)
            sess['_fresh'] = True
            if getattr(user, 'is_superadmin', False):
                from app import stamp_superadmin_auth_session
                stamp_superadmin_auth_session(sess)
            else:
                sess.pop('superadmin_auth_at', None)

    def _logout(self):
        from flask import g
        g.pop('_login_user', None)
        with self.client.session_transaction() as sess:
            sess.clear()

    def _upload_via_route(self, apartment_id, files_spec, **extra_fields):
        data = {'apartment_id': str(apartment_id)}
        data.update(extra_fields)
        data['images'] = files_spec
        return self.client.post(
            '/admin/apartments/gallery',
            data=data,
            content_type='multipart/form-data',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )

    # -------------------------------------------------------------------------
    # 1. CUSTOMER GALLERY VISIBILITY, ORDERING, LAYOUTS & CACHE REVALIDATION
    # -------------------------------------------------------------------------
    def test_01_customer_gallery_published_only_ordering_layouts_and_cache_revalidation(self):
        # 0 published images: fallback renders gracefully
        resp0 = self.client.get(f'/apartments/{self.room_a.apartment_id}')
        self.assertEqual(resp0.status_code, 200)
        html0 = resp0.get_data(as_text=True)
        self.assertIn('images/apartments/default.jpg', html0)
        self.assertNotIn('See All Photos', html0)

        # Upload 1 unpublished draft + 6 published photos to room_a, plus 1 published photo to room_b
        self._login(self.admin_ok)
        r_draft = self._upload_via_route(
            self.room_a.apartment_id,
            [(io.BytesIO(_make_image_bytes(color=(10, 10, 10))), 'secret_draft.jpg')],
            category='bedroom',
            caption='SECRET_UNPUBLISHED_DRAFT',
            is_published='0'
        )
        self.assertEqual(r_draft.status_code, 200)
        draft_id = r_draft.get_json()['image_ids'][0]

        # Draft must NOT be stored under app/static/
        draft_obj = ApartmentImage.query.get(draft_id)
        self.assertTrue(draft_obj.image_url.startswith('private/properties/'))
        self.assertFalse(os.path.exists(os.path.join(self.app.root_path, 'static', draft_obj.image_url)))

        # Customer must get 404 (no-store) for unpublished image & nonexistent image
        self._logout()
        r_unpub = self.client.get(f'/apartments/images/{draft_id}')
        self.assertEqual(r_unpub.status_code, 404)
        self.assertIn('no-store', r_unpub.headers.get('Cache-Control', ''))
        r_missing = self.client.get('/apartments/images/999999')
        self.assertEqual(r_missing.status_code, 404)

        # Upload room_b photo to verify strict room scoping
        self._login(self.admin_ok)
        r_rb = self._upload_via_route(
            self.room_b.apartment_id,
            [(io.BytesIO(_make_image_bytes(color=(99, 99, 99))), 'room_b_only.jpg')],
            category='kitchen',
            caption='ROOM_B_EXCLUSIVE_PHOTO',
            is_published='1'
        )
        self.assertEqual(r_rb.status_code, 200)

        # Test responsive layout classes for 1, 2, 4, 5, and 6 published photos
        cats = ['bedroom', 'kitchen', 'bathroom', 'sitting_room', 'other', 'bedroom']
        pub_ids = []
        for idx, cat in enumerate(cats, start=1):
            r_up = self._upload_via_route(
                self.room_a.apartment_id,
                [(io.BytesIO(_make_image_bytes(color=(idx * 30, 80, 120))), f'pub_{idx}.jpg')],
                category=cat,
                caption=f'Published Photo {idx}',
                is_published='1'
            )
            self.assertEqual(r_up.status_code, 200)
            pub_ids.append(r_up.get_json()['image_ids'][0])

            if idx in (1, 2, 4, 5, 6):
                self._logout()
                html = self.client.get(f'/apartments/{self.room_a.apartment_id}').get_data(as_text=True)
                expected_cls = 'tha-count-5plus' if idx >= 5 else f'tha-count-{idx}'
                self.assertIn(expected_cls, html)
                self.assertIn(f'See All Photos ({idx})', html)
                self.assertNotIn('SECRET_UNPUBLISHED_DRAFT', html)
                self.assertNotIn('ROOM_B_EXCLUSIVE_PHOTO', html)
                if idx == 6:
                    self.assertIn('+1 more', html)
                self._login(self.admin_ok)

        # Verify cover selection & deterministic ordering (set pub_ids[2] as cover -> appears first)
        r_cov = self.client.post(
            f'/admin/apartments/images/{pub_ids[2]}/set_cover',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_cov.status_code, 200)
        reloaded = Apartment.query.get(self.room_a.apartment_id)
        self.assertEqual(reloaded.published_images[0].image_id, pub_ids[2])
        self.assertEqual(sum(1 for i in reloaded.images if i.is_cover), 1)

        # Verify homepage & list cards render published private cover URL cleanly (starts with http)
        self._logout()
        r_home = self.client.get('/')
        self.assertEqual(r_home.status_code, 200)
        self.assertIn(f'/apartments/images/{pub_ids[2]}', r_home.get_data(as_text=True))

        # Verify ETag + 304 revalidation + immediate 404 cache invalidation after unpublishing
        r_img = self.client.get(f'/apartments/images/{pub_ids[5]}')
        self.assertEqual(r_img.status_code, 200)
        etag_before = r_img.headers.get('ETag')
        self.assertTrue(etag_before)
        self.assertIn('must-revalidate', r_img.headers.get('Cache-Control', ''))

        r_304 = self.client.get(f'/apartments/images/{pub_ids[5]}', headers={'If-None-Match': etag_before})
        self.assertEqual(r_304.status_code, 304)

        # Unpublish pub_ids[5] (still leaves 5 published photos >= 5): public delivery MUST immediately return 404
        self._login(self.admin_ok)
        r_unpub_ok = self.client.post(
            f'/admin/apartments/images/{pub_ids[5]}/update',
            data={'is_published': '0'},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_unpub_ok.status_code, 200)

        self._logout()
        r_revoked = self.client.get(f'/apartments/images/{pub_ids[5]}', headers={'If-None-Match': etag_before})
        self.assertEqual(r_revoked.status_code, 404)
        self.assertIn('no-store', r_revoked.headers.get('Cache-Control', ''))

    # -------------------------------------------------------------------------
    # 2. UPLOAD VALIDATION, SECURITY, REPLACE, REORDER, COVER, LEGACY UNPUBLISH
    # -------------------------------------------------------------------------
    def test_02_upload_validation_replace_reorder_cover_and_legacy_static_unpublish(self):
        self._login(self.admin_ok)

        # Invalid extension (.svg)
        r_ext = self._upload_via_route(
            self.room_b.apartment_id,
            [(io.BytesIO(b'<svg></svg>'), 'evil.svg')]
        )
        self.assertEqual(r_ext.status_code, 400)

        # Spoofed MIME / HTML masquerading as .jpg
        r_spoof = self._upload_via_route(
            self.room_b.apartment_id,
            [(io.BytesIO(b'<html><script>alert(1)</script></html>'), 'fake.jpg', 'image/jpeg')]
        )
        self.assertEqual(r_spoof.status_code, 400)

        # Corrupt truncated image bytes
        r_corrupt = self._upload_via_route(
            self.room_b.apartment_id,
            [(io.BytesIO(b'\xff\xd8\xff\xe0corruptbytes'), 'broken.jpg', 'image/jpeg')]
        )
        self.assertEqual(r_corrupt.status_code, 400)

        # Oversized image (> 8 MB)
        oversized = b'\xff\xd8\xff' + (b'0' * (8 * 1024 * 1024 + 100))
        r_big = self._upload_via_route(
            self.room_b.apartment_id,
            [(io.BytesIO(oversized), 'huge.jpg', 'image/jpeg')]
        )
        self.assertEqual(r_big.status_code, 400)

        # Zero DB rows and zero orphaned files on disk after rejected uploads
        self.assertEqual(ApartmentImage.query.filter_by(apartment_id=self.room_b.apartment_id).count(), 0)
        priv_dir = os.path.join(self.temp_instance, 'private_uploads', 'properties')
        if os.path.exists(priv_dir):
            self.assertEqual(os.listdir(priv_dir), [])

        # Multi-file upload (PNG + WEBP + JPEG)
        r_multi = self._upload_via_route(
            self.room_b.apartment_id,
            [
                (io.BytesIO(_make_image_bytes(fmt='PNG', color=(20, 120, 200))), 'one.png'),
                (io.BytesIO(_make_image_bytes(fmt='WEBP', color=(200, 120, 20))), 'two.webp'),
                (io.BytesIO(_make_image_bytes(fmt='JPEG', color=(40, 200, 90))), 'three.jpeg'),
            ],
            is_published='0'
        )
        self.assertEqual(r_multi.status_code, 200)
        ids = r_multi.get_json()['image_ids']
        self.assertEqual(len(ids), 3)

        # Unpublished photo CANNOT be set as cover
        r_bad_cov = self.client.post(
            f'/admin/apartments/images/{ids[0]}/set_cover',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_bad_cov.status_code, 400)

        # Admin preview works for unpublished photo with private/no-store headers
        r_prev = self.client.get(f'/admin/apartments/images/{ids[0]}/preview')
        self.assertEqual(r_prev.status_code, 200)
        self.assertIn('no-store', r_prev.headers.get('Cache-Control', ''))
        self.assertIn('private', r_prev.headers.get('Cache-Control', ''))

        # Category, caption, and publish update
        r_upd = self.client.post(
            f'/admin/apartments/images/{ids[0]}/update',
            data={'category': 'sitting_room', 'caption': 'Main Executive Lounge', 'is_published': '1'},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_upd.status_code, 200)
        img0 = ApartmentImage.query.get(ids[0])
        self.assertEqual(img0.category, 'sitting_room')
        self.assertEqual(img0.caption, 'Main Executive Lounge')
        self.assertTrue(img0.is_published)
        self.assertTrue(img0.is_cover)  # Auto-promoted as sole published cover

        # Replace photograph: preserves metadata, changes version_token & file, deletes old file
        old_rel = img0.image_url
        old_abs = ApartmentService.resolve_image_disk_path(old_rel)
        old_ver = img0.version_token
        self.assertTrue(os.path.exists(old_abs))

        r_rep = self.client.post(
            f'/admin/apartments/images/{ids[0]}/replace',
            data={'image': (io.BytesIO(_make_image_bytes(fmt='PNG', color=(250, 210, 50))), 'replacement.png')},
            content_type='multipart/form-data',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_rep.status_code, 200)
        img0_after = ApartmentImage.query.get(ids[0])
        self.assertEqual(img0_after.category, 'sitting_room')
        self.assertEqual(img0_after.caption, 'Main Executive Lounge')
        self.assertTrue(img0_after.is_published)
        self.assertTrue(img0_after.is_cover)
        self.assertNotEqual(img0_after.image_url, old_rel)
        self.assertNotEqual(img0_after.version_token, old_ver)
        self.assertFalse(os.path.exists(old_abs))

        # Reorder within room_b & reject cross-room image ID tampering
        r_reord = self.client.post(
            f'/admin/apartments/{self.room_b.apartment_id}/images/reorder',
            json={'image_ids': [ids[2], ids[0], ids[1]]},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_reord.status_code, 200)
        self.assertEqual(ApartmentImage.query.get(ids[2]).sort_order, 1)
        self.assertEqual(ApartmentImage.query.get(ids[0]).sort_order, 2)
        self.assertEqual(ApartmentImage.query.get(ids[1]).sort_order, 3)

        # Cross-room tamper attempt MUST be rejected
        r_tamper = self.client.post(
            f'/admin/apartments/{self.room_a.apartment_id}/images/reorder',
            json={'image_ids': [ids[0]]},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_tamper.status_code, 400)

        # Legacy static upload unpublish: moves out of static/uploads/properties/ into private storage with recovery backup
        legacy_dir = os.path.join(self.app.root_path, 'static', 'uploads', 'properties')
        os.makedirs(legacy_dir, exist_ok=True)
        legacy_name = 'test_legacy_unpub_check.jpg'
        legacy_abs = os.path.join(legacy_dir, legacy_name)
        try:
            with open(legacy_abs, 'wb') as f:
                f.write(_make_image_bytes(color=(11, 22, 33)))
            legacy_img = ApartmentImage(
                apartment_id=self.room_b.apartment_id,
                uploaded_by=self.admin_ok.user_id,
                image_url=f'uploads/properties/{legacy_name}',
                is_published=True,
                is_cover=False,
                category='other',
                sort_order=99
            )
            db.session.add(legacy_img)
            db.session.commit()
            legacy_id = legacy_img.image_id

            r_unpub_leg = self.client.post(
                f'/admin/apartments/images/{legacy_id}/update',
                data={'is_published': '0'},
                headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
            )
            self.assertEqual(r_unpub_leg.status_code, 200)
            refreshed_leg = ApartmentImage.query.get(legacy_id)
            self.assertFalse(refreshed_leg.is_published)
            self.assertTrue(refreshed_leg.image_url.startswith('private/properties/'))
            self.assertFalse(os.path.exists(legacy_abs))
            recovery_file = os.path.join(self.temp_instance, 'private_uploads', 'legacy_recovery', legacy_name)
            self.assertTrue(os.path.exists(recovery_file))
        finally:
            if os.path.exists(legacy_abs):
                os.remove(legacy_abs)

        # Verify audit events recorded for upload, update, replace, reorder
        actions = {a.action for a in AuditLog.query.filter_by(module='PROPERTIES').all()}
        self.assertIn('UPLOAD_APARTMENT_IMAGE', actions)
        self.assertIn('PUBLISH_APARTMENT_IMAGE', actions)
        self.assertIn('REPLACE_APARTMENT_IMAGE', actions)
        self.assertIn('REORDER_APARTMENT_IMAGES', actions)

    # -------------------------------------------------------------------------
    # 3. PERMISSIONS, RBAC, CSRF & BOOKING DATA INTEGRITY
    # -------------------------------------------------------------------------
    def test_03_permissions_rbac_csrf_and_booking_preservation(self):
        # Seed one image on room_b via authorised admin
        self._login(self.admin_ok)
        r_up = self._upload_via_route(
            self.room_b.apartment_id,
            [(io.BytesIO(_make_image_bytes()), 'perm_test.jpg')],
            is_published='0'
        )
        img_id = r_up.get_json()['image_ids'][0]

        # 1. Anonymous denied preview & upload
        self._logout()
        self.assertEqual(self.client.get(f'/admin/apartments/images/{img_id}/preview').status_code, 302)
        self.assertEqual(
            self.client.post(
                f'/admin/apartments/images/{img_id}/delete',
                headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
            ).status_code,
            401
        )

        # 2. Customer denied
        self._login(self.customer)
        self.assertEqual(
            self.client.get(
                f'/admin/apartments/images/{img_id}/preview',
                headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
            ).status_code,
            403
        )

        # 3. Admin with can_manage_apartments=False denied + durable SECURITY AuditLog
        self._login(self.admin_no_apt)
        r_noapt = self.client.post(
            f'/admin/apartments/images/{img_id}/delete',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_noapt.status_code, 403)
        self.assertIsNotNone(AuditLog.query.filter_by(module='SECURITY', action='GALLERY_DELETE_DENIED').first())

        # 4. Inactive Admin denied
        self._login(self.admin_inactive)
        r_inact = self.client.get(
            f'/admin/apartments/images/{img_id}/preview',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_inact.status_code, 403)

        # 5. SuperAdmin override succeeds
        self._login(self.superadmin)
        self.assertEqual(self.client.get(f'/admin/apartments/images/{img_id}/preview').status_code, 200)

        # 6. CSRF enforcement check (temporarily enable WTF_CSRF_ENABLED on test app)
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            r_no_csrf = self.client.post(
                f'/admin/apartments/images/{img_id}/update',
                data={'caption': 'CSRF missing'},
                headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
            )
            self.assertEqual(r_no_csrf.status_code, 400)
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False

        # 7. Deleting all photos on a room does NOT affect existing Booking records
        booking = Booking(
            apartment_id=self.room_b.apartment_id,
            check_in=date.today() + timedelta(days=10),
            check_out=date.today() + timedelta(days=12),
            guest_count=2,
            total_price=300000.00,
            final_amount=300000.00,
            caution_fee=50000.00,
            caution_fee_amount=50000.00,
            total_amount=350000.00,
            booking_ref='THA-GAL-BK01',
            status='confirmed',
            payment_status='VERIFIED',
            guest_name='Booking Preservation Guest',
            guest_email='bp@test.com',
            guest_phone='08011112222'
        )
        db.session.add(booking)
        db.session.commit()
        bk_id = booking.booking_id

        r_del = self.client.post(
            f'/admin/apartments/images/{img_id}/delete',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_del.status_code, 200)
        preserved_bk = Booking.query.get(bk_id)
        self.assertIsNotNone(preserved_bk)
        self.assertEqual(preserved_bk.booking_ref, 'THA-GAL-BK01')
        self.assertEqual(preserved_bk.status, 'confirmed')

    # -------------------------------------------------------------------------
    # 4. FIVE-PHOTOGRAPH PUBLICATION POLICY & EMERGENCY OVERRIDE
    # -------------------------------------------------------------------------
    def test_04_five_photograph_publication_policy_advisories_and_emergency_override(self):
        self._login(self.superadmin)

        # 1. New room submitted via /superadmin/add-property with status='available' & only 2 photos -> auto-saved as DRAFT
        r_new_2 = self.client.post(
            '/superadmin/add-property',
            data={
                'title': 'New Suite Under Five Photos',
                'description': 'Luxury suite description preserved.',
                'category_id': str(self.cat.category_id),
                'price_per_night': '175000.00',
                'bedrooms': '2',
                'bathrooms': '2',
                'capacity': '4',
                'status': 'available',
                'images': [
                    (io.BytesIO(_make_image_bytes(color=(10, 50, 90))), 'n1.jpg'),
                    (io.BytesIO(_make_image_bytes(color=(20, 60, 100))), 'n2.jpg'),
                ]
            },
            content_type='multipart/form-data'
        )
        self.assertEqual(r_new_2.status_code, 302)
        new_draft_apt = Apartment.query.filter_by(title='New Suite Under Five Photos').first()
        self.assertIsNotNone(new_draft_apt)
        self.assertEqual(new_draft_apt.status, 'draft')
        self.assertEqual(len(new_draft_apt.published_images), 2)

        # Transitioning draft -> available with only 2 published photos MUST be blocked
        r_pub_fail = self.client.post(
            f'/superadmin/apartments/{new_draft_apt.apartment_id}/availability',
            data={'status': 'available'},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_pub_fail.status_code, 400)
        self.assertEqual(Apartment.query.get(new_draft_apt.apartment_id).status, 'draft')
        self.assertIsNotNone(AuditLog.query.filter_by(action='PUBLISH_APARTMENT_REJECTED').first())

        # 2. New room submitted with 5 valid photos (even all 'other' -> category missing is ADVISORY, not blocker!)
        r_new_5 = self.client.post(
            '/superadmin/add-property',
            data={
                'title': 'Compliant Five Photo Suite',
                'description': 'Ready for publication immediately.',
                'category_id': str(self.cat.category_id),
                'price_per_night': '195000.00',
                'bedrooms': '1',
                'bathrooms': '1',
                'capacity': '2',
                'status': 'available',
                'images': [
                    (io.BytesIO(_make_image_bytes(color=(i * 40, 100, 150))), f'c{i}.jpg')
                    for i in range(1, 6)
                ]
            },
            content_type='multipart/form-data'
        )
        self.assertEqual(r_new_5.status_code, 302)
        apt5 = Apartment.query.filter_by(title='Compliant Five Photo Suite').first()
        self.assertIsNotNone(apt5)
        self.assertEqual(apt5.status, 'available')
        self.assertEqual(len(apt5.published_images), 5)

        # Advisory missing categories shown, does NOT block publication
        readiness_5 = ApartmentService.get_room_publication_readiness(apt5.apartment_id)
        self.assertTrue(readiness_5['meets_minimum'])
        self.assertEqual(len(readiness_5['missing_categories']), 4)

        # 3. Existing available room_a (< 5 photos) stays available and is flagged on Admin Dashboard
        r_dash = self.client.get('/admin/')
        self.assertEqual(r_dash.status_code, 200)
        dash_html = r_dash.get_data(as_text=True)
        self.assertIn('Room Gallery &amp; Publication Readiness', dash_html)
        self.assertIn('0/5 Published', dash_html)
        self.assertEqual(Apartment.query.get(self.room_a.apartment_id).status, 'available')

        # 4. On available apt5 (exactly 5 published photos), ordinary delete & ordinary unpublish are BLOCKED
        first_img_id = apt5.published_images[0].image_id
        r_ord_del = self.client.post(
            f'/admin/apartments/images/{first_img_id}/delete',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_ord_del.status_code, 400)
        self.assertIsNotNone(ApartmentImage.query.get(first_img_id))

        r_ord_unpub = self.client.post(
            f'/admin/apartments/images/{first_img_id}/update',
            data={'is_published': '0'},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_ord_unpub.status_code, 400)
        self.assertTrue(ApartmentImage.query.get(first_img_id).is_published)

        # Replacement IS still allowed on available apt5 without dropping below 5
        r_rep_5 = self.client.post(
            f'/admin/apartments/images/{first_img_id}/replace',
            data={'image': (io.BytesIO(_make_image_bytes(color=(255, 255, 0))), 'swap.jpg')},
            content_type='multipart/form-data',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_rep_5.status_code, 200)

        # 5. Emergency override requires >= 10 char reason, fails closed if transactional audit/commit fails,
        #    and records accurate FAILED_ROLLED_BACK durable audit (zero misleading COMPLETED audit)
        r_em_short = self.client.post(
            f'/admin/apartments/images/{first_img_id}/delete',
            data={'emergency_override': '1', 'emergency_reason': 'too short'},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_em_short.status_code, 400)

        with patch.object(AuditService, 'add_audit_log', side_effect=RuntimeError('Simulated audit failure')):
            r_em_audit_fail = self.client.post(
                f'/admin/apartments/images/{first_img_id}/delete',
                data={'emergency_override': '1', 'emergency_reason': 'Guest privacy exposure in background window'},
                headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
            )
        self.assertEqual(r_em_audit_fail.status_code, 400)
        self.assertIsNotNone(ApartmentImage.query.get(first_img_id))
        self.assertIsNone(AuditLog.query.filter_by(module='SECURITY', action='EMERGENCY_REMOVE_APARTMENT_IMAGE').first())
        failed_audit = AuditLog.query.filter_by(module='SECURITY', action='EMERGENCY_REMOVE_IMAGE_FAILED').first()
        self.assertIsNotNone(failed_audit)
        self.assertIn('FAILED_ROLLED_BACK', failed_audit.description)

        # Valid emergency override succeeds, commits COMPLETED SECURITY audit atomically, and flags room non-compliant
        r_em_ok = self.client.post(
            f'/admin/apartments/images/{first_img_id}/delete',
            data={'emergency_override': '1', 'emergency_reason': 'Guest privacy exposure in background window'},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_em_ok.status_code, 200)
        self.assertIsNone(ApartmentImage.query.get(first_img_id))

        sec_audit = AuditLog.query.filter_by(module='SECURITY', action='EMERGENCY_REMOVE_APARTMENT_IMAGE').first()
        self.assertIsNotNone(sec_audit)
        self.assertIn('outcome=COMPLETED', sec_audit.description)
        self.assertIn('published_count 5 -> 4', sec_audit.description)
        self.assertIn('Guest privacy exposure', sec_audit.description)

        readiness_after = ApartmentService.get_room_publication_readiness(apt5.apartment_id)
        self.assertTrue(readiness_after['is_non_compliant_published'])
        self.assertEqual(readiness_after['published_count'], 4)

    # -------------------------------------------------------------------------
    # 5. ISOLATED MIGRATION UPGRADE / DOWNGRADE VERIFICATION
    # -------------------------------------------------------------------------
    def test_05_migration_upgrade_and_downgrade_in_isolated_sqlite(self):
        import importlib.util
        from alembic.migration import MigrationContext
        from alembic.operations import Operations
        from sqlalchemy import create_engine, inspect, text

        mig_path = os.path.join(
            PROJECT_ROOT, 'migrations', 'versions', 'c3d4e5f6a7b8_extend_apartment_images_gallery.py'
        )
        self.assertTrue(os.path.isfile(mig_path))
        spec = importlib.util.spec_from_file_location('mig_gallery_test', mig_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        self.assertEqual(mod.revision, 'c3d4e5f6a7b8')
        self.assertEqual(mod.down_revision, 'b2c3d4e5f6a7')

        iso_db = os.path.join(self.temp_instance, 'migration_verify.db')
        engine = create_engine(f'sqlite:///{iso_db}')
        try:
            with engine.begin() as conn:
                conn.execute(text(
                    "CREATE TABLE apartment_images ("
                    "image_id INTEGER PRIMARY KEY, "
                    "apartment_id INTEGER NOT NULL, "
                    "uploaded_by INTEGER, "
                    "image_url VARCHAR(255) NOT NULL, "
                    "is_cover BOOLEAN DEFAULT 0, "
                    "caption VARCHAR(150), "
                    "sort_order INTEGER DEFAULT 0, "
                    "upload_date DATETIME)"
                ))
                conn.execute(text(
                    "INSERT INTO apartment_images (image_id, apartment_id, image_url, is_cover, sort_order) "
                    "VALUES (1, 10, 'images/apartments/living_room.jpg', 1, 1)"
                ))

            with engine.begin() as conn:
                ctx = MigrationContext.configure(conn)
                with Operations.context(ctx):
                    mod.upgrade()

                insp = inspect(conn)
                cols = {c['name'] for c in insp.get_columns('apartment_images')}
                idxs = {i['name'] for i in insp.get_indexes('apartment_images')}
                self.assertIn('category', cols)
                self.assertIn('is_published', cols)
                self.assertIn('updated_at', cols)
                self.assertIn('ix_apartment_images_apt_pub_order', idxs)

                row = conn.execute(text(
                    "SELECT image_url, category, is_published FROM apartment_images WHERE image_id = 1"
                )).fetchone()
                self.assertEqual(row[0], 'images/apartments/living_room.jpg')
                self.assertEqual(row[1], 'other')
                self.assertIn(row[2], (1, True))

            with engine.begin() as conn:
                ctx = MigrationContext.configure(conn)
                with Operations.context(ctx):
                    mod.downgrade()

                insp_down = inspect(conn)
                cols_down = {c['name'] for c in insp_down.get_columns('apartment_images')}
                idxs_down = {i['name'] for i in insp_down.get_indexes('apartment_images')}
                self.assertNotIn('category', cols_down)
                self.assertNotIn('is_published', cols_down)
                self.assertNotIn('updated_at', cols_down)
                self.assertNotIn('ix_apartment_images_apt_pub_order', idxs_down)

                row_after = conn.execute(text(
                    "SELECT image_url FROM apartment_images WHERE image_id = 1"
                )).fetchone()
                self.assertEqual(row_after[0], 'images/apartments/living_room.jpg')
        finally:
            engine.dispose()

    # -------------------------------------------------------------------------
    # 6. PHASE 2C: PERSISTENT VOLUME VERIFICATION, FAIL-CLOSED, /HEALTH vs /READY, ATOMIC ERRORS
    # -------------------------------------------------------------------------
    def test_06_persistent_volume_fail_closed_health_ready_and_atomic_errors(self):
        import errno
        from app import _is_cli_execution

        # Seed one published private image on available room_a first
        self._login(self.admin_ok)
        r_seed = self._upload_via_route(
            self.room_a.apartment_id,
            [(io.BytesIO(_make_image_bytes(color=(30, 140, 220))), 'vol_test.jpg')],
            is_published='1'
        )
        self.assertEqual(r_seed.status_code, 200)
        img_id = r_seed.get_json()['image_ids'][0]

        # 1. Missing RAILWAY_VOLUME_MOUNT_PATH when REQUIRE_PERSISTENT_MEDIA_VOLUME=True -> fail closed
        self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = True
        self.app.config['EXPECTED_RAILWAY_VOLUME_MOUNT_PATH'] = self.temp_instance
        try:
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('RAILWAY_VOLUME_MOUNT_PATH', None)
                ok_vol, code_vol = ApartmentService.verify_persistent_media_storage(create_dirs=False)
                self.assertFalse(ok_vol)
                self.assertEqual(code_vol, 'missing_railway_volume_env')

                # Upload must fail closed without writing to ephemeral disk
                r_fail_up = self._upload_via_route(
                    self.room_a.apartment_id,
                    [(io.BytesIO(_make_image_bytes(color=(1, 2, 3))), 'ephemeral_blocked.jpg')],
                    is_published='0'
                )
                self.assertEqual(r_fail_up.status_code, 400)

                # Private image public serve & admin preview must fail closed with 503 no-store
                self._logout()
                r_pub_503 = self.client.get(f'/apartments/images/{img_id}')
                self.assertEqual(r_pub_503.status_code, 503)
                self.assertIn('no-store', r_pub_503.headers.get('Cache-Control', ''))

                self._login(self.admin_ok)
                r_prev_503 = self.client.get(f'/admin/apartments/images/{img_id}/preview')
                self.assertEqual(r_prev_503.status_code, 503)

                # /health (liveness) returns 200 with media_storage=unready (no restart loop)
                # /ready (readiness) returns 503 with status=unready and NO host path leak
                r_health = self.client.get('/health')
                self.assertEqual(r_health.status_code, 200)
                h_json = r_health.get_json()
                self.assertEqual(h_json['media_storage'], 'unready')

                r_ready = self.client.get('/ready')
                self.assertEqual(r_ready.status_code, 503)
                r_json = r_ready.get_json()
                self.assertEqual(r_json['status'], 'unready')
                self.assertEqual(r_json['media_storage'], 'unready')
                self.assertNotIn(self.temp_instance, r_ready.get_data(as_text=True))

            # 2. Writable ordinary directory (not a real mountpoint) MUST NOT pass as mounted volume
            with patch.dict(os.environ, {'RAILWAY_VOLUME_MOUNT_PATH': self.temp_instance}):
                with patch.object(ApartmentService, '_is_genuine_mountpoint', return_value=False):
                    ok_dir, code_dir = ApartmentService.verify_persistent_media_storage(create_dirs=False)
                    self.assertFalse(ok_dir)
                    self.assertEqual(code_dir, 'volume_not_mounted')

                # 3. Genuine mountpoint passes verification -> /ready returns 200
                with patch.object(ApartmentService, '_is_genuine_mountpoint', return_value=True):
                    ok_mnt, code_mnt = ApartmentService.verify_persistent_media_storage(create_dirs=True)
                    self.assertTrue(ok_mnt)
                    self.assertEqual(code_mnt, 'ready')
                    r_ready_ok = self.client.get('/ready')
                    self.assertEqual(r_ready_ok.status_code, 200)
                    self.assertEqual(r_ready_ok.get_json()['status'], 'ready')

                    # 3b. Read vs Write availability distinction:
                    #     On a genuinely mounted READ-ONLY (EROFS) volume, existing committed images
                    #     remain READABLE (200) while writes fail closed (400) and /ready returns 503.
                    with patch('tempfile.mkstemp', side_effect=OSError(errno.EROFS, 'Read-only file system')):
                        ro_read_ok, _ = ApartmentService.verify_persistent_media_storage(create_dirs=False, require_writable=False)
                        ro_write_ok, ro_write_code = ApartmentService.verify_persistent_media_storage(create_dirs=False, require_writable=True)
                        self.assertTrue(ro_read_ok)
                        self.assertFalse(ro_write_ok)
                        self.assertEqual(ro_write_code, 'read_only_filesystem')

                        self._logout()
                        r_pub_ro = self.client.get(f'/apartments/images/{img_id}')
                        self.assertEqual(r_pub_ro.status_code, 200)

                        self._login(self.admin_ok)
                        r_prev_ro = self.client.get(f'/admin/apartments/images/{img_id}/preview')
                        self.assertEqual(r_prev_ro.status_code, 200)

                        r_up_ro = self._upload_via_route(
                            self.room_a.apartment_id,
                            [(io.BytesIO(_make_image_bytes(color=(9, 8, 7))), 'blocked_ro.jpg')],
                            is_published='0'
                        )
                        self.assertEqual(r_up_ro.status_code, 400)

                        r_h_ro = self.client.get('/health')
                        self.assertEqual(r_h_ro.status_code, 200)
                        self.assertEqual(r_h_ro.get_json()['media_storage'], 'read_only')
                        self.assertEqual(r_h_ro.get_json()['media_storage_read'], 'ready')
                        self.assertEqual(r_h_ro.get_json()['media_storage_write'], 'unready')

                        r_r_ro = self.client.get('/ready')
                        self.assertEqual(r_r_ro.status_code, 503)
                        self.assertEqual(r_r_ro.get_json()['media_storage_read'], 'ready')
                        self.assertEqual(r_r_ro.get_json()['media_storage_write'], 'unready')
        finally:
            self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = False
            self.app.config['EXPECTED_RAILWAY_VOLUME_MOUNT_PATH'] = '/app/instance'

        # 3c. Non-root guard in Railway production web runtime (refuses UID 0)
        with patch.dict(os.environ, {
            'RAILWAY_ENVIRONMENT': 'production',
            'SECRET_KEY': 'unit-test-secret-key',
            'DATABASE_URL': self.app.config['SQLALCHEMY_DATABASE_URI'],
        }):
            with patch.object(os, 'geteuid', create=True, return_value=0):
                with self.assertRaises(RuntimeError) as root_ctx:
                    create_app('production')
                self.assertIn('root', str(root_ctx.exception).lower())

        # 4. Atomic write ENOSPC & EROFS handling leaves zero .tmp_ files and zero DB rows
        props_dir = os.path.join(self.temp_instance, 'private_uploads', 'properties')
        before_count = ApartmentImage.query.filter_by(apartment_id=self.room_b.apartment_id).count()
        with patch('os.replace', side_effect=OSError(errno.ENOSPC, 'No space left on device')):
            r_enospc = self._upload_via_route(
                self.room_b.apartment_id,
                [(io.BytesIO(_make_image_bytes(color=(50, 60, 70))), 'disk_full.jpg')],
                is_published='0'
            )
        self.assertEqual(r_enospc.status_code, 400)
        self.assertIn('full', r_enospc.get_json()['message'].lower())
        self.assertEqual(ApartmentImage.query.filter_by(apartment_id=self.room_b.apartment_id).count(), before_count)
        leftover_tmps = [f for f in os.listdir(props_dir) if f.startswith('.tmp_')] if os.path.isdir(props_dir) else []
        self.assertEqual(leftover_tmps, [])

        with patch('os.replace', side_effect=OSError(errno.EROFS, 'Read-only file system')):
            r_erofs = self._upload_via_route(
                self.room_b.apartment_id,
                [(io.BytesIO(_make_image_bytes(color=(51, 61, 71))), 'ro_fs.jpg')],
                is_published='0'
            )
        self.assertEqual(r_erofs.status_code, 400)
        self.assertIn('read-only', r_erofs.get_json()['message'].lower())

        # 5. CLI execution detection for Railway preDeployCommand 'python -m flask db upgrade'
        with patch.object(sys, 'argv', ['python', '-m', 'flask', 'db', 'upgrade']):
            self.assertTrue(_is_cli_execution())

    # -------------------------------------------------------------------------
    # 7. PHASE 2C: FAIL-2 (POST-COMMIT NOTIF), FAIL-3 (DRAFT ROOM EXPOSURE), FAIL-4 (DOM XSS)
    # -------------------------------------------------------------------------
    def test_07_fail2_post_commit_notification_fail3_draft_exposure_and_fail4_dom_xss(self):
        from app.services import NotificationService

        # FAIL-2: NotificationService raising after DB commit MUST NOT delete committed image files
        self._login(self.superadmin)
        with patch.object(NotificationService, 'create_notification', side_effect=RuntimeError('Simulated notification failure')):
            r_add = self.client.post(
                '/superadmin/add-property',
                data={
                    'title': 'Committed Despite Notif Failure',
                    'description': 'Files must survive notification error.',
                    'category_id': str(self.cat.category_id),
                    'price_per_night': '160000.00',
                    'bedrooms': '2',
                    'bathrooms': '2',
                    'capacity': '4',
                    'status': 'available',
                    'images': [
                        (io.BytesIO(_make_image_bytes(color=(15, 25, 35))), 'keep1.jpg'),
                        (io.BytesIO(_make_image_bytes(color=(45, 55, 65))), 'keep2.jpg'),
                    ]
                },
                content_type='multipart/form-data'
            )
        self.assertEqual(r_add.status_code, 302)
        draft_apt = Apartment.query.filter_by(title='Committed Despite Notif Failure').first()
        self.assertIsNotNone(draft_apt)
        self.assertEqual(draft_apt.status, 'draft')
        self.assertEqual(len(draft_apt.images), 2)
        for img in draft_apt.images:
            disk_path = ApartmentService.resolve_image_disk_path(img.image_url)
            self.assertTrue(disk_path and os.path.isfile(disk_path))

        # FAIL-3: Draft room detail and draft room images MUST NOT be publicly accessible
        draft_img_id = draft_apt.images[0].image_id
        self.assertEqual(draft_apt.cover_image, 'images/apartments/default.jpg')

        self._logout()
        r_draft_detail = self.client.get(f'/apartments/{draft_apt.apartment_id}')
        self.assertEqual(r_draft_detail.status_code, 404)
        self.assertIn('no-store', r_draft_detail.headers.get('Cache-Control', ''))

        r_draft_img = self.client.get(f'/apartments/images/{draft_img_id}')
        self.assertEqual(r_draft_img.status_code, 404)
        self.assertIn('no-store', r_draft_img.headers.get('Cache-Control', ''))

        # Admin preview STILL works for authorised admin on draft room images
        self._login(self.admin_ok)
        r_adm_prev = self.client.get(f'/admin/apartments/images/{draft_img_id}/preview')
        self.assertEqual(r_adm_prev.status_code, 200)
        self.assertIn('private', r_adm_prev.headers.get('Cache-Control', ''))
        self.assertIn('no-store', r_adm_prev.headers.get('Cache-Control', ''))

        # FAIL-4: Verify manage_gallery.html uses safe DOM creation (no innerHTML in preview)
        #         and safely handles malicious filename uploads
        r_gal_html = self.client.get(f'/admin/apartments/gallery?apartment_id={draft_apt.apartment_id}')
        self.assertEqual(r_gal_html.status_code, 200)
        gal_html = r_gal_html.get_data(as_text=True)
        self.assertNotIn('col.innerHTML', gal_html)
        self.assertNotIn('previewGrid.innerHTML', gal_html)
        self.assertIn('nameEl.textContent = file.name', gal_html)

        r_xss_file = self._upload_via_route(
            draft_apt.apartment_id,
            [(io.BytesIO(_make_image_bytes(color=(77, 88, 99))), '<img src=x onerror=alert(1)>.jpg')],
            category='bedroom',
            caption='<script>alert("xss")</script>',
            is_published='0'
        )
        self.assertEqual(r_xss_file.status_code, 200)
        r_gal_after = self.client.get(f'/admin/apartments/gallery?apartment_id={draft_apt.apartment_id}')
        gal_after_html = r_gal_after.get_data(as_text=True)
        self.assertNotIn('<script>alert("xss")</script>', gal_after_html)
        self.assertNotIn('<img src=x onerror=alert(1)>', gal_after_html)

    # -------------------------------------------------------------------------
    # 8. PHASE 2C: RBAC FAIL-CLOSED (MISSING ADMIN PROFILE), CROSS-ROOM OWNERSHIP & BATCH CAP
    # -------------------------------------------------------------------------
    def test_08_rbac_missing_admin_profile_cross_room_ownership_and_batch_limits(self):
        # Create an Admin-role user with NO Admin profile row (must fail closed!)
        admin_no_profile = User(
            full_name='Orphan Admin User',
            email='adm_noprofile@test.com',
            phone='08000000099',
            role_id=self.role_admin.role_id,
            status='active'
        )
        admin_no_profile.set_password('Pass@1234')
        db.session.add(admin_no_profile)
        db.session.commit()

        # Seed 1 photo on room_b via authorised admin
        self._login(self.admin_ok)
        r_up = self._upload_via_route(
            self.room_b.apartment_id,
            [(io.BytesIO(_make_image_bytes(color=(12, 34, 56))), 'room_b_owned.jpg')],
            is_published='1'
        )
        self.assertEqual(r_up.status_code, 200)
        room_b_img_id = r_up.get_json()['image_ids'][0]

        # 6.1 Missing Admin profile MUST be denied 403 across gallery routes + record SECURITY audit
        self._login(admin_no_profile)
        r_np_gal = self.client.get(
            '/admin/apartments/gallery',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_np_gal.status_code, 403)
        r_np_prev = self.client.get(
            f'/admin/apartments/images/{room_b_img_id}/preview',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_np_prev.status_code, 403)
        r_np_del = self.client.post(
            f'/admin/apartments/images/{room_b_img_id}/delete',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_np_del.status_code, 403)
        np_audit = AuditLog.query.filter_by(user_id=admin_no_profile.user_id, module='SECURITY').first()
        self.assertIsNotNone(np_audit)
        self.assertIn('missing Admin profile', np_audit.description)

        # 6.2 Cross-room apartment_id mismatch MUST be rejected on update, delete, replace, set_cover, preview
        self._login(self.admin_ok)
        wrong_apt = str(self.room_a.apartment_id)
        r_cr_upd = self.client.post(
            f'/admin/apartments/images/{room_b_img_id}/update',
            data={'apartment_id': wrong_apt, 'caption': 'Hijacked'},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_cr_upd.status_code, 400)

        r_cr_cov = self.client.post(
            f'/admin/apartments/images/{room_b_img_id}/set_cover',
            data={'apartment_id': wrong_apt},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_cr_cov.status_code, 400)

        r_cr_rep = self.client.post(
            f'/admin/apartments/images/{room_b_img_id}/replace',
            data={
                'apartment_id': wrong_apt,
                'image': (io.BytesIO(_make_image_bytes(color=(99, 11, 22))), 'swap.jpg')
            },
            content_type='multipart/form-data',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_cr_rep.status_code, 400)

        r_cr_del = self.client.post(
            f'/admin/apartments/images/{room_b_img_id}/delete',
            data={'apartment_id': wrong_apt},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_cr_del.status_code, 400)
        self.assertIsNotNone(ApartmentImage.query.get(room_b_img_id))

        r_cr_prev = self.client.get(f'/admin/apartments/images/{room_b_img_id}/preview?apartment_id={wrong_apt}')
        self.assertEqual(r_cr_prev.status_code, 404)

        self.assertIsNotNone(AuditLog.query.filter_by(module='SECURITY', action='GALLERY_CROSS_ROOM_MISMATCH').first())

        # Item 14: Multi-image upload batch cap (> MAX_GALLERY_UPLOAD_FILES rejected cleanly)
        too_many = [(io.BytesIO(_make_image_bytes(color=(i * 10, 50, 80))), f'batch_{i}.jpg') for i in range(11)]
        r_batch = self._upload_via_route(self.room_b.apartment_id, too_many, is_published='0')
        self.assertEqual(r_batch.status_code, 400)
        self.assertIn('at most', r_batch.get_json()['message'].lower())
        self.assertGreaterEqual(self.app.config.get('MAX_CONTENT_LENGTH', 0), 48 * 1024 * 1024)

    # -------------------------------------------------------------------------
    # 9. PHASE 2C: FLOOR CONCURRENCY LOCK PATH, LEGACY UNLINK ALERT & DOCKER ENTRYPOINT HYGIENE
    # -------------------------------------------------------------------------
    def test_09_floor_locking_legacy_unlink_warning_and_docker_entrypoint_hygiene(self):
        # Seed 6 published photos on available room_a
        self._login(self.admin_ok)
        img_ids = []
        for idx in range(6):
            r_up = self._upload_via_route(
                self.room_a.apartment_id,
                [(io.BytesIO(_make_image_bytes(color=(idx * 35, 90, 140))), f'fl_{idx}.jpg')],
                is_published='1'
            )
            self.assertEqual(r_up.status_code, 200)
            img_ids.append(r_up.get_json()['image_ids'][0])

        # First ordinary delete (6 -> 5) succeeds; second ordinary delete (5 -> 4) MUST be blocked
        r_del1 = self.client.post(
            f'/admin/apartments/images/{img_ids[0]}/delete',
            data={'apartment_id': str(self.room_a.apartment_id)},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_del1.status_code, 200)

        r_del2 = self.client.post(
            f'/admin/apartments/images/{img_ids[1]}/delete',
            data={'apartment_id': str(self.room_a.apartment_id)},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_del2.status_code, 400)
        self.assertEqual(ApartmentImage.query.filter_by(apartment_id=self.room_a.apartment_id, is_published=True).count(), 5)

        # 6.5 Legacy static unlink failure surfaces explicit warning without losing private copy/recovery
        legacy_dir = os.path.join(self.app.root_path, 'static', 'uploads', 'properties')
        os.makedirs(legacy_dir, exist_ok=True)
        legacy_name = 'test_legacy_unlink_warn.jpg'
        legacy_abs = os.path.join(legacy_dir, legacy_name)
        try:
            with open(legacy_abs, 'wb') as f:
                f.write(_make_image_bytes(color=(88, 77, 66)))
            leg_img = ApartmentImage(
                apartment_id=self.room_b.apartment_id,
                uploaded_by=self.admin_ok.user_id,
                image_url=f'uploads/properties/{legacy_name}',
                is_published=True,
                is_cover=False,
                category='other',
                sort_order=10
            )
            db.session.add(leg_img)
            db.session.commit()

            with patch.object(ApartmentService, '_safe_unlink_managed_file', return_value=False):
                r_warn = self.client.post(
                    f'/admin/apartments/images/{leg_img.image_id}/update',
                    data={'apartment_id': str(self.room_b.apartment_id), 'is_published': '0'},
                    headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
                )
            self.assertEqual(r_warn.status_code, 200)
            self.assertIn('cleanup required', r_warn.get_json()['message'].lower())
            self.assertTrue(os.path.isfile(os.path.join(self.temp_instance, 'private_uploads', 'legacy_recovery', legacy_name)))
        finally:
            if os.path.exists(legacy_abs):
                os.remove(legacy_abs)

        # Verify docker-entrypoint.sh LF line endings, gosu privilege drop to 10001, and no broad /app chown
        ep_path = os.path.join(PROJECT_ROOT, 'docker-entrypoint.sh')
        self.assertTrue(os.path.isfile(ep_path))
        with open(ep_path, 'rb') as ep_f:
            ep_bytes = ep_f.read()
        self.assertNotIn(b'\r\n', ep_bytes)
        ep_text = ep_bytes.decode('utf-8')
        self.assertIn('exec gosu 10001:10001 "$@"', ep_text)
        self.assertNotIn('chown -R 10001:10001 /app\n', ep_text)
        self.assertNotIn('0777', ep_text)

    # -------------------------------------------------------------------------
    # 10. BATCH A (STAGE 1): RAILWAY CONFIG & STORAGE ENFORCEMENT HARDENING
    # -------------------------------------------------------------------------
    def test_10_batch_a_railway_config_and_storage_enforcement(self):
        from config import ProductionConfig

        iso_db_uri = self.app.config['SQLALCHEMY_DATABASE_URI']

        # 1. ProductionConfig explicit defaults
        self.assertEqual(ProductionConfig.FLASK_ENV, 'production')
        self.assertIs(ProductionConfig.MAIL_SUPPRESS_SEND, False)

        # 2. Railway production web runtime MUST refuse create_app('testing')
        base_railway_env = {
            'RAILWAY_ENVIRONMENT': 'production',
            'SECRET_KEY': 'unit-test-secret-key',
            'DATABASE_URL': iso_db_uri,
            'STORAGE_BACKEND': 'local',
        }
        with patch.dict(os.environ, base_railway_env, clear=False):
            with patch.object(sys, 'argv', ['gunicorn', '--config', 'gunicorn.conf.py', 'app:create_app()']):
                with self.assertRaises(RuntimeError) as testing_ctx:
                    create_app('testing')
                self.assertIn('testingconfig', str(testing_ctx.exception).lower())

        # 3. Railway web runtime + REQUIRE_PERSISTENT_MEDIA_VOLUME='false' -> enforced True for local storage
        with patch.dict(os.environ, {**base_railway_env, 'REQUIRE_PERSISTENT_MEDIA_VOLUME': 'false'}, clear=False):
            with patch.object(sys, 'argv', ['gunicorn', '--config', 'gunicorn.conf.py', 'app:create_app()']):
                with patch.object(os, 'geteuid', create=True, return_value=10001):
                    with patch.object(ProductionConfig, 'SQLALCHEMY_ENGINE_OPTIONS', {}):
                        prod_app_false = create_app()
                        self.assertEqual(prod_app_false.config['FLASK_ENV'], 'production')
                        self.assertIs(prod_app_false.config['MAIL_SUPPRESS_SEND'], False)
                        self.assertIs(prod_app_false.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'], True)

        # 4. Railway web runtime + empty REQUIRE_PERSISTENT_MEDIA_VOLUME='' -> enforced True for local storage
        with patch.dict(os.environ, {**base_railway_env, 'REQUIRE_PERSISTENT_MEDIA_VOLUME': ''}, clear=False):
            with patch.object(sys, 'argv', ['gunicorn', '--config', 'gunicorn.conf.py', 'app:create_app()']):
                with patch.object(os, 'geteuid', create=True, return_value=10001):
                    with patch.object(ProductionConfig, 'SQLALCHEMY_ENGINE_OPTIONS', {}):
                        prod_app_empty = create_app()
                        self.assertIs(prod_app_empty.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'], True)

        # 5. Railway web runtime + STORAGE_BACKEND='s3' preserves S3 configuration cleanly
        with patch.dict(os.environ, {**base_railway_env, 'STORAGE_BACKEND': 's3'}, clear=False):
            os.environ.pop('REQUIRE_PERSISTENT_MEDIA_VOLUME', None)
            with patch.object(sys, 'argv', ['gunicorn', '--config', 'gunicorn.conf.py', 'app:create_app()']):
                with patch.object(os, 'geteuid', create=True, return_value=10001):
                    with patch.object(ProductionConfig, 'SQLALCHEMY_ENGINE_OPTIONS', {}):
                        prod_app_s3 = create_app()
                        self.assertEqual(prod_app_s3.config['STORAGE_BACKEND'], 's3')
                        self.assertIs(prod_app_s3.config['IS_RAILWAY_RUNTIME'], True)

        # 6. Railway CLI / preDeployCommand ('python -m flask db upgrade') preserves CLI exemptions
        with patch.dict(os.environ, {**base_railway_env, 'REQUIRE_PERSISTENT_MEDIA_VOLUME': 'true'}, clear=False):
            with patch.object(sys, 'argv', ['python', '-m', 'flask', 'db', 'upgrade']):
                with patch.object(os, 'geteuid', create=True, return_value=0):
                    with patch.object(ProductionConfig, 'SQLALCHEMY_ENGINE_OPTIONS', {}):
                        cli_app = create_app()
                        self.assertIs(cli_app.config['IS_RAILWAY_RUNTIME'], True)
                        self.assertIs(cli_app.config['IS_CLI_EXECUTION'], True)
                        self.assertIs(cli_app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'], False)
                        self.assertEqual(cli_app.config['FLASK_ENV'], 'production')

    def test_11_migration_cli_detection_entrypoint_and_root_guard(self):
        from app import _is_cli_execution
        from config import ProductionConfig

        iso_db_uri = self.app.config['SQLALCHEMY_DATABASE_URI']

        # 1. Real Python `python -m flask ...` sys.argv structure (POSIX & Windows)
        for cli_argv in (
            ['/usr/local/lib/python3.12/site-packages/flask/__main__.py', 'db', 'upgrade'],
            ['C:\\venv\\Lib\\site-packages\\flask\\__main__.py', 'db', 'upgrade'],
            ['/usr/local/bin/flask', 'db', 'upgrade'],
            ['C:\\venv\\Scripts\\flask.exe', 'init-db'],
            ['python', '-m', 'flask', 'db', 'upgrade'],
            ['/usr/local/lib/python3.12/site-packages/flask/__main__.py', 'expire-stale-bookings'],
        ):
            with patch.object(sys, 'argv', cli_argv):
                self.assertTrue(_is_cli_execution(), f"Expected CLI detection for {cli_argv}")

        # 2. Non-CLI & web-server invocations MUST NOT be misclassified as CLI
        for non_cli_argv in (
            ['gunicorn', '--config', 'gunicorn.conf.py', 'app:create_app()'],
            ['/usr/local/lib/python3.12/site-packages/flask/__main__.py', 'run'],
            ['/usr/local/bin/flask', 'run', '--host=0.0.0.0'],
            ['/usr/local/lib/python3.12/site-packages/otherpkg/__main__.py', 'db', 'upgrade'],
            ['/app/db/wsgi.py'],
        ):
            with patch.object(sys, 'argv', non_cli_argv):
                self.assertFalse(_is_cli_execution(), f"Must NOT classify {non_cli_argv} as CLI")

        # 3. Root web-runtime execution remains strictly blocked (both local & S3)
        base_railway_env = {
            'RAILWAY_ENVIRONMENT': 'production',
            'SECRET_KEY': 'unit-test-secret-key',
            'DATABASE_URL': iso_db_uri,
            'STORAGE_BACKEND': 's3',
        }
        with patch.dict(os.environ, base_railway_env, clear=False):
            with patch.object(sys, 'argv', ['gunicorn', '--config', 'gunicorn.conf.py', 'app:create_app()']):
                with patch.object(os, 'geteuid', create=True, return_value=0):
                    with patch.object(ProductionConfig, 'SQLALCHEMY_ENGINE_OPTIONS', {}):
                        with self.assertRaises(RuntimeError) as root_ctx:
                            create_app('production')
                        self.assertIn('root', str(root_ctx.exception).lower())

            # 4. Non-root web-runtime execution (UID 10001) remains permitted
            with patch.object(sys, 'argv', ['gunicorn', '--config', 'gunicorn.conf.py', 'app:create_app()']):
                with patch.object(os, 'geteuid', create=True, return_value=10001):
                    with patch.object(ProductionConfig, 'SQLALCHEMY_ENGINE_OPTIONS', {}):
                        with patch.object(ApartmentService, 'verify_persistent_media_storage', return_value=(True, 'ready')) as mock_probe:
                            web_app = create_app('production')
                            self.assertIs(web_app.config['IS_CLI_EXECUTION'], False)
                            self.assertEqual(mock_probe.call_count, 1)

            # 5. Real `python -m flask db upgrade` argv skips startup S3 probe & works as UID 10001 or 0
            for uid_val in (10001, 0):
                with patch.object(sys, 'argv', ['/usr/local/lib/python3.12/site-packages/flask/__main__.py', 'db', 'upgrade']):
                    with patch.object(os, 'geteuid', create=True, return_value=uid_val):
                        with patch.object(ProductionConfig, 'SQLALCHEMY_ENGINE_OPTIONS', {}):
                            with patch.object(ApartmentService, 'verify_persistent_media_storage') as mock_cli_probe:
                                cli_app = create_app('production')
                                self.assertIs(cli_app.config['IS_CLI_EXECUTION'], True)
                                self.assertIs(cli_app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'], False)
                                self.assertEqual(mock_cli_probe.call_count, 0)

        # 6. railway.toml preDeployCommand is a string wrapping migration with docker-entrypoint.sh & entrypoint drops to 10001:10001
        import tomllib
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
        with open(os.path.join(repo_root, 'railway.toml'), 'rb') as toml_fh:
            railway_cfg = tomllib.load(toml_fh)
        pre_deploy = railway_cfg.get('deploy', {}).get('preDeployCommand')
        self.assertIsInstance(pre_deploy, str)
        self.assertEqual(
            pre_deploy,
            '/usr/local/bin/docker-entrypoint.sh python -m flask db upgrade',
        )
        entrypoint_txt = open(os.path.join(repo_root, 'docker-entrypoint.sh'), encoding='utf-8').read()
        self.assertIn('exec gosu 10001:10001 "$@"', entrypoint_txt)

    def test_12_eight_image_gallery_capacity_and_ninth_image_rejection(self):
        self.assertEqual(ApartmentService.MAX_IMAGES_PER_APARTMENT, 8)
        self._login(self.admin_ok)

        uploaded_ids = []
        for idx in range(1, 9):
            r_up = self._upload_via_route(
                self.room_a.apartment_id,
                [(io.BytesIO(_make_image_bytes(color=(idx * 25, 70, 130))), f'cap_{idx}.jpg')],
                category='other',
                caption=f'Interior Shot {idx}',
                is_published='1'
            )
            self.assertEqual(r_up.status_code, 200, f"Upload #{idx} failed: {r_up.get_data(as_text=True)}")
            uploaded_ids.append(r_up.get_json()['image_ids'][0])

            # Confirm 5, 6, 7, and 8 images all save and display cleanly on customer detail page
            if idx in (5, 6, 7, 8):
                self._logout()
                detail_resp = self.client.get(f'/apartments/{self.room_a.apartment_id}')
                self.assertEqual(detail_resp.status_code, 200)
                detail_html = detail_resp.get_data(as_text=True)
                self.assertIn(f'See All Photos ({idx})', detail_html)
                self.assertIn(f'1 / {idx}', detail_html)
                for img_id in uploaded_ids:
                    self.assertIn(f'/apartments/images/{img_id}', detail_html)
                if idx > 5:
                    self.assertIn(f'+{idx - 5} more', detail_html)
                    self.assertIn(f'View all {idx} photos', detail_html)
                self._login(self.admin_ok)

        # Admin gallery page displays 8/8 capacity cleanly
        admin_gal_html = self.client.get(f'/admin/apartments/gallery?apartment_id={self.room_a.apartment_id}').get_data(as_text=True)
        self.assertIn('8/8', admin_gal_html)

        # Adding a 9th image via admin route MUST be rejected without altering existing 8 images
        r_ninth = self._upload_via_route(
            self.room_a.apartment_id,
            [(io.BytesIO(_make_image_bytes(color=(220, 40, 40))), 'ninth.jpg')],
            category='other',
            caption='Ninth Shot Rejected',
            is_published='1'
        )
        self.assertEqual(r_ninth.status_code, 400)
        ninth_json = r_ninth.get_json()
        self.assertFalse(ninth_json['success'])
        self.assertIn('8', ninth_json['message'])
        self.assertEqual(ApartmentImage.query.filter_by(apartment_id=self.room_a.apartment_id).count(), 8)

        # Direct service calls for a 9th image MUST also be rejected cleanly
        svc = ApartmentService()
        svc_img, svc_err = svc.add_apartment_image(
            apartment_id=self.room_a.apartment_id,
            image_url='private/properties/should_not_save.jpg',
            user_id=self.admin_ok.user_id,
            is_published=True
        )
        self.assertIsNone(svc_img)
        self.assertIn('8', svc_err)
        self.assertEqual(ApartmentImage.query.filter_by(apartment_id=self.room_a.apartment_id).count(), 8)

        # Replacing one of the 8 existing images in-place still works
        r_rep = self.client.post(
            f'/admin/apartments/images/{uploaded_ids[0]}/replace',
            data={
                'apartment_id': str(self.room_a.apartment_id),
                'image': (io.BytesIO(_make_image_bytes(color=(15, 200, 120))), 'replaced_eighth.jpg')
            },
            content_type='multipart/form-data',
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(r_rep.status_code, 200)
        self.assertEqual(ApartmentImage.query.filter_by(apartment_id=self.room_a.apartment_id).count(), 8)

        # Batch upload exceeding remaining capacity (e.g. 9 images on empty room_b, or 2 when 7 exist) MUST reject cleanly
        r_batch_9 = self._upload_via_route(
            self.room_b.apartment_id,
            [(io.BytesIO(_make_image_bytes(color=(i * 20, 60, 110))), f'b9_{i}.jpg') for i in range(9)],
            is_published='0'
        )
        self.assertEqual(r_batch_9.status_code, 400)
        self.assertFalse(r_batch_9.get_json()['success'])
        self.assertEqual(ApartmentImage.query.filter_by(apartment_id=self.room_b.apartment_id).count(), 0)

        # Upload 7 to room_b, then reject batch of 2 (total would be 9 > 8)
        r_batch_7 = self._upload_via_route(
            self.room_b.apartment_id,
            [(io.BytesIO(_make_image_bytes(color=(i * 25, 80, 100))), f'b7_{i}.jpg') for i in range(7)],
            is_published='1'
        )
        self.assertEqual(r_batch_7.status_code, 200)
        self.assertEqual(ApartmentImage.query.filter_by(apartment_id=self.room_b.apartment_id).count(), 7)

        r_batch_over = self._upload_via_route(
            self.room_b.apartment_id,
            [(io.BytesIO(_make_image_bytes(color=(i * 30, 90, 120))), f'over_{i}.jpg') for i in range(2)],
            is_published='1'
        )
        self.assertEqual(r_batch_over.status_code, 400)
        self.assertIn('1 slot', r_batch_over.get_json()['message'])
        self.assertEqual(ApartmentImage.query.filter_by(apartment_id=self.room_b.apartment_id).count(), 7)

        # SuperAdmin add-property with 9 images is rejected without creating a 9-image property
        self._login(self.superadmin)
        r_sa_9 = self.client.post(
            '/superadmin/add-property',
            data={
                'title': 'Nine Image Property Rejected',
                'description': 'Should fail validation for 9 images.',
                'category_id': str(self.cat.category_id),
                'price_per_night': '200000.00',
                'bedrooms': '2',
                'bathrooms': '2',
                'capacity': '4',
                'status': 'available',
                'images': [
                    (io.BytesIO(_make_image_bytes(color=(i * 22, 100, 140))), f'sa_{i}.jpg')
                    for i in range(9)
                ]
            },
            content_type='multipart/form-data'
        )
        self.assertEqual(r_sa_9.status_code, 200)
        self.assertIsNone(Apartment.query.filter_by(title='Nine Image Property Rejected').first())
        self.assertIn('at most 8 images', r_sa_9.get_data(as_text=True).lower())

    def test_10_lightbox_and_mobile_gallery_no_empty_src_and_per_slide_fallback(self):
        import re
        import subprocess

        self._login(self.admin_ok)
        r_up = self._upload_via_route(
            self.room_a.apartment_id,
            [
                (io.BytesIO(_make_image_bytes(color=(10, 40, 180))), 'slide1.jpg'),
                (io.BytesIO(_make_image_bytes(color=(40, 180, 60))), 'slide2.jpg'),
                (io.BytesIO(_make_image_bytes(color=(180, 90, 20))), 'slide3.jpg'),
            ],
            is_published='1'
        )
        self.assertEqual(r_up.status_code, 200)
        self._logout()

        resp = self.client.get(f'/apartments/{self.room_a.apartment_id}')
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        lb_match = re.search(r'<img\s+id="lightboxImg"[^>]+>', html)
        mb_match = re.search(r'<img\s+id="mobileGalleryImg"[^>]+>', html)
        self.assertIsNotNone(lb_match)
        self.assertIsNotNone(mb_match)
        lb_tag = lb_match.group(0)
        mb_tag = mb_match.group(0)

        self.assertNotIn('src=""', lb_tag)
        self.assertIn('src="/apartments/images/', lb_tag)
        self.assertNotIn('this.onerror=null', lb_tag)
        self.assertNotIn('this.onerror=null', mb_tag)

        # Extract the DOMContentLoaded script block from detail.html
        scripts = re.findall(r'<script>(.*?)</script>', html, re.S)
        gallery_script = next((s for s in scripts if 'assignGalleryImageSrc' in s), None)
        self.assertIsNotNone(gallery_script)

        # Verify Node runtime slide navigation & per-slide fallback recovery
        node_test = """
const assert = require('assert');
function makeClassList(init = []) {
  const s = new Set(init);
  return {
    add: (...c) => c.forEach(x => s.add(x)),
    remove: (...c) => c.forEach(x => s.delete(x)),
    toggle: (c, force) => force === undefined ? (s.has(c) ? s.delete(c) : s.add(c)) : (force ? s.add(c) : s.delete(c)),
    contains: c => s.has(c),
  };
}
function makeImg(initialSrc) {
  const el = {
    src: initialSrc,
    alt: '',
    dataset: {},
    classList: makeClassList(),
    listeners: {},
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
    triggerError() {
      if (!this.dataset.fallbackApplied) {
        this.dataset.fallbackApplied = '1';
        this.src = '/static/images/apartments/default.jpg';
      }
    }
  };
  return el;
}
function makeEl(id, extra = {}) {
  return Object.assign({
    id,
    value: '',
    min: '',
    textContent: '',
    innerHTML: '',
    disabled: false,
    classList: makeClassList(id === 'galleryLightboxModal' ? ['d-none'] : []),
    listeners: {},
    dataset: {},
    attributes: {},
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
    click() { (this.listeners['click'] || []).forEach(fn => fn.call(this, { stopPropagation() {} })); },
    getAttribute(k) { return this.attributes[k] || null; },
    focus() {},
    scrollIntoView() {},
  }, extra);
}
const urls = Array.from(HTML_URLS);
const lightboxImg = makeImg(urls[0]);
const mobileImg = makeImg(urls[0]);
const elems = {
  galleryLightboxModal: makeEl('galleryLightboxModal'),
  lightboxImg,
  mobileGalleryImg: mobileImg,
  lightboxCounter: makeEl('lightboxCounter'),
  lightboxCategory: makeEl('lightboxCategory'),
  lightboxCaption: makeEl('lightboxCaption'),
  mobileGalleryCounter: makeEl('mobileGalleryCounter'),
  lightboxPrevBtn: makeEl('lightboxPrevBtn'),
  lightboxNextBtn: makeEl('lightboxNextBtn'),
  mobilePrevBtn: makeEl('mobilePrevBtn'),
  mobileNextBtn: makeEl('mobileNextBtn'),
  lightboxCloseBtn: makeEl('lightboxCloseBtn'),
  lightboxStage: makeEl('lightboxStage'),
  lightboxGridView: makeEl('lightboxGridView'),
  lightboxFilmstrip: makeEl('lightboxFilmstrip'),
  lightboxGridToggleBtn: makeEl('lightboxGridToggleBtn'),
  lightboxGridToggleLabel: makeEl('lightboxGridToggleLabel'),
};
const tile0 = makeEl('tile0', { attributes: { 'data-open-lightbox': '0' } });
let domReadyCb = null;
global.document = {
  body: { style: {} },
  activeElement: null,
  getElementById: id => elems[id] || null,
  querySelectorAll: sel => {
    if (sel === '[data-open-lightbox]') return [tile0];
    if (sel === '.tha-mobile-thumb') return [];
    if (sel === '.tha-lightbox-thumb') return [];
    if (sel === '[data-grid-index]') return [];
    return [];
  },
  addEventListener: (ev, fn) => { if (ev === 'DOMContentLoaded') domReadyCb = fn; }
};
global.Image = function() { return { src: '' }; };
"""
        urls = re.findall(r'url:\s*"([^"]+)"', gallery_script)
        self.assertEqual(len(urls), 3)
        node_script = (
            node_test.replace('HTML_URLS', __import__('json').dumps(urls))
            + "\n"
            + gallery_script
            + """
domReadyCb();
assert.strictEqual(lightboxImg.src, urls[0]);
assert.strictEqual(mobileImg.src, urls[0]);

// Open slide 0 -> simulate failure -> falls back once to default.jpg without looping
tile0.click();
assert.strictEqual(elems.galleryLightboxModal.classList.contains('d-none'), false);
lightboxImg.triggerError();
assert.strictEqual(lightboxImg.src, '/static/images/apartments/default.jpg');
assert.strictEqual(lightboxImg.dataset.fallbackApplied, '1');
lightboxImg.src = '/broken-fallback.jpg';
lightboxImg.triggerError(); // must not loop when fallbackApplied already set
assert.strictEqual(lightboxImg.src, '/broken-fallback.jpg');

// Next to slide 1 clears fallbackApplied and loads slide 1 URL cleanly
elems.lightboxNextBtn.click();
assert.strictEqual(lightboxImg.dataset.fallbackApplied, undefined);
assert.strictEqual(lightboxImg.src, urls[1]);
assert.strictEqual(elems.lightboxCounter.textContent, '2 / 3');

// Next to slide 2 -> fails -> falls back, then Prev back to slide 1 restores slide 1 URL
elems.lightboxNextBtn.click();
assert.strictEqual(lightboxImg.src, urls[2]);
lightboxImg.triggerError();
assert.strictEqual(lightboxImg.src, '/static/images/apartments/default.jpg');
elems.lightboxPrevBtn.click();
assert.strictEqual(lightboxImg.dataset.fallbackApplied, undefined);
assert.strictEqual(lightboxImg.src, urls[1]);

// Mobile gallery Next (from shared currentIndex=1 -> 2) / Prev (2 -> 1) also recovers per-slide fallback cleanly
mobileImg.triggerError();
assert.strictEqual(mobileImg.src, '/static/images/apartments/default.jpg');
elems.mobileNextBtn.click();
assert.strictEqual(mobileImg.dataset.fallbackApplied, undefined);
assert.strictEqual(mobileImg.src, urls[2]);
elems.mobilePrevBtn.click();
assert.strictEqual(mobileImg.src, urls[1]);
console.log('LIGHTBOX_MOBILE_RECOVERY_OK');
"""
        )
        proc = subprocess.run(
            ['node', '-e', node_script],
            capture_output=True,
            text=True,
            encoding='utf-8',
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Node failed: {proc.stderr}\n{proc.stdout}")
        self.assertIn('LIGHTBOX_MOBILE_RECOVERY_OK', proc.stdout)


if __name__ == '__main__':
    unittest.main()
