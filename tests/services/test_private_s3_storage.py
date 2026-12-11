import io
import os
import shutil
import sys
import tempfile
import types
import unittest
from datetime import date, timedelta
from unittest.mock import patch

from PIL import Image as PILImage
from werkzeug.datastructures import FileStorage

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
    CorporateEnquiry,
    Payment,
    Role,
    User,
)
from app.seed import seed_database
from app.services import ApartmentService, PaymentService
from app.storage import (
    HEALTH_PROBE_PREFIX,
    PrivateStorageError,
    S3PrivateMediaStorage,
    get_private_storage_adapter,
    validate_private_object_key,
)
from tests.conftest import clean_test_db


class _FakeS3Error(Exception):
    def __init__(self, code, status=400, message="provider error"):
        super().__init__(message)
        self.response = {
            'Error': {'Code': code, 'Message': message},
            'ResponseMetadata': {'HTTPStatusCode': status},
        }


class _FakeTimeoutError(Exception):
    pass


_FakeTimeoutError.__name__ = 'ReadTimeoutError'


class _FakeConnectionError(Exception):
    pass


_FakeConnectionError.__name__ = 'EndpointConnectionError'


class _InMemoryS3Client:
    """
    Deterministic in-memory S3 client mock verifying bucket, private-only ACLs
    (no public ACL arguments), object lifecycle, and programmable failure injection.
    """

    def __init__(self, bucket_name='tha-private-media-test'):
        self.bucket_name = bucket_name
        self.objects = {}  # key -> {'body': bytes, 'content_type': str, 'etag': str}
        self.calls = []
        self.fail_on = {}  # op_name -> exception or callable(**kwargs)
        self.corrupt_probe_read = False

    def _maybe_fail(self, op_name, **kwargs):
        hook = self.fail_on.get(op_name)
        if callable(hook):
            exc = hook(**kwargs)
            if exc is not None:
                raise exc
        elif hook is not None:
            raise hook

    def _check_bucket(self, bucket):
        if bucket != self.bucket_name:
            raise _FakeS3Error('NoSuchBucket', status=404, message='bucket missing')

    def head_bucket(self, Bucket):
        self.calls.append(('head_bucket', {'Bucket': Bucket}))
        self._maybe_fail('head_bucket', Bucket=Bucket)
        self._check_bucket(Bucket)
        return {'ResponseMetadata': {'HTTPStatusCode': 200}}

    def head_object(self, Bucket, Key):
        self.calls.append(('head_object', {'Bucket': Bucket, 'Key': Key}))
        self._maybe_fail('head_object', Bucket=Bucket, Key=Key)
        self._check_bucket(Bucket)
        if Key not in self.objects:
            raise _FakeS3Error('404', status=404, message='Not Found')
        obj = self.objects[Key]
        return {
            'ContentLength': len(obj['body']),
            'ContentType': obj['content_type'],
            'ETag': f'"{obj["etag"]}"',
        }

    def put_object(self, Bucket, Key, Body, ContentType='application/octet-stream', **extra):
        # Strictly forbid public ACLs or public grants
        if 'ACL' in extra:
            raise AssertionError(f"Unexpected ACL argument passed to put_object: {extra['ACL']}")
        self.calls.append(('put_object', {'Bucket': Bucket, 'Key': Key, 'ContentType': ContentType, 'extra': extra}))
        self._maybe_fail('put_object', Bucket=Bucket, Key=Key, Body=Body)
        self._check_bucket(Bucket)
        payload = bytes(Body)
        etag = f"etag-{len(payload)}-{abs(hash(payload)) % 1000000}"
        self.objects[Key] = {
            'body': payload,
            'content_type': ContentType,
            'etag': etag,
        }
        return {'ETag': f'"{etag}"', 'ResponseMetadata': {'HTTPStatusCode': 200}}

    def get_object(self, Bucket, Key):
        self.calls.append(('get_object', {'Bucket': Bucket, 'Key': Key}))
        self._maybe_fail('get_object', Bucket=Bucket, Key=Key)
        self._check_bucket(Bucket)
        if Key not in self.objects:
            raise _FakeS3Error('NoSuchKey', status=404, message='NoSuchKey')
        obj = self.objects[Key]
        body_bytes = b'corrupted-probe' if (self.corrupt_probe_read and HEALTH_PROBE_PREFIX in Key) else obj['body']
        return {
            'Body': io.BytesIO(body_bytes),
            'ContentType': obj['content_type'],
            'ContentLength': len(body_bytes),
            'ETag': f'"{obj["etag"]}"',
        }

    def delete_object(self, Bucket, Key):
        self.calls.append(('delete_object', {'Bucket': Bucket, 'Key': Key}))
        self._maybe_fail('delete_object', Bucket=Bucket, Key=Key)
        self._check_bucket(Bucket)
        self.objects.pop(Key, None)
        return {'ResponseMetadata': {'HTTPStatusCode': 204}}


def _make_png_bytes(color=(25, 110, 190)):
    buf = io.BytesIO()
    PILImage.new('RGB', (64, 48), color=color).save(buf, format='PNG')
    return buf.getvalue()


def _make_pdf_bytes():
    return b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<<>>\n%%EOF\n"


class PrivateS3StorageTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix='tha_s3_test_')
        self.app = create_app('testing')
        self.app.config['SECRET_KEY'] = 'unit-test-secret-key-not-real'
        self.app.config['STORAGE_BACKEND'] = 'local'
        self.app.config['PRIVATE_MEDIA_ROOT'] = os.path.join(self.tmp_dir, 'local_private')
        self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = False
        self.app.config['S3_BUCKET'] = ''
        self.app.config['S3_ENDPOINT_URL'] = None
        self.app.config['S3_REGION'] = 'auto'
        self.app.config['S3_ACCESS_KEY_ID'] = ''
        self.app.config['S3_SECRET_ACCESS_KEY'] = ''
        self.app.config['S3_KEY_PREFIX'] = ''
        self.app.config['S3_HEALTH_PROBE_CACHE_TTL'] = 0
        ApartmentService.clear_s3_health_cache()

        self.ctx = self.app.app_context()
        self.ctx.push()
        db.create_all()
        seed_database()
        self.client = self.app.test_client()
        self.payment_service = PaymentService()
        self.apt_service = ApartmentService()

        # Users & roles for route/auth/corporate tests
        cust_role = Role.query.filter_by(role_name='Customer').first()
        admin_role = Role.query.filter_by(role_name='Admin').first()

        self.cust_a = User(
            full_name='Alice Owner', email='alice_s3@example.com',
            phone='08010000001', role_id=cust_role.role_id, status='active',
        )
        self.cust_a.set_password('Password123!')
        self.cust_b = User(
            full_name='Bob Other', email='bob_s3@example.com',
            phone='08010000002', role_id=cust_role.role_id, status='active',
        )
        self.cust_b.set_password('Password123!')
        self.admin_a = User(
            full_name='Ada Finance', email='ada_admin_s3@example.com',
            phone='08010000003', role_id=admin_role.role_id, status='active',
        )
        self.admin_a.set_password('Password123!')
        self.admin_b = User(
            full_name='Ben Finance', email='ben_admin_s3@example.com',
            phone='08010000004', role_id=admin_role.role_id, status='active',
        )
        self.admin_b.set_password('Password123!')
        db.session.add_all([self.cust_a, self.cust_b, self.admin_a, self.admin_b])
        db.session.flush()

        db.session.add(Admin(
            user_id=self.admin_a.user_id,
            can_manage_bookings=True,
            can_manage_payments=True,
            can_manage_apartments=True,
            is_active=True,
        ))
        db.session.add(Admin(
            user_id=self.admin_b.user_id,
            can_manage_bookings=True,
            can_manage_payments=True,
            can_manage_apartments=True,
            is_active=True,
        ))
        db.session.commit()

        self.apt = Apartment.query.filter_by(status='available').first()
        self.assertIsNotNone(self.apt)

    def tearDown(self):
        ApartmentService.clear_s3_health_cache()
        clean_test_db()
        self.ctx.pop()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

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

    def _configure_s3(self, bucket='tha-private-media-test', prefix=''):
        self.app.config['STORAGE_BACKEND'] = 's3'
        self.app.config['S3_BUCKET'] = bucket
        self.app.config['S3_ENDPOINT_URL'] = 'https://t3.storageapi.dev'
        self.app.config['S3_REGION'] = 'auto'
        self.app.config['S3_ACCESS_KEY_ID'] = 'TEST_AKIA_FAKE_KEY_ID_0001'
        self.app.config['S3_SECRET_ACCESS_KEY'] = 'TEST_FAKE_SECRET_KEY_VALUE_DO_NOT_LEAK'
        self.app.config['S3_ADDRESSING_STYLE'] = 'auto'
        self.app.config['S3_CONNECT_TIMEOUT'] = 5
        self.app.config['S3_READ_TIMEOUT'] = 15
        self.app.config['S3_MAX_ATTEMPTS'] = 2
        self.app.config['S3_KEY_PREFIX'] = prefix

    def _create_booking(self, user, day_offset=30, source='website'):
        check_in = date.today() + timedelta(days=day_offset)
        check_out = check_in + timedelta(days=2)
        booking = Booking(
            user_id=user.user_id,
            apartment_id=self.apt.apartment_id,
            check_in=check_in,
            check_out=check_out,
            guest_count=2,
            total_price=200000.00,
            final_amount=200000.00,
            caution_fee=50000.00,
            total_amount=250000.00,
            status='pending',
            payment_status='PENDING',
            source=source,
        )
        db.session.add(booking)
        db.session.commit()
        return booking

    # ------------------------------------------------------------------
    # 1. Local backend preservation & public static separation
    # ------------------------------------------------------------------
    def test_01_local_backend_preserved_and_public_photos_untouched(self):
        ok, code = ApartmentService.verify_persistent_media_storage(create_dirs=True, require_writable=True)
        self.assertTrue(ok)
        self.assertEqual(code, 'ready')
        self.assertEqual(self.client.get('/ready').status_code, 200)
        h_resp = self.client.get('/health')
        self.assertEqual(h_resp.status_code, 200)
        self.assertEqual(h_resp.get_json()['storage_backend'], 'local')

        # Upload & read private image locally
        img_fs = FileStorage(io.BytesIO(_make_png_bytes()), filename='local_suite.png', content_type='image/png')
        rel_url, abs_path, err = ApartmentService.validate_and_save_private_image(img_fs)
        self.assertIsNone(err)
        self.assertTrue(rel_url.startswith('private/properties/'))
        self.assertTrue(os.path.isfile(abs_path))
        data, mime, _ = ApartmentService.read_image_bytes(rel_url)
        self.assertIsNotNone(data)
        self.assertEqual(mime, 'image/png')

        # Public static assets accessible; sensitive static paths blocked
        r_pub = self.client.get('/static/images/apartments/default.jpg')
        try:
            self.assertEqual(r_pub.status_code, 200)
        finally:
            r_pub.close()
        self.assertEqual(self.client.get('/static/uploads/payment_proofs/any.jpeg').status_code, 403)
        self.assertEqual(self.client.get('/static/uploads/receipts/pdf/any.pdf').status_code, 403)

    # ------------------------------------------------------------------
    # 2. Strict object-key validation & traversal rejection
    # ------------------------------------------------------------------
    def test_02_object_key_validation_and_traversal_rejection(self):
        for valid_key in (
            'private/properties/abc123.png',
            'private/payment_proofs/proof_THA-1234_abcd1234.pdf',
            'private/legacy_recovery/prop_11_7379d3a1.png',
        ):
            self.assertEqual(validate_private_object_key(valid_key), valid_key)

        # Probe prefix rejected unless allow_probe=True
        with self.assertRaises(PrivateStorageError):
            validate_private_object_key('private/_health_probes/probe_123.tmp', allow_probe=False)
        self.assertEqual(
            validate_private_object_key('private/_health_probes/probe_123.tmp', allow_probe=True),
            'private/_health_probes/probe_123.tmp',
        )

        # Unsafe / invalid keys rejected
        for bad_key in (
            '',
            None,
            '../secret.png',
            'private/properties/../payment_proofs/x.pdf',
            'private/properties/sub/file.png',
            'private/properties/.hidden',
            'private/properties/a\x00b.png',
            'private\\properties\\a.png',
            '/private/properties/a.png',
            'https://bucket.example.com/private/properties/a.png',
            's3://bucket/private/properties/a.png',
            'uploads/properties/prop_11.png',
            'private/unknown/file.png',
            'private/properties/bad space.png',
        ):
            with self.assertRaises(PrivateStorageError, msg=f"Expected rejection for key: {bad_key!r}"):
                validate_private_object_key(bad_key)

    # ------------------------------------------------------------------
    # 3. S3 config validation & fail-closed behavior (ZERO fallback to local)
    # ------------------------------------------------------------------
    def test_03_s3_configuration_validation_and_fail_closed_without_local_fallback(self):
        # Missing bucket
        self._configure_s3(bucket='')
        ok, code = ApartmentService.verify_persistent_media_storage(create_dirs=False, require_writable=True)
        self.assertFalse(ok)
        self.assertEqual(code, 's3_config_invalid')
        self.assertEqual(self.client.get('/ready').status_code, 503)
        self.assertEqual(self.client.get('/health').status_code, 200)

        # Missing credentials
        self._configure_s3()
        self.app.config['S3_SECRET_ACCESS_KEY'] = ''
        ok, code = ApartmentService.verify_persistent_media_storage(create_dirs=False, require_writable=True)
        self.assertFalse(ok)
        self.assertEqual(code, 's3_missing_credentials')
        r_ready = self.client.get('/ready')
        self.assertEqual(r_ready.status_code, 503)
        self.assertNotIn('TEST_AKIA_FAKE_KEY_ID_0001', r_ready.get_data(as_text=True))

        # Non-HTTPS endpoint rejected when testing_mode=False
        adapter_non_https = S3PrivateMediaStorage(
            bucket='b',
            access_key_id='k',
            secret_access_key='s',
            endpoint_url='http://insecure.example.com',
            testing_mode=False,
        )
        ok_ep, code_ep = adapter_non_https.validate_config()
        self.assertFalse(ok_ep)
        self.assertEqual(code_ep, 's3_config_invalid')

        # Unsupported STORAGE_BACKEND fails closed and never writes locally
        self.app.config['STORAGE_BACKEND'] = 'unsupported_backend'
        ok_u, code_u = ApartmentService.verify_persistent_media_storage(create_dirs=True, require_writable=True)
        self.assertFalse(ok_u)
        self.assertEqual(code_u, 'unsupported_storage_backend')
        self.assertEqual(self.client.get('/ready').status_code, 503)

        # Missing boto3 fails closed with ZERO local fallback
        self._configure_s3()
        with patch.dict(sys.modules, {'boto3': None}):
            ok_b, code_b = ApartmentService.verify_persistent_media_storage(create_dirs=True, require_writable=True)
            self.assertFalse(ok_b)
            self.assertEqual(code_b, 's3_dependency_missing')
            img_fs = FileStorage(io.BytesIO(_make_png_bytes()), filename='no_fallback.png', content_type='image/png')
            rel_u, loc_u, err_u = ApartmentService.validate_and_save_private_image(img_fs)
            self.assertIsNone(rel_u)
            self.assertIsNone(loc_u)
            self.assertIsNotNone(err_u)
            self.assertNotIn('TEST_FAKE_SECRET_KEY_VALUE_DO_NOT_LEAK', err_u)
            # Confirm nothing was silently written to local_private
            self.assertFalse(os.path.exists(self.app.config['PRIVATE_MEDIA_ROOT']))

    # ------------------------------------------------------------------
    # 4. boto3 client construction & server-side config wiring
    # ------------------------------------------------------------------
    def test_04_s3_client_construction_and_no_public_acl(self):
        self._configure_s3()
        self.app.config['S3_ADDRESSING_STYLE'] = 'virtual'
        captured = {}

        fake_boto3 = types.ModuleType('boto3')
        fake_botocore = types.ModuleType('botocore')
        fake_botocore_config = types.ModuleType('botocore.config')

        class _FakeBotoConfig:
            def __init__(self, **kwargs):
                captured['boto_config'] = kwargs

        def _fake_client(**kwargs):
            captured['client_kwargs'] = kwargs
            return _InMemoryS3Client(bucket_name=self.app.config['S3_BUCKET'])

        fake_boto3.client = _fake_client
        fake_botocore_config.Config = _FakeBotoConfig

        with patch.dict(sys.modules, {
            'boto3': fake_boto3,
            'botocore': fake_botocore,
            'botocore.config': fake_botocore_config,
        }):
            adapter = get_private_storage_adapter()
            self.assertIsInstance(adapter, S3PrivateMediaStorage)
            client = adapter._get_client()
            self.assertEqual(captured['client_kwargs']['service_name'], 's3')
            self.assertEqual(captured['client_kwargs']['endpoint_url'], 'https://t3.storageapi.dev')
            self.assertEqual(captured['client_kwargs']['region_name'], 'auto')
            self.assertEqual(captured['client_kwargs']['aws_access_key_id'], 'TEST_AKIA_FAKE_KEY_ID_0001')
            self.assertEqual(captured['client_kwargs']['aws_secret_access_key'], 'TEST_FAKE_SECRET_KEY_VALUE_DO_NOT_LEAK')
            self.assertEqual(captured['boto_config']['signature_version'], 's3v4')
            self.assertEqual(captured['boto_config']['connect_timeout'], 5.0)
            self.assertEqual(captured['boto_config']['read_timeout'], 15.0)
            self.assertEqual(captured['boto_config']['s3'], {'addressing_style': 'virtual'})
            # put_object must never pass ACL
            adapter.put_object('private/properties/check_acl.png', _make_png_bytes(), content_type='image/png')
            put_calls = [c for c in client.calls if c[0] == 'put_object']
            self.assertEqual(len(put_calls), 1)
            self.assertEqual(put_calls[0][1]['extra'], {})

    # ------------------------------------------------------------------
    # 5. S3 readiness probe lifecycle, cleanup & failure modes
    # ------------------------------------------------------------------
    def test_05_s3_readiness_probe_lifecycle_and_error_handling(self):
        self._configure_s3()
        fake_client = _InMemoryS3Client(bucket_name='tha-private-media-test')
        # Pre-seed an existing object to prove probe deletes ONLY its own probe key
        fake_client.objects['private/payment_proofs/existing_proof.pdf'] = {
            'body': _make_pdf_bytes(),
            'content_type': 'application/pdf',
            'etag': 'existing1',
        }

        with patch.object(S3PrivateMediaStorage, '_get_client', return_value=fake_client):
            ok, code = ApartmentService.verify_persistent_media_storage(create_dirs=False, require_writable=True)
            self.assertTrue(ok)
            self.assertEqual(code, 'ready')

            # Confirm probe ran inside private/_health_probes/ and cleaned up ONLY its own probe object
            put_keys = [c[1]['Key'] for c in fake_client.calls if c[0] == 'put_object']
            del_keys = [c[1]['Key'] for c in fake_client.calls if c[0] == 'delete_object']
            self.assertEqual(len(put_keys), 1)
            self.assertTrue(put_keys[0].startswith(HEALTH_PROBE_PREFIX))
            self.assertEqual(del_keys, put_keys)
            self.assertIn('private/payment_proofs/existing_proof.pdf', fake_client.objects)
            self.assertEqual([k for k in fake_client.objects if k.startswith(HEALTH_PROBE_PREFIX)], [])

            # /ready = 200 and /health = 200 with storage_backend='s3'
            r_ready = self.client.get('/ready')
            self.assertEqual(r_ready.status_code, 200)
            self.assertEqual(r_ready.get_json()['media_storage'], 'ready')
            r_health = self.client.get('/health')
            self.assertEqual(r_health.status_code, 200)
            self.assertEqual(r_health.get_json()['storage_backend'], 's3')

            # Missing bucket -> s3_bucket_not_found, /ready=503, /health=200
            fake_client.fail_on['head_bucket'] = _FakeS3Error('NoSuchBucket', status=404, message='SECRET_INTERNAL_DETAIL')
            ok_nb, code_nb = ApartmentService.verify_persistent_media_storage(require_writable=True)
            self.assertFalse(ok_nb)
            self.assertEqual(code_nb, 's3_bucket_not_found')
            r_r_nb = self.client.get('/ready')
            self.assertEqual(r_r_nb.status_code, 503)
            self.assertNotIn('SECRET_INTERNAL_DETAIL', r_r_nb.get_data(as_text=True))
            self.assertEqual(self.client.get('/health').status_code, 200)
            fake_client.fail_on.clear()

            # Read works (head_bucket OK), write denied -> /ready=503, /health=200 (media_storage='read_only')
            fake_client.fail_on['put_object'] = _FakeS3Error('AccessDenied', status=403)
            ok_r, _ = ApartmentService.verify_persistent_media_storage(require_writable=False)
            ok_w, code_w = ApartmentService.verify_persistent_media_storage(require_writable=True)
            self.assertTrue(ok_r)
            self.assertFalse(ok_w)
            self.assertEqual(code_w, 's3_access_denied')
            self.assertEqual(self.client.get('/ready').status_code, 503)
            r_h_ro = self.client.get('/health')
            self.assertEqual(r_h_ro.status_code, 200)
            self.assertEqual(r_h_ro.get_json()['media_storage'], 'read_only')
            fake_client.fail_on.clear()

            # Timeout -> s3_timeout, /ready=503, /health=200
            fake_client.fail_on['head_bucket'] = _FakeTimeoutError('timed out')
            self.assertEqual(ApartmentService.verify_persistent_media_storage(), (False, 's3_timeout'))
            self.assertEqual(self.client.get('/ready').status_code, 503)
            self.assertEqual(self.client.get('/health').status_code, 200)
            fake_client.fail_on.clear()

            # Network error -> s3_network_error, /ready=503, /health=200
            fake_client.fail_on['head_bucket'] = _FakeConnectionError('connection refused')
            self.assertEqual(ApartmentService.verify_persistent_media_storage(), (False, 's3_network_error'))
            self.assertEqual(self.client.get('/ready').status_code, 503)
            self.assertEqual(self.client.get('/health').status_code, 200)
            fake_client.fail_on.clear()

            # Probe read-back mismatch -> cleans up probe object and fails closed
            fake_client.corrupt_probe_read = True
            self.assertEqual(ApartmentService.verify_persistent_media_storage(), (False, 's3_probe_read_mismatch'))
            self.assertEqual([k for k in fake_client.objects if k.startswith(HEALTH_PROBE_PREFIX)], [])
            fake_client.corrupt_probe_read = False

    # ------------------------------------------------------------------
    # 6. No unintentional overwrite & optional S3_KEY_PREFIX support
    # ------------------------------------------------------------------
    def test_06_s3_private_object_no_unintentional_overwrite_and_prefix_support(self):
        self._configure_s3(prefix='prod-env')
        fake_client = _InMemoryS3Client(bucket_name='tha-private-media-test')
        with patch.object(S3PrivateMediaStorage, '_get_client', return_value=fake_client):
            adapter = get_private_storage_adapter()
            key = 'private/payment_proofs/proof_unique_1.pdf'
            first_bytes = _make_pdf_bytes()
            full_key = adapter.put_object(key, first_bytes, content_type='application/pdf', allow_overwrite=False)
            self.assertEqual(full_key, f'prod-env/{key}')
            self.assertIn(full_key, fake_client.objects)

            # Second write to same key without allow_overwrite MUST fail without modifying existing object
            with self.assertRaises(PrivateStorageError) as ctx:
                adapter.put_object(key, b'%PDF-1.4\nREPLACED\n%%EOF\n', content_type='application/pdf', allow_overwrite=False)
            self.assertEqual(ctx.exception.reason_code, 's3_object_exists')
            self.assertEqual(fake_client.objects[full_key]['body'], first_bytes)

    # ------------------------------------------------------------------
    # 7. S3 Payment Proofs: auth, RBAC, IDOR, corporate isolation, audit, headers, rollback
    # ------------------------------------------------------------------
    def test_07_s3_payment_proof_end_to_end_auth_rbac_idor_corporate_audit_and_headers(self):
        self._configure_s3()
        fake_client = _InMemoryS3Client(bucket_name='tha-private-media-test')
        pdf_bytes = _make_pdf_bytes()

        with patch.object(S3PrivateMediaStorage, '_get_client', return_value=fake_client):
            booking = self._create_booking(self.cust_a, day_offset=60)
            proof_fs = FileStorage(io.BytesIO(pdf_bytes), filename='bank_receipt.pdf', content_type='application/pdf')
            payment, msg = self.payment_service.process_bank_transfer_deposit(
                booking_id=booking.booking_id,
                amount=250000.00,
                proof_file=proof_fs,
                user_id=self.cust_a.user_id,
            )
            self.assertIsNotNone(payment, msg)
            self.assertTrue(payment.payment_proof_path.startswith('private/payment_proofs/'))
            self.assertIn(payment.payment_proof_path, fake_client.objects)
            # Zero local files created when S3 backend is active
            self.assertFalse(os.path.exists(self.app.config['PRIVATE_MEDIA_ROOT']))

            # Unauthenticated caller denied
            self._logout()
            self.assertIn(self.client.get(f'/payments/{payment.payment_id}/proof').status_code, (302, 401, 403))
            self.assertIn(self.client.get(f'/admin/payments/{payment.payment_id}/proof').status_code, (302, 401, 403))

            # Other customer (IDOR) denied
            self._login(self.cust_b)
            self.assertEqual(self.client.get(f'/payments/{payment.payment_id}/proof').status_code, 403)

            # Owning customer streams exact bytes directly (no presigned URL redirect) with private headers
            self._login(self.cust_a)
            r_cust = self.client.get(f'/payments/{payment.payment_id}/proof')
            self.assertEqual(r_cust.status_code, 200)
            self.assertEqual(r_cust.data, pdf_bytes)
            self.assertIn('no-store', r_cust.headers.get('Cache-Control', ''))
            self.assertEqual(r_cust.headers.get('X-Content-Type-Options'), 'nosniff')
            self.assertEqual(r_cust.headers.get('Content-Security-Policy'), "default-src 'none'")
            self.assertIn('attachment;', r_cust.headers.get('Content-Disposition', ''))

            # Authorized admin retrieves + durable VIEW_PAYMENT_PROOF audit log created
            self._login(self.admin_a)
            before_audits = AuditLog.query.filter_by(action='VIEW_PAYMENT_PROOF', user_id=self.admin_a.user_id).count()
            r_adm = self.client.get(f'/admin/payments/{payment.payment_id}/proof')
            self.assertEqual(r_adm.status_code, 200)
            self.assertEqual(r_adm.data, pdf_bytes)
            self.assertIn('no-store', r_adm.headers.get('Cache-Control', ''))
            self.assertGreater(
                AuditLog.query.filter_by(action='VIEW_PAYMENT_PROOF', user_id=self.admin_a.user_id).count(),
                before_audits,
            )

            # Corporate assignment isolation preserved: unassigned admin_b denied on admin_a's corporate booking
            corp_booking = self._create_booking(self.cust_a, day_offset=90, source='corporate')
            corp_enq = CorporateEnquiry(
                company_name='Acme Corp',
                contact_person='Jane Doe',
                phone='08099998888',
                email='corp@example.com',
                check_in=corp_booking.check_in,
                check_out=corp_booking.check_out,
                status='confirmed',
                assigned_to=self.admin_a.user_id,
                apartment_id=self.apt.apartment_id,
                booking_id=corp_booking.booking_id,
            )
            db.session.add(corp_enq)
            corp_key = 'private/payment_proofs/proof_CORP_12345678.pdf'
            fake_client.put_object('tha-private-media-test', corp_key, pdf_bytes, ContentType='application/pdf')
            corp_pay = Payment(
                booking_id=corp_booking.booking_id,
                user_id=self.cust_a.user_id,
                amount=250000.00,
                payment_method='bank_transfer',
                transaction_ref='TXN-CORP-S3-01',
                payment_proof_path=corp_key,
                status='pending',
                verification_status='pending',
            )
            db.session.add(corp_pay)
            db.session.commit()

            self._login(self.admin_b)
            self.assertEqual(self.client.get(f'/admin/payments/{corp_pay.payment_id}/proof').status_code, 403)
            self._login(self.admin_a)
            self.assertEqual(self.client.get(f'/admin/payments/{corp_pay.payment_id}/proof').status_code, 200)

            # S3 outage at read time (direct GET without head_bucket preflight) -> 503 no-store
            fake_client.fail_on['get_object'] = _FakeConnectionError('down')
            r_503_adm = self.client.get(f'/admin/payments/{payment.payment_id}/proof')
            self.assertEqual(r_503_adm.status_code, 503)
            self.assertIn('no-store', r_503_adm.headers.get('Cache-Control', ''))
            self._login(self.cust_a)
            r_503_cust = self.client.get(f'/payments/{payment.payment_id}/proof')
            self.assertEqual(r_503_cust.status_code, 503)
            fake_client.fail_on.clear()

            # DB commit failure cleans up staged S3 object (zero orphan object)
            booking_rb = self._create_booking(self.cust_a, day_offset=120)
            keys_before = set(fake_client.objects.keys())
            proof_rb = FileStorage(io.BytesIO(pdf_bytes), filename='rollback_test.pdf', content_type='application/pdf')
            with patch.object(db.session, 'commit', side_effect=RuntimeError('simulated DB error')):
                pay_rb, err_rb = self.payment_service.process_bank_transfer_deposit(
                    booking_id=booking_rb.booking_id,
                    amount=250000.00,
                    proof_file=proof_rb,
                    user_id=self.cust_a.user_id,
                )
            self.assertIsNone(pay_rb)
            self.assertIsNotNone(err_rb)
            self.assertEqual(set(fake_client.objects.keys()), keys_before)

    # ------------------------------------------------------------------
    # 8. S3 Private Gallery Images, Legacy Recovery & Public Photo Separation
    # ------------------------------------------------------------------
    def test_08_s3_private_gallery_images_legacy_recovery_and_public_separation(self):
        self._configure_s3()
        fake_client = _InMemoryS3Client(bucket_name='tha-private-media-test')
        png_bytes = _make_png_bytes(color=(10, 180, 90))
        png_bytes_v2 = _make_png_bytes(color=(210, 40, 40))

        with patch.object(S3PrivateMediaStorage, '_get_client', return_value=fake_client):
            # Upload private gallery image (unpublished initially) -> goes to S3 private/properties/
            img_fs = FileStorage(io.BytesIO(png_bytes), filename='suite_s3.png', content_type='image/png')
            img_obj, msg = self.apt_service.upload_apartment_image(
                apartment_id=self.apt.apartment_id,
                file_obj=img_fs,
                user_id=self.admin_a.user_id,
                category='bedroom',
                caption='S3 Suite Photo',
                is_published=False,
            )
            self.assertIsNotNone(img_obj, msg)
            self.assertTrue(img_obj.image_url.startswith('private/properties/'))
            self.assertIn(img_obj.image_url, fake_client.objects)
            self.assertFalse(os.path.exists(self.app.config['PRIVATE_MEDIA_ROOT']))

            # Unpublished: public route returns 404 no-store; authorized admin preview returns 200 private no-store
            self._logout()
            r_unpub = self.client.get(f'/apartments/images/{img_obj.image_id}')
            self.assertEqual(r_unpub.status_code, 404)
            self.assertIn('no-store', r_unpub.headers.get('Cache-Control', ''))

            self._login(self.admin_a)
            r_prev = self.client.get(f'/admin/apartments/images/{img_obj.image_id}/preview')
            self.assertEqual(r_prev.status_code, 200)
            self.assertEqual(r_prev.data, png_bytes)
            self.assertIn('no-store', r_prev.headers.get('Cache-Control', ''))
            self.assertEqual(r_prev.headers.get('Vary'), 'Cookie')

            # Publish image -> public route returns 200 + ETag + 304 revalidation
            img_obj.is_published = True
            db.session.commit()
            self._logout()
            r_pub = self.client.get(f'/apartments/images/{img_obj.image_id}')
            self.assertEqual(r_pub.status_code, 200)
            self.assertEqual(r_pub.data, png_bytes)
            etag = r_pub.headers.get('ETag')
            self.assertTrue(etag)
            r_304 = self.client.get(f'/apartments/images/{img_obj.image_id}', headers={'If-None-Match': etag})
            self.assertEqual(r_304.status_code, 304)

            # S3 outage at read time (direct GET without head_bucket preflight) -> 503 no-store on BOTH public image & admin preview
            fake_client.fail_on['get_object'] = _FakeTimeoutError('timeout')
            self.assertEqual(self.client.get(f'/apartments/images/{img_obj.image_id}').status_code, 503)
            self._login(self.admin_a)
            self.assertEqual(self.client.get(f'/admin/apartments/images/{img_obj.image_id}/preview').status_code, 503)
            fake_client.fail_on.clear()

            # Replace image -> writes new object to S3 and deletes superseded S3 object post-commit
            old_key = img_obj.image_url
            img_fs_v2 = FileStorage(io.BytesIO(png_bytes_v2), filename='suite_s3_v2.png', content_type='image/png')
            replaced, r_msg = self.apt_service.replace_apartment_image(img_obj.image_id, img_fs_v2, self.admin_a.user_id)
            self.assertIsNotNone(replaced, r_msg)
            self.assertNotEqual(replaced.image_url, old_key)
            self.assertIn(replaced.image_url, fake_client.objects)
            self.assertNotIn(old_key, fake_client.objects)

            # Legacy static relocation to S3 stages private/properties/ AND private/legacy_recovery/
            temp_legacy_name = '_test_s3_legacy_stage.png'
            temp_legacy_abs = os.path.join(self.app.static_folder, 'uploads', 'properties', temp_legacy_name)
            os.makedirs(os.path.dirname(temp_legacy_abs), exist_ok=True)
            with open(temp_legacy_abs, 'wb') as f_leg:
                f_leg.write(png_bytes)
            try:
                new_rel, new_loc, old_to_rm = ApartmentService._stage_legacy_static_to_private(
                    f'uploads/properties/{temp_legacy_name}'
                )
                self.assertTrue(new_rel.startswith('private/properties/'))
                self.assertEqual(old_to_rm, f'uploads/properties/{temp_legacy_name}')
                self.assertIn(new_rel, fake_client.objects)
                self.assertIn(f'private/legacy_recovery/{temp_legacy_name}', fake_client.objects)
            finally:
                if os.path.exists(temp_legacy_abs):
                    os.remove(temp_legacy_abs)

            # Existing public apartment photos stay on local static filesystem and NEVER touch S3
            s3_calls_before = len(fake_client.calls)
            r_static_pub = self.client.get('/static/images/apartments/default.jpg')
            try:
                self.assertEqual(r_static_pub.status_code, 200)
            finally:
                r_static_pub.close()
            self.assertEqual(len(fake_client.calls), s3_calls_before)

    # ------------------------------------------------------------------
    # 9. Audit edge cases: concurrent readiness probes, missing S3 object
    #    never falls back to local file, legacy proof auth/audit under S3,
    #    detached provider exception chain, and recovery rollback cleanup
    # ------------------------------------------------------------------
    def test_09_audit_edge_cases_concurrent_probes_no_legacy_fallback_and_recovery_rollback(self):
        import threading

        self._configure_s3()
        fake_client = _InMemoryS3Client(bucket_name='tha-private-media-test')
        fake_client.objects['private/payment_proofs/keep_me.pdf'] = {
            'body': _make_pdf_bytes(),
            'content_type': 'application/pdf',
            'etag': 'keep1',
        }

        # 9a. Double-slash S3_KEY_PREFIX rejected cleanly
        bad_prefix_adapter = S3PrivateMediaStorage(
            bucket='b',
            access_key_id='k',
            secret_access_key='s',
            key_prefix='prod//env',
        )
        self.assertEqual(bad_prefix_adapter.validate_config(), (False, 's3_config_invalid'))

        # 9b. Detached exception cause prevents raw provider details from leaking via __cause__
        fake_client.fail_on['get_object'] = _FakeS3Error('AccessDenied', status=403, message='RAW_PROVIDER_SECRET_DETAIL')
        with patch.object(S3PrivateMediaStorage, '_get_client', return_value=fake_client):
            adapter = get_private_storage_adapter()
            with self.assertRaises(PrivateStorageError) as exc_ctx:
                adapter.get_object('private/payment_proofs/keep_me.pdf')
            self.assertEqual(exc_ctx.exception.reason_code, 's3_access_denied')
            self.assertIsNone(exc_ctx.exception.__cause__)
            self.assertNotIn('RAW_PROVIDER_SECRET_DETAIL', str(exc_ctx.exception))
        fake_client.fail_on.clear()

        # 9c. Concurrent readiness probes use unique keys, do not interfere, and leave zero leftovers
        results = []
        errors = []
        barrier = threading.Barrier(4)

        def _worker():
            try:
                adapter = S3PrivateMediaStorage(
                    bucket='tha-private-media-test',
                    access_key_id='k',
                    secret_access_key='s',
                    endpoint_url='https://t3.storageapi.dev',
                    client=fake_client,
                )
                barrier.wait(timeout=5)
                results.append(adapter.verify_readiness(require_writable=True))
            except Exception as err:
                errors.append(err)

        threads = [threading.Thread(target=_worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(errors, [])
        self.assertEqual(results, [(True, 'ready')] * 4)
        probe_puts = [c[1]['Key'] for c in fake_client.calls if c[0] == 'put_object' and HEALTH_PROBE_PREFIX in c[1]['Key']]
        self.assertEqual(len(probe_puts), 4)
        self.assertEqual(len(set(probe_puts)), 4)  # All 4 concurrent probe keys were distinct
        self.assertEqual([k for k in fake_client.objects if k.startswith(HEALTH_PROBE_PREFIX)], [])
        self.assertIn('private/payment_proofs/keep_me.pdf', fake_client.objects)

        # 9d. Missing S3 object MUST NEVER silently fall back to a local file with the same name
        local_proofs_dir = os.path.join(self.app.config['PRIVATE_MEDIA_ROOT'], 'payment_proofs')
        os.makedirs(local_proofs_dir, exist_ok=True)
        shadow_name = 'proof_SHADOW_LOCAL_ONLY.pdf'
        with open(os.path.join(local_proofs_dir, shadow_name), 'wb') as sf:
            sf.write(_make_pdf_bytes())

        booking = self._create_booking(self.cust_a, day_offset=150)
        missing_s3_pay = Payment(
            booking_id=booking.booking_id,
            user_id=self.cust_a.user_id,
            amount=250000.00,
            payment_method='bank_transfer',
            transaction_ref='TXN-MISSING-S3-01',
            payment_proof_path=f'private/payment_proofs/{shadow_name}',
            status='pending',
            verification_status='pending',
        )
        db.session.add(missing_s3_pay)
        db.session.commit()

        with patch.object(S3PrivateMediaStorage, '_get_client', return_value=fake_client):
            self._login(self.admin_a)
            r_miss = self.client.get(f'/admin/payments/{missing_s3_pay.payment_id}/proof')
            self.assertEqual(r_miss.status_code, 404)
            self.assertNotIn(b'%PDF-', r_miss.data)

            # 9e. Legacy uploads/payment_proofs/... under STORAGE_BACKEND=s3 still enforces auth,
            #     IDOR denial, admin RBAC, durable VIEW_PAYMENT_PROOF audit, and 403 on /static/
            legacy_rel = 'uploads/payment_proofs/proof_THA-480551D8_1d58f1.jpeg'
            legacy_abs = os.path.join(self.app.static_folder, 'uploads', 'payment_proofs', 'proof_THA-480551D8_1d58f1.jpeg')
            created_temp_leg = False
            if not os.path.isfile(legacy_abs):
                os.makedirs(os.path.dirname(legacy_abs), exist_ok=True)
                legacy_rel = 'uploads/payment_proofs/_test_s3_legacy_proof.png'
                legacy_abs = os.path.join(self.app.static_folder, 'uploads', 'payment_proofs', '_test_s3_legacy_proof.png')
                with open(legacy_abs, 'wb') as f_lp:
                    f_lp.write(_make_png_bytes())
                created_temp_leg = True

            try:
                self._logout()
                self.assertEqual(self.client.get(f'/static/{legacy_rel}').status_code, 403)

                b_leg = self._create_booking(self.cust_a, day_offset=180)
                p_leg = Payment(
                    booking_id=b_leg.booking_id,
                    user_id=self.cust_a.user_id,
                    amount=250000.00,
                    payment_method='bank_transfer',
                    transaction_ref='TXN-LEGACY-S3-01',
                    payment_proof_path=legacy_rel,
                    status='pending',
                    verification_status='pending',
                )
                db.session.add(p_leg)
                db.session.commit()

                self._login(self.cust_b)
                self.assertEqual(self.client.get(f'/payments/{p_leg.payment_id}/proof').status_code, 403)

                self._login(self.admin_a)
                audits_before = AuditLog.query.filter_by(action='VIEW_PAYMENT_PROOF', user_id=self.admin_a.user_id).count()
                r_leg_ok = self.client.get(f'/admin/payments/{p_leg.payment_id}/proof')
                self.assertEqual(r_leg_ok.status_code, 200)
                self.assertIn('no-store', r_leg_ok.headers.get('Cache-Control', ''))
                self.assertEqual(r_leg_ok.headers.get('Content-Security-Policy'), "default-src 'none'")
                self.assertGreater(
                    AuditLog.query.filter_by(action='VIEW_PAYMENT_PROOF', user_id=self.admin_a.user_id).count(),
                    audits_before,
                )
            finally:
                if created_temp_leg and os.path.exists(legacy_abs):
                    os.remove(legacy_abs)

            # 9f. If legacy_recovery upload fails during staging, newly staged private/properties object is cleaned up
            temp_stage_name = '_test_s3_recovery_fail.png'
            temp_stage_abs = os.path.join(self.app.static_folder, 'uploads', 'properties', temp_stage_name)
            os.makedirs(os.path.dirname(temp_stage_abs), exist_ok=True)
            with open(temp_stage_abs, 'wb') as f_st:
                f_st.write(_make_png_bytes())

            def _fail_recovery_put(Bucket, Key, Body):
                if 'legacy_recovery/' in Key:
                    return _FakeS3Error('AccessDenied', status=403)
                return None

            fake_client.fail_on['put_object'] = _fail_recovery_put
            keys_before_stage = set(fake_client.objects.keys())
            try:
                with self.assertRaises(PrivateStorageError):
                    ApartmentService._stage_legacy_static_to_private(f'uploads/properties/{temp_stage_name}')
                # Newly staged private/properties/<uuid>.png was rolled back cleanly
                self.assertEqual(set(fake_client.objects.keys()), keys_before_stage)
            finally:
                fake_client.fail_on.clear()
                if os.path.exists(temp_stage_abs):
                    os.remove(temp_stage_abs)

    # ------------------------------------------------------------------
    # 10. Batch B: Consolidated S3 Readiness Probe & Cleanup Failure Rules
    # ------------------------------------------------------------------
    def test_10_batch_b_consolidated_probe_counts_and_cleanup_failure_handling(self):
        self._configure_s3()
        fake_client = _InMemoryS3Client(bucket_name='tha-private-media-test')

        with patch.object(S3PrivateMediaStorage, '_get_client', return_value=fake_client):
            # 1. Single /ready executes EXACTLY 1 head_bucket, 1 put_object, 1 get_object, 1 delete_object, 0 head_object
            fake_client.calls.clear()
            r_ready = self.client.get('/ready')
            self.assertEqual(r_ready.status_code, 200)
            ops = [c[0] for c in fake_client.calls]
            self.assertEqual(ops.count('head_bucket'), 1)
            self.assertEqual(ops.count('put_object'), 1)
            self.assertEqual(ops.count('get_object'), 1)
            self.assertEqual(ops.count('delete_object'), 1)
            self.assertEqual(ops.count('head_object'), 0)
            self.assertEqual(ops, ['head_bucket', 'put_object', 'get_object', 'delete_object'])

            # 2. PUT failure -> failed readiness (read_ok=True, write_ok=False) and 0 delete calls
            fake_client.calls.clear()
            fake_client.fail_on['put_object'] = _FakeS3Error('AccessDenied', status=403, message='RAW_PUT_SECRET')
            read_ok, write_ok, code = ApartmentService.verify_persistent_media_storage_status(use_health_cache=False)
            self.assertTrue(read_ok)
            self.assertFalse(write_ok)
            self.assertEqual(code, 's3_access_denied')
            self.assertEqual([c[0] for c in fake_client.calls].count('delete_object'), 0)
            fake_client.fail_on.clear()

            # 3. GET failure -> failed readiness (read_ok=False, write_ok=False) AND single cleanup delete runs
            fake_client.calls.clear()
            fake_client.fail_on['get_object'] = _FakeS3Error('AccessDenied', status=403, message='RAW_GET_SECRET')
            read_ok, write_ok, code = ApartmentService.verify_persistent_media_storage_status(use_health_cache=False)
            self.assertFalse(read_ok)
            self.assertFalse(write_ok)
            self.assertEqual(code, 's3_access_denied')
            ops_get_fail = [c[0] for c in fake_client.calls]
            self.assertEqual(ops_get_fail.count('delete_object'), 1)
            self.assertEqual([k for k in fake_client.objects if k.startswith(HEALTH_PROBE_PREFIX)], [])
            fake_client.fail_on.clear()

            # 4. DELETE (cleanup) failure after successful PUT & GET MUST fail readiness and log safely (no duplicate delete)
            fake_client.calls.clear()
            fake_client.fail_on['delete_object'] = _FakeS3Error(
                'AccessDenied', status=403, message='PROVIDER_SECRET_TOKEN_XYZ'
            )
            with self.assertLogs(self.app.logger, level='WARNING') as del_logs:
                ok_del, code_del = ApartmentService.verify_persistent_media_storage(require_writable=True)
            self.assertFalse(ok_del)
            self.assertEqual(code_del, 's3_access_denied')
            self.assertEqual([c[0] for c in fake_client.calls].count('delete_object'), 1)
            joined_del_logs = '\n'.join(del_logs.output)
            self.assertIn('cleanup failed', joined_del_logs.lower())
            self.assertNotIn('PROVIDER_SECRET_TOKEN_XYZ', joined_del_logs)
            self.assertEqual(self.client.get('/ready').status_code, 503)

            # 5. Both probe (GET mismatch) AND cleanup DELETE fail -> primary failure reason preserved & cleanup logged safely
            fake_client.calls.clear()
            fake_client.corrupt_probe_read = True
            with self.assertLogs(self.app.logger, level='WARNING') as dual_logs:
                ok_dual, code_dual = ApartmentService.verify_persistent_media_storage(require_writable=True)
            self.assertFalse(ok_dual)
            self.assertEqual(code_dual, 's3_probe_read_mismatch')
            self.assertEqual([c[0] for c in fake_client.calls].count('delete_object'), 1)
            self.assertNotIn('PROVIDER_SECRET_TOKEN_XYZ', '\n'.join(dual_logs.output))
            fake_client.corrupt_probe_read = False
            fake_client.fail_on.clear()

    # ------------------------------------------------------------------
    # 11. Batch B: Direct S3 GET Error Classification Matrix (404 vs 503)
    # ------------------------------------------------------------------
    def test_11_batch_b_s3_get_error_classification_matrix(self):
        self._configure_s3()
        fake_client = _InMemoryS3Client(bucket_name='tha-private-media-test')

        booking = self._create_booking(self.cust_a, day_offset=200)
        missing_pay = Payment(
            booking_id=booking.booking_id,
            user_id=self.cust_a.user_id,
            amount=250000.00,
            payment_method='bank_transfer',
            transaction_ref='TXN-ERR-CLASS-01',
            payment_proof_path='private/payment_proofs/proof_ERRCLASS_11223344.pdf',
            status='pending',
            verification_status='pending',
        )
        db.session.add(missing_pay)
        db.session.commit()

        class _Bare404Error(Exception):
            def __init__(self, code_val=None):
                super().__init__('HTTP 404 from wrong endpoint')
                err_dict = {} if code_val is None else {'Code': code_val}
                self.response = {
                    'Error': err_dict,
                    'ResponseMetadata': {'HTTPStatusCode': 404},
                }

        with patch.object(S3PrivateMediaStorage, '_get_client', return_value=fake_client):
            adapter = get_private_storage_adapter()
            self._login(self.admin_a)

            # 1. Explicit NoSuchKey -> None / HTTP 404
            fake_client.fail_on['get_object'] = _FakeS3Error('NoSuchKey', status=404, message='missing key')
            self.assertIsNone(adapter.get_object(missing_pay.payment_proof_path))
            self.assertEqual(self.client.get(f'/admin/payments/{missing_pay.payment_id}/proof').status_code, 404)

            # 2. Explicit NoSuchObject -> None / HTTP 404
            fake_client.fail_on['get_object'] = _FakeS3Error('NoSuchObject', status=404, message='missing obj')
            self.assertIsNone(adapter.get_object(missing_pay.payment_proof_path))
            self.assertEqual(self.client.get(f'/admin/payments/{missing_pay.payment_id}/proof').status_code, 404)

            # 3. Bare HTTP 404 (no explicit S3 Error.Code, or generic '404'/'NotFound') -> PrivateStorageError / HTTP 503
            for bare_err in (_Bare404Error(None), _Bare404Error('404'), _Bare404Error('NotFound')):
                fake_client.fail_on['get_object'] = bare_err
                with self.assertRaises(PrivateStorageError) as ctx_404:
                    adapter.get_object(missing_pay.payment_proof_path)
                self.assertEqual(ctx_404.exception.reason_code, 's3_read_failed')
                r_503 = self.client.get(f'/admin/payments/{missing_pay.payment_id}/proof')
                self.assertEqual(r_503.status_code, 503)
                self.assertIn('no-store', r_503.headers.get('Cache-Control', ''))

            # 4. HEAD-specific 404 in exists() still returns False cleanly
            fake_client.fail_on.clear()
            self.assertFalse(adapter.exists(missing_pay.payment_proof_path))

            # 5. AccessDenied, InvalidAccessKeyId, SignatureDoesNotMatch, NoSuchBucket, 500, timeout, network -> HTTP 503
            fail_closed_cases = [
                (_FakeS3Error('AccessDenied', status=403), 's3_access_denied'),
                (_FakeS3Error('Forbidden', status=403), 's3_access_denied'),
                (_FakeS3Error('InvalidAccessKeyId', status=403), 's3_access_denied'),
                (_FakeS3Error('SignatureDoesNotMatch', status=403), 's3_access_denied'),
                (_FakeS3Error('NoSuchBucket', status=404), 's3_bucket_not_found'),
                (_FakeS3Error('InternalError', status=500), 's3_read_failed'),
                (_FakeTimeoutError('read timed out'), 's3_timeout'),
                (_FakeConnectionError('connection reset'), 's3_network_error'),
            ]
            for exc_obj, expected_code in fail_closed_cases:
                fake_client.fail_on['get_object'] = exc_obj
                with self.assertRaises(PrivateStorageError) as ctx_fc:
                    adapter.get_object(missing_pay.payment_proof_path)
                self.assertEqual(ctx_fc.exception.reason_code, expected_code)
                self.assertEqual(self.client.get(f'/admin/payments/{missing_pay.payment_id}/proof').status_code, 503)
            fake_client.fail_on.clear()

    # ------------------------------------------------------------------
    # 12. Batch B: /health Monotonic Cache, /ready & Startup Freshness, Uncached DB
    # ------------------------------------------------------------------
    def test_12_batch_b_health_cache_ttl_fingerprint_threads_and_ready_startup_freshness(self):
        import threading
        from config import Config, TestingConfig

        # 1. Verify configured defaults
        self.assertEqual(Config.S3_HEALTH_PROBE_CACHE_TTL, 30)
        self.assertEqual(TestingConfig.S3_HEALTH_PROBE_CACHE_TTL, 0)

        self._configure_s3()
        fake_client = _InMemoryS3Client(bucket_name='tha-private-media-test')
        clock = {'now': 1000.0}

        with patch.object(S3PrivateMediaStorage, '_get_client', return_value=fake_client), \
             patch('app.services.time.monotonic', side_effect=lambda: clock['now']):

            # 2. TTL=0 disables caching completely (every /health runs a fresh 4-call probe)
            self.app.config['S3_HEALTH_PROBE_CACHE_TTL'] = 0
            fake_client.calls.clear()
            self.assertEqual(self.client.get('/health').status_code, 200)
            self.assertEqual(len(fake_client.calls), 4)
            self.assertEqual(self.client.get('/health').status_code, 200)
            self.assertEqual(len(fake_client.calls), 8)

            # 3. TTL=30 caches successful /health telemetry within TTL (0 extra S3 calls on 2nd /health)
            self.app.config['S3_HEALTH_PROBE_CACHE_TTL'] = 30
            ApartmentService.clear_s3_health_cache()
            fake_client.calls.clear()
            r_h1 = self.client.get('/health')
            self.assertEqual(r_h1.status_code, 200)
            self.assertEqual(r_h1.get_json()['media_storage'], 'ready')
            self.assertEqual(len(fake_client.calls), 4)

            # Verify raw credentials/secrets never appear in cache keys
            for cache_key in ApartmentService._s3_health_cache.keys():
                self.assertNotIn('TEST_AKIA_FAKE_KEY_ID_0001', cache_key)
                self.assertNotIn('TEST_FAKE_SECRET_KEY_VALUE_DO_NOT_LEAK', cache_key)
                self.assertNotIn('tha-private-media-test', cache_key)

            clock['now'] += 10.0
            r_h2 = self.client.get('/health')
            self.assertEqual(r_h2.status_code, 200)
            self.assertEqual(r_h2.get_json()['media_storage'], 'ready')
            self.assertEqual(len(fake_client.calls), 4)  # Served from cache

            # 4. /health NEVER caches database SELECT 1 (DB outage immediately returns 503 even with warm media cache)
            with patch.object(db.session, 'execute', side_effect=RuntimeError('db down')):
                r_db_down = self.client.get('/health')
            self.assertEqual(r_db_down.status_code, 503)
            self.assertEqual(r_db_down.get_json()['database'], 'disconnected')
            self.assertEqual(len(fake_client.calls), 4)  # Storage telemetry still cached; DB was fresh

            # 5. /ready ALWAYS bypasses /health cache and detects S3 outage immediately
            fake_client.fail_on['head_bucket'] = _FakeConnectionError('s3 outage')
            r_ready_fresh = self.client.get('/ready')
            self.assertEqual(r_ready_fresh.status_code, 503)
            self.assertEqual(r_ready_fresh.get_json()['media_storage'], 'unready')
            self.assertEqual(len(fake_client.calls), 5)  # Fresh head_bucket ran

            # 6. Startup readiness (ApartmentService.verify_persistent_media_storage) also bypasses /health cache
            ok_startup, code_startup = ApartmentService.verify_persistent_media_storage(create_dirs=True)
            self.assertFalse(ok_startup)
            self.assertEqual(code_startup, 's3_network_error')
            self.assertEqual(len(fake_client.calls), 6)

            # 7. Expired TTL triggers a fresh probe on /health AND caches the failed result within TTL
            clock['now'] += 35.0
            r_h_fail1 = self.client.get('/health')
            self.assertEqual(r_h_fail1.status_code, 200)
            self.assertEqual(r_h_fail1.get_json()['media_storage'], 'unready')
            self.assertEqual(len(fake_client.calls), 7)

            clock['now'] += 5.0
            r_h_fail2 = self.client.get('/health')
            self.assertEqual(r_h_fail2.get_json()['media_storage'], 'unready')
            self.assertEqual(len(fake_client.calls), 7)  # Failed result cached within TTL

            # 8. Config fingerprint change immediately invalidates cache reuse
            fake_client.fail_on.clear()
            self.app.config['S3_KEY_PREFIX'] = 'rotated-prefix'
            r_h_rot = self.client.get('/health')
            self.assertEqual(r_h_rot.get_json()['media_storage'], 'ready')
            self.assertEqual(len(fake_client.calls), 11)  # 4 fresh calls triggered by prefix change

            # 9. Thread safety under concurrent status checks
            ApartmentService.clear_s3_health_cache()
            results = []
            errs = []
            barrier = threading.Barrier(4)

            def _health_worker():
                try:
                    with self.app.app_context():
                        barrier.wait(timeout=5)
                        results.append(
                            ApartmentService.verify_persistent_media_storage_status(use_health_cache=True)
                        )
                except Exception as exc:
                    errs.append(exc)

            threads = [threading.Thread(target=_health_worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
            self.assertEqual(errs, [])
            self.assertEqual(results, [(True, True, 'ready')] * 4)

    # ------------------------------------------------------------------
    # 13. Batch B: Direct S3 GET (Zero head_bucket Preflight) & Auth Before S3
    # ------------------------------------------------------------------
    def test_13_batch_b_direct_s3_get_no_preflight_auth_before_s3_and_local_preserved(self):
        self._configure_s3()
        fake_client = _InMemoryS3Client(bucket_name='tha-private-media-test')
        pdf_bytes = _make_pdf_bytes()
        png_bytes = _make_png_bytes(color=(80, 140, 200))

        with patch.object(S3PrivateMediaStorage, '_get_client', return_value=fake_client):
            # Seed private payment proof and private gallery image in S3
            booking = self._create_booking(self.cust_a, day_offset=230)
            payment, p_msg = self.payment_service.process_bank_transfer_deposit(
                booking_id=booking.booking_id,
                amount=250000.00,
                proof_file=FileStorage(io.BytesIO(pdf_bytes), filename='direct_get.pdf', content_type='application/pdf'),
                user_id=self.cust_a.user_id,
            )
            self.assertIsNotNone(payment, p_msg)

            img_unpub, i_msg = self.apt_service.upload_apartment_image(
                apartment_id=self.apt.apartment_id,
                file_obj=FileStorage(io.BytesIO(png_bytes), filename='direct_get.png', content_type='image/png'),
                user_id=self.admin_a.user_id,
                category='bedroom',
                is_published=False,
            )
            self.assertIsNotNone(img_unpub, i_msg)

            # 1. Unauthorized requests MUST execute ZERO S3 operations
            fake_client.calls.clear()
            self._logout()
            self.assertIn(self.client.get(f'/payments/{payment.payment_id}/proof').status_code, (302, 401, 403))
            self.assertIn(self.client.get(f'/admin/payments/{payment.payment_id}/proof').status_code, (302, 401, 403))
            self.assertEqual(self.client.get(f'/apartments/images/{img_unpub.image_id}').status_code, 404)
            self._login(self.cust_b)
            self.assertEqual(self.client.get(f'/payments/{payment.payment_id}/proof').status_code, 403)
            self.assertEqual(fake_client.calls, [])

            # 2. Authorized direct GET across all 4 routes: ZERO head_bucket, EXACTLY ONE get_object each
            self._login(self.cust_a)
            fake_client.calls.clear()
            r1 = self.client.get(f'/payments/{payment.payment_id}/proof')
            self.assertEqual(r1.status_code, 200)
            self.assertEqual([c[0] for c in fake_client.calls], ['get_object'])

            self._login(self.admin_a)
            fake_client.calls.clear()
            r2 = self.client.get(f'/admin/payments/{payment.payment_id}/proof')
            self.assertEqual(r2.status_code, 200)
            self.assertEqual([c[0] for c in fake_client.calls], ['get_object'])

            fake_client.calls.clear()
            r3 = self.client.get(f'/admin/apartments/images/{img_unpub.image_id}/preview')
            self.assertEqual(r3.status_code, 200)
            self.assertEqual([c[0] for c in fake_client.calls], ['get_object'])

            img_unpub.is_published = True
            db.session.commit()
            self._logout()
            fake_client.calls.clear()
            r4 = self.client.get(f'/apartments/images/{img_unpub.image_id}')
            self.assertEqual(r4.status_code, 200)
            self.assertEqual([c[0] for c in fake_client.calls], ['get_object'])

        # 3. Local backend persistent-volume safeguard remains strictly intact
        self.app.config['STORAGE_BACKEND'] = 'local'
        self.app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = True
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('RAILWAY_VOLUME_MOUNT_PATH', None)
            os.environ.pop('PRIVATE_VOLUME_MOUNT_PATH', None)
            r_local_503 = self.client.get(f'/apartments/images/{img_unpub.image_id}')
            self.assertEqual(r_local_503.status_code, 503)
            self._login(self.admin_a)
            r_local_proof_503 = self.client.get(f'/admin/payments/{payment.payment_id}/proof')
            self.assertEqual(r_local_proof_503.status_code, 503)


if __name__ == '__main__':
    unittest.main()
