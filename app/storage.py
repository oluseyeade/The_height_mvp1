"""
Private Media Storage Abstraction for The Height MVP1.

Supports two strictly separated private media backends:
  - 'local': Existing hardened filesystem backend (local development, isolated tests,
             or single non-static persistent volume deployments).
  - 's3':    Private S3-compatible object storage using boto3 (Railway Storage Buckets,
             Amazon S3, Cloudflare R2, etc.) with server-side credentials only.

Security invariants:
  - Private object categories are strictly restricted to:
      * private/properties/<filename>
      * private/payment_proofs/<filename>
      * private/legacy_recovery/<filename>
    plus an internal readiness-probe prefix:
      * private/_health_probes/<probe_filename>
  - Existing public apartment photos under app/static/uploads/properties/ and
    app/static/images/ remain strictly on the filesystem-backed public static tree
    and are NEVER redirected to S3.
  - When STORAGE_BACKEND='s3', the adapter NEVER silently falls back to local disk.
  - No public ACLs, no public object URLs, no presigned URLs for sensitive evidence,
    and no credentials or raw provider payloads in logs or error messages.
"""

import mimetypes
import os
import re
import uuid
from urllib.parse import urlparse

from flask import current_app


SUPPORTED_STORAGE_BACKENDS = ('local', 's3')

ALLOWED_PRIVATE_PREFIXES = (
    'private/properties/',
    'private/payment_proofs/',
    'private/legacy_recovery/',
)

HEALTH_PROBE_PREFIX = 'private/_health_probes/'

_SAFE_FILENAME_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9._-]{0,199}$')
_SAFE_KEY_PREFIX_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9/_-]{0,127}$')


class PrivateStorageError(OSError):
    """
    Non-disclosing storage error raised on private backend failure or misconfiguration.
    Inherits OSError so existing route and service rollback handlers fail closed cleanly.
    """

    def __init__(self, message, reason_code='storage_unavailable', errno_val=None):
        if errno_val is not None:
            super().__init__(errno_val, message)
        else:
            super().__init__(message)
        self.reason_code = reason_code


def get_storage_backend_name(app=None):
    """Returns the normalized configured STORAGE_BACKEND ('local', 's3', or raw invalid value)."""
    cfg = app.config if app is not None else current_app.config
    return str(cfg.get('STORAGE_BACKEND') or 'local').strip().lower()


def is_private_storage_key(rel_key):
    raw = str(rel_key or '').strip().replace('\\', '/')
    return raw.startswith(ALLOWED_PRIVATE_PREFIXES)


def validate_private_object_key(rel_key, allow_probe=False):
    """
    Validates a logical private object key and returns the normalized key string.
    Rejects traversal, null bytes, backslashes, URL schemes, absolute paths,
    nested subdirectories, hidden dot-files, and unknown prefixes.
    Raises PrivateStorageError(reason_code='invalid_object_key') on violation.
    """
    if not isinstance(rel_key, str):
        raise PrivateStorageError("Invalid private object key.", reason_code='invalid_object_key')

    raw = rel_key.strip()
    if (
        not raw
        or '\x00' in raw
        or '\\' in raw
        or raw.startswith(('/', 'http://', 'https://', 's3://'))
        or '..' in raw.split('/')
        or '.' in raw.split('/')
    ):
        raise PrivateStorageError("Unsafe private object key rejected.", reason_code='invalid_object_key')

    allowed = ALLOWED_PRIVATE_PREFIXES + ((HEALTH_PROBE_PREFIX,) if allow_probe else ())
    matched_prefix = None
    for prefix in allowed:
        if raw.startswith(prefix):
            matched_prefix = prefix
            break

    if not matched_prefix:
        raise PrivateStorageError("Unsupported private object category.", reason_code='invalid_object_key')

    filename = raw[len(matched_prefix):]
    if not filename or '/' in filename or not _SAFE_FILENAME_RE.match(filename):
        raise PrivateStorageError("Invalid private object filename.", reason_code='invalid_object_key')

    return raw


def guess_content_type(rel_key, default='application/octet-stream'):
    mime, _ = mimetypes.guess_type(str(rel_key or ''))
    return mime or default


def _normalize_optional_key_prefix(raw_prefix):
    val = str(raw_prefix or '').strip().strip('/')
    if not val:
        return ''
    if '\x00' in val or '\\' in val or '//' in val or '..' in val.split('/') or not _SAFE_KEY_PREFIX_RE.match(val):
        raise PrivateStorageError("Invalid S3_KEY_PREFIX configuration.", reason_code='s3_config_invalid')
    return val


def _extract_s3_error_details(exc):
    """
    Safely extracts (explicit_error_code, http_status_code) from a boto3/botocore
    exception without exposing sensitive details or provider payloads.
    """
    explicit_code = ''
    http_status = None
    response = getattr(exc, 'response', None)
    if isinstance(response, dict):
        err = response.get('Error')
        if isinstance(err, dict):
            code = str(err.get('Code') or '').strip()
            if code:
                explicit_code = code
        meta = response.get('ResponseMetadata')
        if isinstance(meta, dict):
            status = meta.get('HTTPStatusCode')
            if status is not None:
                try:
                    http_status = int(status)
                except (TypeError, ValueError):
                    http_status = None
    return explicit_code, http_status


def _extract_s3_error_code(exc):
    """Safely extracts only the structured S3/botocore error code without exposing sensitive details."""
    explicit_code, http_status = _extract_s3_error_details(exc)
    if explicit_code:
        return explicit_code
    if http_status is not None:
        return str(http_status)
    return ''


def _classify_s3_exception(exc, default_code='s3_operation_failed', allow_http_404_not_found=False):
    """
    Maps boto3/botocore exceptions to stable, non-sensitive internal reason codes.

    Error classification rules:
      - Explicit S3 object-not-found codes ('NoSuchKey', 'NoSuchObject') always map to
        's3_object_not_found'.
      - Bare HTTP 404 or generic 'NotFound'/'404' (without NoSuchKey/NoSuchObject) maps to
        's3_object_not_found' ONLY when allow_http_404_not_found=True (e.g. HEAD operations
        which carry no XML error body). For direct GET operations (allow_http_404_not_found=False),
        a bare HTTP 404 is treated as an infrastructure/configuration failure (default_code -> 503).
      - NoSuchBucket, AccessDenied/Forbidden/403, credential/signature/401 errors, timeouts,
        network failures, and 5xx errors always remain fail-closed storage failures.
    """
    if isinstance(exc, PrivateStorageError):
        return exc.reason_code

    explicit_code, http_status = _extract_s3_error_details(exc)
    err_code_lower = explicit_code.lower()
    cls_name = type(exc).__name__.lower()

    if err_code_lower in ('nosuchkey', 'nosuchobject'):
        return 's3_object_not_found'
    if err_code_lower in ('nosuchbucket',):
        return 's3_bucket_not_found'
    if allow_http_404_not_found and (
        err_code_lower in ('notfound', '404')
        or (not err_code_lower and http_status == 404)
    ):
        return 's3_object_not_found'
    if (
        err_code_lower in (
            'accessdenied',
            'forbidden',
            '403',
            'invalidaccesskeyid',
            'signaturedoesnotmatch',
            'invalidtoken',
            'expiredtoken',
            '401',
        )
        or http_status in (401, 403)
    ):
        return 's3_access_denied'
    if 'timeout' in cls_name:
        return 's3_timeout'
    if any(tok in cls_name for tok in ('endpointconnection', 'connection', 'ssl', 'proxy', 'socket')):
        return 's3_network_error'
    if any(tok in cls_name for tok in ('nocredentials', 'partialcredentials', 'credential')):
        return 's3_missing_credentials'
    return default_code


class LocalPrivateMediaStorage:
    """
    Filesystem-backed private media adapter delegating to ApartmentService / PaymentService
    directory containment, mountpoint verification, and atomic-write invariants.
    """

    backend_name = 'local'

    def _target_dir_and_path(self, rel_key, create_dirs=False, require_writable=False):
        from app.services import ApartmentService, PaymentService

        clean_key = validate_private_object_key(rel_key, allow_probe=False)
        if clean_key.startswith('private/properties/'):
            target_dir = ApartmentService._private_upload_dir(
                create_dirs=create_dirs,
                require_writable=require_writable,
            )
            filename = clean_key[len('private/properties/'):]
        elif clean_key.startswith('private/payment_proofs/'):
            target_dir = PaymentService._private_payment_proofs_dir(
                create_dirs=create_dirs,
                require_writable=require_writable,
            )
            filename = clean_key[len('private/payment_proofs/'):]
        elif clean_key.startswith('private/legacy_recovery/'):
            target_dir = ApartmentService._legacy_recovery_dir(
                create_dirs=create_dirs,
                require_writable=require_writable,
            )
            filename = clean_key[len('private/legacy_recovery/'):]
        else:
            raise PrivateStorageError("Unsupported private object category.", reason_code='invalid_object_key')

        abs_path = os.path.join(target_dir, filename)
        if os.path.islink(abs_path) or not ApartmentService._is_path_within(target_dir, abs_path):
            raise PrivateStorageError("Resolved storage path failed security containment check.", reason_code='invalid_object_key')
        return target_dir, abs_path

    def put_object(self, rel_key, data, content_type='application/octet-stream', allow_overwrite=False):
        from app.services import ApartmentService

        if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
            raise PrivateStorageError("Cannot store empty private media payload.", reason_code='empty_payload')

        target_dir, abs_path = self._target_dir_and_path(rel_key, create_dirs=True, require_writable=True)
        if not allow_overwrite and os.path.exists(abs_path):
            raise PrivateStorageError("Target private object already exists.", reason_code='object_already_exists')

        ApartmentService._atomic_write_bytes(target_dir, abs_path, bytes(data))
        return abs_path

    def get_object(self, rel_key):
        try:
            _, abs_path = self._target_dir_and_path(rel_key, create_dirs=False, require_writable=False)
        except PrivateStorageError:
            raise
        except OSError as err:
            raise PrivateStorageError("Local private media storage unavailable.", reason_code='local_storage_unavailable') from err

        if not os.path.isfile(abs_path) or os.path.islink(abs_path):
            return None

        st = os.stat(abs_path)
        with open(abs_path, 'rb') as fh:
            payload = fh.read()
        return payload, {
            'content_type': guess_content_type(rel_key),
            'mtime': int(st.st_mtime),
            'size': int(st.st_size),
            'abs_path': abs_path,
        }

    def exists(self, rel_key):
        try:
            _, abs_path = self._target_dir_and_path(rel_key, create_dirs=False, require_writable=False)
        except OSError:
            return False
        return os.path.isfile(abs_path) and not os.path.islink(abs_path)

    def delete_object(self, rel_key):
        try:
            _, abs_path = self._target_dir_and_path(rel_key, create_dirs=False, require_writable=False)
        except OSError:
            return False
        if not os.path.exists(abs_path):
            return True
        if os.path.islink(abs_path):
            return False
        os.remove(abs_path)
        return True


class S3PrivateMediaStorage:
    """
    Private S3-compatible object storage adapter (Railway Storage Buckets, AWS S3,
    Cloudflare R2, etc.) using server-side credentials only.
    Never sets public ACLs, never generates public URLs, and never falls back to local disk.
    """

    backend_name = 's3'

    def __init__(
        self,
        bucket,
        access_key_id,
        secret_access_key,
        endpoint_url=None,
        region='auto',
        addressing_style='auto',
        connect_timeout=5,
        read_timeout=15,
        max_attempts=2,
        key_prefix='',
        testing_mode=False,
        client=None,
    ):
        self.bucket = str(bucket or '').strip()
        self.access_key_id = str(access_key_id or '').strip()
        self.secret_access_key = str(secret_access_key or '').strip()
        self.endpoint_url = str(endpoint_url or '').strip() or None
        self.region = str(region or 'auto').strip() or 'auto'
        self.addressing_style = str(addressing_style or 'auto').strip().lower()
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self.max_attempts = max_attempts
        self.key_prefix = str(key_prefix or '').strip()
        self.testing_mode = bool(testing_mode)
        self._injected_client = client
        self._client = None

    @classmethod
    def from_app(cls, app=None, client=None):
        cfg = app.config if app is not None else current_app.config
        return cls(
            bucket=cfg.get('S3_BUCKET'),
            access_key_id=cfg.get('S3_ACCESS_KEY_ID'),
            secret_access_key=cfg.get('S3_SECRET_ACCESS_KEY'),
            endpoint_url=cfg.get('S3_ENDPOINT_URL'),
            region=cfg.get('S3_REGION') or 'auto',
            addressing_style=cfg.get('S3_ADDRESSING_STYLE') or 'auto',
            connect_timeout=cfg.get('S3_CONNECT_TIMEOUT', 5),
            read_timeout=cfg.get('S3_READ_TIMEOUT', 15),
            max_attempts=cfg.get('S3_MAX_ATTEMPTS', 2),
            key_prefix=cfg.get('S3_KEY_PREFIX') or '',
            testing_mode=bool(cfg.get('TESTING', False)),
            client=client,
        )

    def validate_config(self):
        """
        Validates required S3 configuration before any network call.
        Returns (True, 'ok') or (False, non_sensitive_reason_code).
        """
        if not self.bucket:
            return False, 's3_config_invalid'
        if not self.access_key_id or not self.secret_access_key:
            return False, 's3_missing_credentials'
        if self.addressing_style not in ('auto', 'virtual', 'path'):
            return False, 's3_config_invalid'

        try:
            c_to = float(self.connect_timeout)
            r_to = float(self.read_timeout)
            attempts = int(self.max_attempts)
        except (TypeError, ValueError):
            return False, 's3_config_invalid'
        if c_to <= 0 or r_to <= 0 or attempts < 1:
            return False, 's3_config_invalid'

        if self.endpoint_url:
            parsed = urlparse(self.endpoint_url)
            if parsed.scheme not in ('https', 'http') or not parsed.netloc:
                return False, 's3_config_invalid'
            if parsed.scheme == 'http':
                host = (parsed.hostname or '').lower()
                if not (self.testing_mode and host in ('localhost', '127.0.0.1')):
                    return False, 's3_config_invalid'

        try:
            _normalize_optional_key_prefix(self.key_prefix)
        except PrivateStorageError:
            return False, 's3_config_invalid'

        return True, 'ok'

    def _full_object_key(self, rel_key, allow_probe=False):
        clean_key = validate_private_object_key(rel_key, allow_probe=allow_probe)
        prefix = _normalize_optional_key_prefix(self.key_prefix)
        return f"{prefix}/{clean_key}" if prefix else clean_key

    def _get_client(self):
        ok, reason = self.validate_config()
        if not ok:
            raise PrivateStorageError(f"S3 private storage configuration invalid ({reason}).", reason_code=reason)

        if self._injected_client is not None:
            return self._injected_client
        if self._client is not None:
            return self._client

        try:
            import boto3
            from botocore.config import Config as BotoConfig
        except ImportError as imp_err:
            raise PrivateStorageError(
                "S3 private storage dependency (boto3) is not installed.",
                reason_code='s3_dependency_missing',
            ) from imp_err

        s3_cfg = {}
        if self.addressing_style in ('virtual', 'path'):
            s3_cfg['addressing_style'] = self.addressing_style

        boto_cfg = BotoConfig(
            signature_version='s3v4',
            connect_timeout=float(self.connect_timeout),
            read_timeout=float(self.read_timeout),
            retries={'max_attempts': int(self.max_attempts), 'mode': 'standard'},
            s3=s3_cfg,
        )

        client_kwargs = {
            'service_name': 's3',
            'region_name': self.region,
            'aws_access_key_id': self.access_key_id,
            'aws_secret_access_key': self.secret_access_key,
            'config': boto_cfg,
        }
        if self.endpoint_url:
            client_kwargs['endpoint_url'] = self.endpoint_url

        self._client = boto3.client(**client_kwargs)
        return self._client

    def exists(self, rel_key, allow_probe=False):
        full_key = self._full_object_key(rel_key, allow_probe=allow_probe)
        client = self._get_client()
        try:
            client.head_object(Bucket=self.bucket, Key=full_key)
            return True
        except Exception as exc:
            code = _classify_s3_exception(
                exc,
                default_code='s3_read_failed',
                allow_http_404_not_found=True,
            )
            if code == 's3_object_not_found':
                return False
            raise PrivateStorageError(f"S3 private storage check failed ({code}).", reason_code=code) from None

    def put_object(self, rel_key, data, content_type='application/octet-stream', allow_overwrite=False, allow_probe=False):
        if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
            raise PrivateStorageError("Cannot upload empty private media payload.", reason_code='empty_payload')

        full_key = self._full_object_key(rel_key, allow_probe=allow_probe)
        client = self._get_client()

        if not allow_overwrite and self.exists(rel_key, allow_probe=allow_probe):
            raise PrivateStorageError("Target private object already exists in bucket.", reason_code='s3_object_exists')

        try:
            # Strictly private upload: NEVER pass ACL='public-read' or any public grant.
            client.put_object(
                Bucket=self.bucket,
                Key=full_key,
                Body=bytes(data),
                ContentType=str(content_type or 'application/octet-stream'),
            )
            return full_key
        except Exception as exc:
            code = _classify_s3_exception(exc, default_code='s3_write_failed')
            raise PrivateStorageError(f"S3 private media upload failed ({code}).", reason_code=code) from None

    def get_object(self, rel_key, allow_probe=False):
        full_key = self._full_object_key(rel_key, allow_probe=allow_probe)
        client = self._get_client()
        try:
            resp = client.get_object(Bucket=self.bucket, Key=full_key)
            body = resp.get('Body') if isinstance(resp, dict) else None
            if body is None:
                raise PrivateStorageError("S3 response missing object body.", reason_code='s3_read_failed')
            try:
                payload = body.read()
            finally:
                close_fn = getattr(body, 'close', None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass

            etag = str(resp.get('ETag') or '').strip('"') if isinstance(resp, dict) else ''
            content_type = (
                (resp.get('ContentType') if isinstance(resp, dict) else None)
                or guess_content_type(rel_key)
            )
            content_length = (
                int(resp.get('ContentLength'))
                if isinstance(resp, dict) and resp.get('ContentLength') is not None
                else len(payload)
            )
            return payload, {
                'content_type': content_type,
                'etag': etag,
                'size': content_length,
            }
        except Exception as exc:
            code = _classify_s3_exception(
                exc,
                default_code='s3_read_failed',
                allow_http_404_not_found=False,
            )
            if code == 's3_object_not_found':
                return None
            raise PrivateStorageError(f"S3 private media read failed ({code}).", reason_code=code) from None

    def delete_object(self, rel_key, allow_probe=False):
        full_key = self._full_object_key(rel_key, allow_probe=allow_probe)
        client = self._get_client()
        try:
            client.delete_object(Bucket=self.bucket, Key=full_key)
            return True
        except Exception as exc:
            code = _classify_s3_exception(exc, default_code='s3_delete_failed')
            raise PrivateStorageError(f"S3 private media delete failed ({code}).", reason_code=code) from None

    def verify_read_write_status(self, require_writable=True):
        """
        Consolidated S3 readiness probe returning (read_ok: bool, write_ok: bool, status_code: str).

        Execution sequence when require_writable=True:
          1. Single head_bucket check.
          2. Single PUT of a unique UUID probe object under 'private/_health_probes/' with
             allow_overwrite=True (avoids an unnecessary head_object preflight).
          3. Single GET + exact payload match verification.
          4. Single DELETE cleanup in finally (never duplicated).

        Cleanup invariant:
          - Readiness NEVER reports success if cleanup deletion fails.
          - If both the probe and cleanup fail, the primary failure reason is preserved
            and cleanup failure is logged safely without exposing credentials or payloads.
        """
        ok, reason = self.validate_config()
        if not ok:
            return False, False, reason

        try:
            client = self._get_client()
        except PrivateStorageError as err:
            return False, False, err.reason_code

        # 1. Verify bucket exists and credentials can access it (1 head_bucket call)
        try:
            client.head_bucket(Bucket=self.bucket)
        except Exception as exc:
            code = _classify_s3_exception(
                exc,
                default_code='s3_bucket_unreachable',
                allow_http_404_not_found=True,
            )
            if code == 's3_object_not_found':
                code = 's3_bucket_not_found'
            return False, False, code

        if not require_writable:
            return True, False, 'ready'

        # 2. Safe write -> read-back -> single delete probe under dedicated probe prefix
        probe_token = uuid.uuid4().hex
        probe_rel_key = f"{HEALTH_PROBE_PREFIX}probe_{probe_token}.tmp"
        probe_payload = f"tha-s3-probe-{probe_token}".encode('ascii')
        probe_created = False
        read_ok = True
        primary_failure = None

        try:
            self.put_object(
                probe_rel_key,
                probe_payload,
                content_type='text/plain',
                allow_overwrite=True,
                allow_probe=True,
            )
            probe_created = True

            try:
                read_res = self.get_object(probe_rel_key, allow_probe=True)
            except PrivateStorageError as get_err:
                if get_err.reason_code in (
                    's3_access_denied',
                    's3_bucket_not_found',
                    's3_timeout',
                    's3_network_error',
                    's3_missing_credentials',
                    's3_config_invalid',
                ):
                    read_ok = False
                primary_failure = get_err.reason_code
            except Exception as get_exc:
                read_ok = False
                primary_failure = _classify_s3_exception(get_exc, default_code='s3_probe_failed')
            else:
                if not read_res or read_res[0] != probe_payload:
                    primary_failure = 's3_probe_read_mismatch'
        except PrivateStorageError as err:
            primary_failure = err.reason_code
        except Exception as exc:
            primary_failure = _classify_s3_exception(exc, default_code='s3_probe_failed')
        finally:
            if probe_created:
                try:
                    self.delete_object(probe_rel_key, allow_probe=True)
                except PrivateStorageError as del_err:
                    cleanup_code = del_err.reason_code
                    try:
                        current_app.logger.warning(
                            f"[MEDIA] S3 readiness probe cleanup failed (reason={cleanup_code})."
                        )
                    except RuntimeError:
                        pass
                    if primary_failure is None:
                        primary_failure = cleanup_code
                except Exception as del_exc:
                    cleanup_code = _classify_s3_exception(del_exc, default_code='s3_delete_failed')
                    try:
                        current_app.logger.warning(
                            f"[MEDIA] S3 readiness probe cleanup failed (reason={cleanup_code})."
                        )
                    except RuntimeError:
                        pass
                    if primary_failure is None:
                        primary_failure = cleanup_code

        if primary_failure is not None:
            return read_ok, False, primary_failure

        return True, True, 'ready'

    def verify_readiness(self, require_writable=True):
        """
        Verifies S3 bucket access and (when require_writable=True) executes the consolidated
        write -> read-verify -> single-delete probe inside 'private/_health_probes/'.
        Returns (is_ready: bool, non_sensitive_status_code: str).
        """
        read_ok, write_ok, status_code = self.verify_read_write_status(require_writable=require_writable)
        is_ready = (read_ok and write_ok) if require_writable else read_ok
        return is_ready, status_code


def get_private_storage_adapter(app=None):
    """
    Factory returning the active private-media storage adapter.
    Never falls back silently from 's3' to 'local'.
    """
    backend = get_storage_backend_name(app=app)
    if backend == 'local':
        return LocalPrivateMediaStorage()
    if backend == 's3':
        return S3PrivateMediaStorage.from_app(app=app)
    raise PrivateStorageError(
        f"Unsupported STORAGE_BACKEND configuration.",
        reason_code='unsupported_storage_backend',
    )
