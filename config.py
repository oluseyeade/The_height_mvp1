import os
from email.utils import parseaddr
from dotenv import load_dotenv

basedir = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(basedir, '.env'), override=False)

def _is_localhost(val):
    if not val:
        return False
    s = str(val).lower().strip()
    return 'localhost' in s or '127.0.0.1' in s

_db_diagnostic_logged = False

def _log_safe_db_diagnostics(db_uri, source, is_production):
    global _db_diagnostic_logged
    if _db_diagnostic_logged:
        return
    _db_diagnostic_logged = True
    try:
        db_url_present = "YES" if os.environ.get('DATABASE_URL') else "NO"
        mysql_url_present = "YES" if os.environ.get('MYSQL_URL') else "NO"
        mysql_private_url_present = "YES" if os.environ.get('MYSQL_PRIVATE_URL') else "NO"
        mysql_host_present = "YES" if (os.environ.get('MYSQLHOST') or os.environ.get('MYSQLPRIVATEHOST') or os.environ.get('MYSQL_HOST')) else "NO"
        railway_env_present = "YES" if (os.environ.get('RAILWAY_ENVIRONMENT') or os.environ.get('RAILWAY_ENVIRONMENT_NAME') or os.environ.get('RAILWAY_SERVICE_ID')) else "NO"

        host = 'N/A'
        port = 'N/A'
        if db_uri and '://' in db_uri:
            rest = db_uri.split('://', 1)[1]
            if '@' in rest:
                host_part = rest.split('@', 1)[1]
            else:
                host_part = rest
            if '/' in host_part:
                hp = host_part.split('/', 1)[0]
            else:
                hp = host_part
            if ':' in hp:
                host, port = hp.split(':', 1)
            else:
                host = hp

        print("========================================================================")
        print("              DATABASE CONFIGURATION RESOLUTION DIAGNOSTICS              ")
        print("========================================================================")
        print(f"[INFO] Mode: {'RAILWAY PRODUCTION' if is_production else 'LOCAL DEVELOPMENT'}")
        print(f"[INFO] DATABASE_URL present: {db_url_present}")
        print(f"[INFO] MYSQL_URL present: {mysql_url_present}")
        print(f"[INFO] MYSQL_PRIVATE_URL present: {mysql_private_url_present}")
        print(f"[INFO] MYSQLHOST present: {mysql_host_present}")
        print(f"[INFO] Railway environment: {railway_env_present}")
        print(f"[INFO] Database Source Selected: {source}")
        print(f"[INFO] Resolved database host: {host}")
        print(f"[INFO] Resolved database port: {port}")
        print("========================================================================")
    except Exception as e:
        print(f"[DIAGNOSTICS WARNING] Could not parse DB URI for logging: {e}")

def get_development_database_url():
    env_db_url = os.environ.get('DATABASE_URL', '').strip()
    if env_db_url and not (env_db_url.startswith('your-') or env_db_url == 'x'):
        db_uri = env_db_url
        resolved_source = 'DATABASE_URL'
    else:
        host = (os.environ.get('DB_HOST') or 'localhost').strip()
        user = (os.environ.get('DB_USER') or 'root').strip()
        password = (os.environ.get('DB_PASSWORD') or '').strip()
        port = (os.environ.get('DB_PORT') or '').strip()
        name = (os.environ.get('DB_NAME') or 'the_height').strip()

        pass_part = f":{password}" if password else ""
        port_part = f":{port}" if port else ""
        db_uri = f"mysql+mysqlconnector://{user}{pass_part}@{host}{port_part}/{name}"
        resolved_source = 'Local Development Config'

    if db_uri.startswith('mysql://'):
        db_uri = db_uri.replace('mysql://', 'mysql+mysqlconnector://', 1)

    if '?' not in db_uri and not db_uri.startswith('sqlite'):
        db_uri += '?use_pure=True'

    _log_safe_db_diagnostics(db_uri, resolved_source, is_production=False)
    return db_uri

def get_production_database_url():
    is_prod_env = (
        os.environ.get('FLASK_ENV') == 'production' or
        os.environ.get('FLASK_CONFIG') == 'production' or
        os.environ.get('RAILWAY_ENVIRONMENT') is not None or
        os.environ.get('RAILWAY_ENVIRONMENT_NAME') is not None or
        os.environ.get('RAILWAY_SERVICE_ID') is not None
    )

    resolved_source = None
    db_uri = None

    # Priority 1: DATABASE_URL / DATABASE_PRIVATE_URL / DATABASE_PUBLIC_URL
    for var_name in ['DATABASE_URL', 'DATABASE_PRIVATE_URL', 'DATABASE_PUBLIC_URL']:
        val = os.environ.get(var_name, '').strip()
        if val and not (val.startswith('your-') or val == 'x'):
            if not (is_prod_env and _is_localhost(val)):
                db_uri = val
                resolved_source = var_name
                break

    # Priority 2: MYSQL_URL / MYSQL_PRIVATE_URL / MYSQL_PUBLIC_URL / SQLALCHEMY_DATABASE_URI
    if not db_uri:
        for var_name in ['MYSQL_URL', 'MYSQL_PRIVATE_URL', 'MYSQL_PUBLIC_URL', 'SQLALCHEMY_DATABASE_URI']:
            val = os.environ.get(var_name, '').strip()
            if val and not (val.startswith('your-') or val == 'x'):
                if not (is_prod_env and _is_localhost(val)):
                    db_uri = val
                    resolved_source = var_name
                    break

    # Priority 4: Component variables (MYSQLHOST / MYSQLPRIVATEHOST / MYSQL_HOST)
    if not db_uri:
        host = (os.environ.get('MYSQLHOST') or os.environ.get('MYSQLPRIVATEHOST') or os.environ.get('MYSQL_HOST') or '').strip()
        if host and not (is_prod_env and _is_localhost(host)):
            user = (os.environ.get('MYSQLUSER') or os.environ.get('MYSQL_USER') or 'root').strip()
            password = (os.environ.get('MYSQLPASSWORD') or os.environ.get('MYSQL_PASSWORD') or '').strip()
            port = (os.environ.get('MYSQLPORT') or os.environ.get('MYSQL_PORT') or '').strip()
            name = (os.environ.get('MYSQLDATABASE') or os.environ.get('MYSQL_DATABASE') or os.environ.get('MYSQL_DB') or 'railway').strip()

            pass_part = f":{password}" if password else ""
            port_part = f":{port}" if port else ""
            db_uri = f"mysql+mysqlconnector://{user}{pass_part}@{host}{port_part}/{name}"
            resolved_source = 'MYSQLHOST/Component Variables'

    # Fail fast in Railway production if no valid production URL exists or host resolves to localhost
    if is_prod_env and (not db_uri or _is_localhost(db_uri)):
        raise RuntimeError(
            "Production database configuration is missing. "
            "Set Railway DATABASE_URL or MYSQL_URL, or provide MYSQLHOST, MYSQLPORT, MYSQLUSER, MYSQLPASSWORD and MYSQLDATABASE."
        )

    if not db_uri:
        db_uri = "mysql+mysqlconnector://root@localhost/the_height"
        resolved_source = 'Local Development Fallback'

    if db_uri.startswith('mysql://'):
        db_uri = db_uri.replace('mysql://', 'mysql+mysqlconnector://', 1)

    if '?' not in db_uri and not db_uri.startswith('sqlite'):
        db_uri += '?use_pure=True'

    _log_safe_db_diagnostics(db_uri, resolved_source, is_production=is_prod_env)
    return db_uri

def _normalize_mail_sender(raw_sender, default_name='The Height Apartments', default_email='info@theheightapartments.com'):
    """
    Normalizes either a bare email ('info@theheightapartments.com') or an RFC 5322
    address ('The Height Apartments <info@theheightapartments.com>') into a clean
    (display_name, email_address) tuple without double-wrapping.
    """
    fallback_name = (default_name or 'The Height Apartments').strip() or 'The Height Apartments'
    fallback_email = (default_email or 'info@theheightapartments.com').strip() or 'info@theheightapartments.com'

    if isinstance(raw_sender, (tuple, list)) and len(raw_sender) >= 2:
        raw_name = str(raw_sender[0] or '').strip()
        parsed_name, parsed_email = parseaddr(str(raw_sender[1] or '').strip())
        final_email = (parsed_email or '').strip()
        if not final_email or '@' not in final_email:
            final_email = fallback_email
        final_name = raw_name or parsed_name.strip() or fallback_name
        return (final_name, final_email)

    raw_str = str(raw_sender or '').strip()
    if not raw_str:
        return (fallback_name, fallback_email)

    parsed_name, parsed_email = parseaddr(raw_str)
    final_email = (parsed_email or '').strip()
    if not final_email or '@' not in final_email:
        final_email = fallback_email
    final_name = parsed_name.strip() or fallback_name
    return (final_name, final_email)


def _resolve_mail_transport_settings(raw_port, raw_use_tls, raw_use_ssl):
    """
    Resolves (MAIL_PORT, MAIL_USE_TLS, MAIL_USE_SSL) cleanly:
      - Evaluates MAIL_USE_TLS and MAIL_USE_SSL before choosing default MAIL_PORT.
      - Preserves primary Zoho SSL default: port 465, MAIL_USE_SSL=True, MAIL_USE_TLS=False.
      - When MAIL_PORT is unset and STARTTLS is enabled without SSL, defaults to port 587.
      - Explicit MAIL_PORT always takes precedence.
    """
    use_tls = (str(raw_use_tls).strip().lower() in ('true', 'on', '1')) if raw_use_tls is not None else False
    if raw_use_ssl is not None and str(raw_use_ssl).strip() != '':
        use_ssl = str(raw_use_ssl).strip().lower() in ('true', 'on', '1')
    else:
        use_ssl = not use_tls

    raw_port_str = str(raw_port).strip() if raw_port is not None else ''
    if raw_port_str:
        port = int(raw_port_str)
    else:
        port = 587 if (use_tls and not use_ssl) else 465

    return port, use_tls, use_ssl


def _parse_totp_valid_window(raw_value, default=1):
    try:
        parsed = int(str(raw_value).strip()) if raw_value is not None and str(raw_value).strip() != '' else default
    except (TypeError, ValueError):
        parsed = default
    return max(0, min(parsed, 1))


_get_database_url = get_production_database_url
get_database_uri = get_production_database_url

class Config:
    FLASK_APP = os.environ.get('FLASK_APP', 'starter.py')
    FLASK_ENV = os.environ.get('FLASK_ENV', 'development')
    SECRET_KEY = os.environ.get('SECRET_KEY')
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Official Bank Details (Single Source of Truth)
    BANK_NAME = os.environ.get('BANK_NAME', '')
    ACCOUNT_NUMBER = os.environ.get('ACCOUNT_NUMBER', '')
    ACCOUNT_NAME = os.environ.get('ACCOUNT_NAME', '')

    # File upload configurations
    UPLOAD_FOLDER = os.path.join(basedir, 'app', 'static', 'uploads')
    MAX_CONTENT_LENGTH = int(os.environ.get('MAX_CONTENT_LENGTH', str(48 * 1024 * 1024)))
    MAX_GALLERY_UPLOAD_FILES = int(os.environ.get('MAX_GALLERY_UPLOAD_FILES', '10'))
    ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'pdf'}

    # Private Persistent Media Storage Configuration (Room Gallery, Payment Proofs, Legacy Recovery)
    # Precedence:
    #   - Mount (when REQUIRE_PERSISTENT_MEDIA_VOLUME=True):
    #       1. PRIVATE_VOLUME_MOUNT_PATH
    #       2. RAILWAY_VOLUME_MOUNT_PATH (only when mounted outside app/static)
    #   - Media root:
    #       1. PRIVATE_MEDIA_ROOT (must be a strict child directory inside the validated mount)
    #       2. PRIVATE_VOLUME_MOUNT_PATH/private_uploads
    #       3. RAILWAY_VOLUME_MOUNT_PATH/private_uploads (only when outside app/static)
    #       4. EXPECTED_RAILWAY_VOLUME_MOUNT_PATH/private_uploads (when persistent volume required)
    #       5. <app.instance_path>/private_uploads (local development & isolated testing)
    # Note: Configuration variables alone never prove a genuine mounted persistent volume.
    PRIVATE_VOLUME_MOUNT_PATH = (os.environ.get('PRIVATE_VOLUME_MOUNT_PATH') or '').strip() or None
    EXPECTED_RAILWAY_VOLUME_MOUNT_PATH = (os.environ.get('EXPECTED_RAILWAY_VOLUME_MOUNT_PATH') or '/app/instance').strip()
    PRIVATE_MEDIA_ROOT = (os.environ.get('PRIVATE_MEDIA_ROOT') or '').strip() or None
    REQUIRE_PERSISTENT_MEDIA_VOLUME = False

    # Mail configuration (Zoho Mail SMTP: SSL port 465 primary; STARTTLS port 587 supported)
    MAIL_SERVER = (os.environ.get('MAIL_SERVER') or 'smtppro.zoho.com').strip()
    MAIL_PORT, MAIL_USE_TLS, MAIL_USE_SSL = _resolve_mail_transport_settings(
        os.environ.get('MAIL_PORT'),
        os.environ.get('MAIL_USE_TLS'),
        os.environ.get('MAIL_USE_SSL'),
    )
    MAIL_USERNAME = (os.environ.get('MAIL_USERNAME') or '').strip()
    MAIL_PASSWORD = os.environ.get('MAIL_PASSWORD') or ''
    MAIL_SENDER_NAME = (os.environ.get('MAIL_SENDER_NAME') or 'The Height Apartments').strip()
    _raw_default_sender = (os.environ.get('MAIL_DEFAULT_SENDER') or 'info@theheightapartments.com').strip()
    MAIL_DEFAULT_SENDER = _normalize_mail_sender(
        _raw_default_sender,
        default_name=MAIL_SENDER_NAME,
        default_email='info@theheightapartments.com'
    )
    MAIL_TIMEOUT = int(os.environ.get('MAIL_TIMEOUT') or 15)

    # Paystack configuration
    PAYSTACK_PUBLIC_KEY = os.environ.get('PAYSTACK_PUBLIC_KEY', '')
    PAYSTACK_SECRET_KEY = os.environ.get('PAYSTACK_SECRET_KEY', '')
    PAYSTACK_CALLBACK_URL = os.environ.get('PAYSTACK_CALLBACK_URL', '')
    PAYSTACK_WEBHOOK_SECRET = os.environ.get('PAYSTACK_WEBHOOK_SECRET', '')
    PAYSTACK_INITIALIZE_URL = os.environ.get('PAYSTACK_INITIALIZE_URL', 'https://api.paystack.co/transaction/initialize')
    PAYSTACK_VERIFY_URL = os.environ.get('PAYSTACK_VERIFY_URL', 'https://api.paystack.co/transaction/verify')
    PENDING_BOOKING_TIMEOUT_MINUTES = int(os.environ.get('PENDING_BOOKING_TIMEOUT_MINUTES', 30))

    # Redis & Background Tasks configuration
    REDIS_URL = os.environ.get('REDIS_URL', 'redis://localhost:6379/0')

    # Technical SEO, Web Analytics & Ads Configuration
    GA_MEASUREMENT_ID = os.environ.get('GA_MEASUREMENT_ID', '')
    GOOGLE_ADS_CONVERSION_ID = os.environ.get('GOOGLE_ADS_CONVERSION_ID', '')
    META_PIXEL_ID = os.environ.get('META_PIXEL_ID', '')
    SITE_URL = os.environ.get('SITE_URL', 'https://theheightapartment.com')

    # WhatsApp API configuration
    WHATSAPP_API_TOKEN = os.environ.get('WHATSAPP_API_TOKEN', '')
    WHATSAPP_PHONE_NUMBER = os.environ.get('WHATSAPP_PHONE_NUMBER', '')

    # Super Admin Three-Layer MFA Configuration (Zoho Mail OTP + Google Authenticator TOTP)
    # SUPERADMIN_2FA_EMAIL must match the strictly approved recipient mailbox (fail-closed).
    APPROVED_SUPERADMIN_2FA_EMAIL = 'wolajide@icloud.com'
    SUPERADMIN_2FA_EMAIL = (os.environ.get('SUPERADMIN_2FA_EMAIL') or '').strip()
    SUPERADMIN_TOTP_ENCRYPTION_KEY = (os.environ.get('SUPERADMIN_TOTP_ENCRYPTION_KEY') or '').strip()
    SUPERADMIN_TOTP_ISSUER = (os.environ.get('SUPERADMIN_TOTP_ISSUER') or 'The Height Apartments').strip() or 'The Height Apartments'
    SUPERADMIN_TOTP_VALID_WINDOW = _parse_totp_valid_window(os.environ.get('SUPERADMIN_TOTP_VALID_WINDOW'), default=1)

    # Private Media Storage Backend Configuration ('local' or 's3')
    # - 'local': Filesystem-backed private media storage (local dev / isolated tests /
    #            single non-static persistent volume).
    # - 's3':    Private S3-compatible object storage (Railway Storage Buckets, Amazon S3,
    #            Cloudflare R2) using server-side credentials only. Existing public room
    #            photos under app/static/uploads/ remain strictly on local static storage.
    # Railway Storage Bucket variable mapping (configured explicitly in Railway Variables;
    # not auto-read from provider-specific variable names):
    #   STORAGE_BACKEND=s3
    #   S3_BUCKET=${{<BucketName>.BUCKET}}
    #   S3_ENDPOINT_URL=${{<BucketName>.ENDPOINT}}
    #   S3_REGION=${{<BucketName>.REGION}}
    #   S3_ACCESS_KEY_ID=${{<BucketName>.ACCESS_KEY_ID}}
    #   S3_SECRET_ACCESS_KEY=${{<BucketName>.SECRET_ACCESS_KEY}}
    STORAGE_BACKEND = (os.environ.get('STORAGE_BACKEND') or 'local').strip().lower()
    S3_BUCKET = (os.environ.get('S3_BUCKET') or '').strip()
    S3_ENDPOINT_URL = (os.environ.get('S3_ENDPOINT_URL') or '').strip() or None
    S3_REGION = (os.environ.get('S3_REGION') or 'auto').strip() or 'auto'
    S3_ACCESS_KEY_ID = (os.environ.get('S3_ACCESS_KEY_ID') or '').strip()
    S3_SECRET_ACCESS_KEY = (os.environ.get('S3_SECRET_ACCESS_KEY') or '').strip()
    S3_ADDRESSING_STYLE = (os.environ.get('S3_ADDRESSING_STYLE') or 'auto').strip().lower()
    S3_CONNECT_TIMEOUT = (os.environ.get('S3_CONNECT_TIMEOUT') or '5').strip()
    S3_READ_TIMEOUT = (os.environ.get('S3_READ_TIMEOUT') or '15').strip()
    S3_MAX_ATTEMPTS = (os.environ.get('S3_MAX_ATTEMPTS') or '2').strip()
    S3_KEY_PREFIX = (os.environ.get('S3_KEY_PREFIX') or '').strip()
    _raw_s3_health_ttl = (os.environ.get('S3_HEALTH_PROBE_CACHE_TTL') or '').strip()
    S3_HEALTH_PROBE_CACHE_TTL = max(0, int(_raw_s3_health_ttl)) if _raw_s3_health_ttl.isdigit() else 30

    # Security & Reverse Proxy Settings
    USE_PROXY_FIX = os.environ.get('USE_PROXY_FIX', 'True').lower() in ['true', 'on', '1']
    PREFERRED_URL_SCHEME = os.environ.get('PREFERRED_URL_SCHEME', 'https')
    SESSION_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'

    # SQLAlchemy Production Connection Pool Settings
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_recycle': int(os.environ.get('DB_POOL_RECYCLE', 280)),
        'pool_pre_ping': True,
        'pool_size': int(os.environ.get('DB_POOL_SIZE', 10)),
        'max_overflow': int(os.environ.get('DB_MAX_OVERFLOW', 20))
    }

class LazyDevelopmentURI:
    def __get__(self, instance, owner):
        return get_development_database_url()

class DevelopmentConfig(Config):
    DEBUG = True
    SQLALCHEMY_DATABASE_URI = LazyDevelopmentURI()

class LazyProductionURI:
    def __get__(self, instance, owner):
        secret_key = os.environ.get('SECRET_KEY')
        if not secret_key:
            raise RuntimeError("SECRET_KEY must be configured in production.")
        return get_production_database_url()

class ProductionConfig(Config):
    FLASK_ENV = 'production'
    DEBUG = False
    MAIL_SUPPRESS_SEND = False

    SECRET_KEY = os.environ.get('SECRET_KEY')

    SQLALCHEMY_DATABASE_URI = LazyProductionURI()

    SESSION_COOKIE_SECURE = os.environ.get(
        'SESSION_COOKIE_SECURE', 'True'
    ).lower() in ['true', 'on', '1']

    SESSION_COOKIE_SAMESITE = 'Lax'

    REMEMBER_COOKIE_SECURE = True
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = 'Lax'

class TestingConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = os.environ.get('TEST_DATABASE_URL', 'sqlite:///test_runner.db')
    SQLALCHEMY_ENGINE_OPTIONS = {}
    # Safe mocked mail defaults for isolated automated tests (never connects to live SMTP)
    MAIL_SERVER = 'smtppro.zoho.com'
    MAIL_PORT = 465
    MAIL_USE_SSL = True
    MAIL_USE_TLS = False
    MAIL_USERNAME = 'info@theheightapartments.com'
    MAIL_PASSWORD = 'test-mock-smtp-password'
    MAIL_SENDER_NAME = 'The Height Apartments'
    MAIL_DEFAULT_SENDER = ('The Height Apartments', 'info@theheightapartments.com')
    MAIL_TIMEOUT = 15
    MAIL_SUPPRESS_SEND = True
    # Isolated test-only Super Admin MFA defaults (never used outside TestingConfig)
    SUPERADMIN_2FA_EMAIL = 'wolajide@icloud.com'
    SUPERADMIN_TOTP_ENCRYPTION_KEY = 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY='
    SUPERADMIN_TOTP_ISSUER = 'The Height Apartments'
    SUPERADMIN_TOTP_VALID_WINDOW = 1
    S3_HEALTH_PROBE_CACHE_TTL = 0

config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}
