import math
import os
import sys
import time
from flask import Flask
from config import config
from app.extensions import db, migrate, login_manager, csrf, mail

_startup_audit_logged = False

SUPERADMIN_SESSION_LIFETIME_SECONDS = 21600
SUPERADMIN_AUTH_AT_SESSION_KEY = 'superadmin_auth_at'


def _get_superadmin_session_now():
    """Return current Unix epoch seconds used for SuperAdmin session expiry."""
    return float(time.time())


def _parse_superadmin_auth_timestamp(raw_val):
    """Parse and validate an authenticated SuperAdmin timestamp; fail closed on invalid input."""
    if raw_val is None or isinstance(raw_val, bool):
        return None
    if not isinstance(raw_val, (int, float)):
        return None
    val = float(raw_val)
    if not math.isfinite(val) or val <= 0:
        return None
    return val


def stamp_superadmin_auth_session(sess=None):
    """Stamp immutable Stage-3 SuperAdmin authentication timestamp in signed Flask session."""
    from flask import session as flask_session
    target_session = sess if sess is not None else flask_session
    target_session[SUPERADMIN_AUTH_AT_SESSION_KEY] = _get_superadmin_session_now()


def clear_superadmin_auth_session(sess=None):
    """Remove SuperAdmin authentication timestamp from Flask session."""
    from flask import session as flask_session
    target_session = sess if sess is not None else flask_session
    target_session.pop(SUPERADMIN_AUTH_AT_SESSION_KEY, None)


def _is_cli_execution():
    """Returns True when invoked via Flask CLI (e.g. Railway preDeployCommand 'python -m flask db upgrade')."""
    if os.getenv("FLASK_CLI_MODE") == "1":
        return True
    argv = [str(a).lower() for a in (sys.argv or [])]
    if not argv:
        return False
    raw_prog = argv[0].replace('\\', '/')
    prog = os.path.basename(raw_prog)
    parent_dir = os.path.basename(os.path.dirname(raw_prog))
    is_flask_entrypoint = (
        prog in ('flask', 'flask.exe')
        or (prog == '__main__.py' and parent_dir == 'flask')
        or ('-m' in argv and 'flask' in argv)
    )
    if is_flask_entrypoint:
        cli_verbs = {'db', 'init-db', 'seed-db', 'expire-stale-bookings', 'routes', 'shell'}
        if any(v in argv[1:] for v in cli_verbs):
            return True
    return False


def create_app(config_name=None):
    global _startup_audit_logged

    app = Flask(__name__)

    is_railway = (
        os.getenv("RAILWAY_ENVIRONMENT") is not None or
        os.getenv("RAILWAY_ENVIRONMENT_NAME") is not None or
        os.getenv("RAILWAY_SERVICE_ID") is not None
    )
    is_cli_exec = _is_cli_execution()

    if is_railway:
        if config_name and str(config_name).lower().strip() == 'testing':
            if not is_cli_exec:
                raise RuntimeError(
                    "Security violation: refusing to load TestingConfig in Railway production web runtime."
                )
            config_class = config['testing']
        else:
            config_class = config['production']
    else:
        if config_name is None:
            config_name = os.getenv("FLASK_CONFIG") or os.getenv("FLASK_ENV") or "development"
        config_name = str(config_name).lower().strip()
        config_class = config.get(config_name, config['default'])

    app.config.from_object(config_class)
    app.config['IS_RAILWAY_RUNTIME'] = is_railway
    app.config['IS_CLI_EXECUTION'] = is_cli_exec

    # Resolve active storage backend from runtime environment if explicitly set
    raw_storage_backend = os.getenv("STORAGE_BACKEND")
    if raw_storage_backend is not None and raw_storage_backend.strip():
        active_storage_backend = raw_storage_backend.strip().lower()
        app.config['STORAGE_BACKEND'] = active_storage_backend
    else:
        active_storage_backend = str(app.config.get('STORAGE_BACKEND') or 'local').strip().lower()

    # Require verified Railway Persistent Volume for web runtime on Railway (never during CLI/preDeployCommand or tests).
    # When STORAGE_BACKEND='local' on Railway production web runtime, never allow env overrides (e.g. 'false' or '')
    # to disable mandatory persistent volume verification.
    is_railway_prod_web = is_railway and not app.config.get('TESTING', False) and not is_cli_exec
    raw_req_vol = os.getenv("REQUIRE_PERSISTENT_MEDIA_VOLUME")
    if is_railway_prod_web and active_storage_backend == 'local':
        app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = True
    elif is_cli_exec:
        app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = False
    elif raw_req_vol is not None and raw_req_vol.strip() != '':
        app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = raw_req_vol.strip().lower() in ('1', 'true', 'yes', 'on')
    else:
        app.config['REQUIRE_PERSISTENT_MEDIA_VOLUME'] = is_railway_prod_web

    # Non-root security guard for Railway web runtime (POSIX)
    if (
        is_railway
        and not app.config.get('TESTING', False)
        and not is_cli_exec
        and hasattr(os, 'geteuid')
        and os.geteuid() == 0
    ):
        raise RuntimeError(
            "Security violation: refusing to run web application as root (UID 0). "
            "Drop privileges to appuser (UID 10001) via gosu entrypoint."
        )

    # Set Pillow decompression-bomb limit once at startup (thread-safe; never mutated per request)
    try:
        from PIL import Image as PILImage
        PILImage.MAX_IMAGE_PIXELS = 40_000_000
    except Exception:
        pass

    # Ensure upload directory exists
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

    # Startup Environment & Configuration Audit Logger (Printed once per process)
    if not _startup_audit_logged:
        _startup_audit_logged = True
        env_file_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), '.env')
        env_found = os.path.exists(env_file_path)
        print("========================================================================")
        print("            .ENV ENVIRONMENT & STARTUP CONFIGURATION AUDIT              ")
        print("========================================================================")
        print(f"[OK] .env file found: {'Yes (' + env_file_path + ')' if env_found else 'No'}")
        print(f"[OK] .env successfully loaded: Yes")
        print(f"[OK] Number of environment variables loaded: {len(os.environ)}")
        print(f"[OK] PAYSTACK_SECRET_KEY exists: {'Yes' if app.config.get('PAYSTACK_SECRET_KEY') else 'No'}")
        print(f"[OK] PAYSTACK_PUBLIC_KEY exists: {'Yes' if app.config.get('PAYSTACK_PUBLIC_KEY') else 'No'}")
        print(f"[OK] Database URI configured: {'Yes' if app.config.get('SQLALCHEMY_DATABASE_URI') else 'No'}")
        mail_ready = bool(
            app.config.get('MAIL_SERVER')
            and app.config.get('MAIL_USERNAME')
            and app.config.get('MAIL_PASSWORD')
            and not (app.config.get('MAIL_USE_SSL') and app.config.get('MAIL_USE_TLS'))
        )
        print(f"[OK] MAIL configuration loaded: {'Yes' if mail_ready else 'No (incomplete or conflicting SMTP settings)'}")
        print("========================================================================")

    # Configure ProxyFix Middleware for Railway Reverse Proxy Load Balancers
    if app.config.get('USE_PROXY_FIX'):
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1)

    # Production Structured Stream Logging Setup
    import logging
    if not app.debug:
        stream_handler = logging.StreamHandler(sys.stdout)
        stream_handler.setLevel(logging.INFO)
        formatter = logging.Formatter('[%(asctime)s] %(levelname)s in %(module)s: %(message)s')
        stream_handler.setFormatter(formatter)
        app.logger.addHandler(stream_handler)
        app.logger.setLevel(logging.INFO)

    # Initialize extensions
    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    csrf.init_app(app)
    mail.init_app(app)

    # Register CLI commands for controlled database seeding & initialization
    @app.cli.command('init-db')
    def init_db_command():
        """Explicitly seed default system roles, admin accounts, and categories."""
        from app.seed import seed_database
        seed_database(app)

    @app.cli.command('seed-db')
    def seed_db_command():
        """Alias for init-db command."""
        from app.seed import seed_database
        seed_database(app)

    # HTTP Security Headers Response Hook
    @app.after_request
    def apply_security_headers(response):
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        return response

    # Defense-in-depth static upload guard: block direct unauthenticated /static/ access
    # to sensitive legacy payment-proof, receipt, and private-media directories while
    # preserving public apartment photos (/static/uploads/properties/), agent referral
    # QR codes (/static/qrcodes/), and standard static assets (/static/images/, css, js).
    _BLOCKED_STATIC_PREFIXES = (
        'uploads/payment_proofs',
        'uploads/receipts',
        'uploads/private_uploads',
        'private_uploads',
    )

    @app.before_request
    def block_sensitive_static_paths():
        import posixpath
        from urllib.parse import unquote
        from flask import request, Response

        def _norm_rel(raw_val):
            val = str(raw_val or '')
            for _ in range(2):
                decoded = unquote(val)
                if decoded == val:
                    break
                val = decoded
            val = val.replace('\\', '/')
            return posixpath.normpath('/' + val).lstrip('/').lower()

        candidates = []
        if request.endpoint == 'static' and request.view_args:
            candidates.append(_norm_rel(request.view_args.get('filename', '')))

        static_prefix = (app.static_url_path or '/static').rstrip('/').lower()
        norm_req = '/' + _norm_rel(request.path)
        if static_prefix and (norm_req == static_prefix or norm_req.startswith(static_prefix + '/')):
            rel_from_path = norm_req[len(static_prefix):].lstrip('/')
            candidates.append(rel_from_path)

        for rel in candidates:
            for blocked in _BLOCKED_STATIC_PREFIXES:
                if rel == blocked or rel.startswith(blocked + '/'):
                    return Response(
                        'Access denied.',
                        status=403,
                        mimetype='text/plain',
                        headers={
                            'Cache-Control': 'private, no-store, no-cache, must-revalidate',
                            'Pragma': 'no-cache',
                            'Expires': '0',
                            'X-Content-Type-Options': 'nosniff',
                        },
                    )

    # Session Referral Capture Hook with Strict Request URL Scope
    @app.before_request
    def capture_referral():
        from flask import request, session
        ref = request.args.get('ref') or request.args.get('referral') or request.args.get('agent_code')
        method = request.args.get('method', 'link')
        if ref is not None:
            ref_str = str(ref).strip()
            if ref_str:
                from app.utils import validate_referral_code, record_referral_history
                agent, is_valid, msg = validate_referral_code(ref_str)
                record_referral_history(ref_str, is_valid, msg, method=method)
                if is_valid and agent:
                    session['referral_code'] = agent.agent_code
                    session['referral_method'] = str(method).strip()
                else:
                    session.pop('referral_code', None)
            else:
                session.pop('referral_code', None)

    @app.before_request
    def enforce_superadmin_session_expiry():
        """Enforce an immutable 6-hour absolute session lifetime for SuperAdmin accounts."""
        from flask import request, session, flash, redirect, url_for, jsonify, g
        from flask_login import current_user, logout_user
        from app.decorators import is_ajax_request, _NO_STORE_HEADERS

        static_prefix = (app.static_url_path or '/static').rstrip('/')
        if request.endpoint == 'static' or (
            static_prefix and (request.path == static_prefix or request.path.startswith(static_prefix + '/'))
        ):
            return None

        if not getattr(current_user, 'is_authenticated', False):
            clear_superadmin_auth_session(session)
            return None

        role_obj = getattr(current_user, 'role', None)
        has_superadmin_claim = SUPERADMIN_AUTH_AT_SESSION_KEY in session
        is_superadmin_account = bool(
            getattr(current_user, 'is_superadmin', False)
            or getattr(current_user, 'superadmin_profile', None) is not None
            or (role_obj is not None and getattr(role_obj, 'hierarchy_level', None) == 4)
        )
        if not is_superadmin_account and not has_superadmin_claim:
            return None

        now_ts = _get_superadmin_session_now()
        auth_at = _parse_superadmin_auth_timestamp(session.get(SUPERADMIN_AUTH_AT_SESSION_KEY))

        is_role_downgraded = has_superadmin_claim and not getattr(current_user, 'is_superadmin', False)
        is_expired = (
            auth_at is None
            or auth_at > now_ts
            or (now_ts - auth_at) >= SUPERADMIN_SESSION_LIFETIME_SECONDS
        )
        if not is_expired and not is_role_downgraded:
            return None

        logout_user()
        session.clear()
        g.pop('_login_user', None)

        if request.endpoint == 'auth.logout':
            flash('Your SuperAdmin session has expired. Please log in again.', 'warning')
            resp = redirect(url_for('admin_panel.admin_login'))
            resp.headers.update(_NO_STORE_HEADERS)
            return resp

        if request.endpoint == 'admin_panel.admin_login':
            if request.method == 'GET':
                flash('Your SuperAdmin session has expired. Please log in again.', 'warning')
            return None

        if is_ajax_request():
            resp = jsonify({
                'success': False,
                'message': 'Your SuperAdmin session has expired. Please log in again.',
                'redirect': url_for('admin_panel.admin_login'),
            })
            resp.status_code = 401
            resp.headers.update(_NO_STORE_HEADERS)
            return resp

        flash('Your SuperAdmin session has expired. Please log in again.', 'warning')
        resp = redirect(url_for('admin_panel.admin_login'))
        resp.headers.update(_NO_STORE_HEADERS)
        return resp

    # Context Processor for Global Persistent Booking Session, Bank Details & SEO Metadata
    @app.context_processor
    def inject_global_context():
        from app.utils import get_booking_session
        return {
            'booking_session': get_booking_session(),
            'bank_name': app.config.get('BANK_NAME', ''),
            'account_number': app.config.get('ACCOUNT_NUMBER', ''),
            'account_name': app.config.get('ACCOUNT_NAME', ''),
            'ga_measurement_id': app.config.get('GA_MEASUREMENT_ID', ''),
            'google_ads_conversion_id': app.config.get('GOOGLE_ADS_CONVERSION_ID', ''),
            'meta_pixel_id': app.config.get('META_PIXEL_ID', ''),
            'site_url': app.config.get('SITE_URL', 'https://theheightapartment.com')
        }

    # Global CSRF Error Handler
    from flask_wtf.csrf import CSRFError
    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        from flask import request, jsonify, flash, redirect, url_for
        is_ajax = request.is_json or request.headers.get('Accept') == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        msg = 'CSRF verification failed or session expired. Please refresh the page and try again.'
        if is_ajax:
            return jsonify({'success': False, 'message': msg}), 400
        flash(msg, 'danger')
        return redirect(request.referrer or url_for('public.index'))

    # Global 413 Request Entity Too Large Handler (Multi-Image Upload Protection)
    from werkzeug.exceptions import RequestEntityTooLarge
    @app.errorhandler(RequestEntityTooLarge)
    def handle_request_too_large(e):
        from flask import request, jsonify, flash, redirect, url_for
        max_mb = max(1, int((app.config.get('MAX_CONTENT_LENGTH') or (48 * 1024 * 1024)) / (1024 * 1024)))
        msg = f'Total upload size exceeds the maximum allowed request limit of {max_mb} MB (max 8 MB per photograph).'
        is_ajax = request.is_json or request.headers.get('Accept') == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        if is_ajax:
            return jsonify({'success': False, 'message': msg}), 413
        flash(msg, 'danger')
        return redirect(request.referrer or url_for('public.index'))

    # Non-fatal startup media storage readiness check (web runtime only; CLI/preDeployCommand exempted)
    if not app.config.get('TESTING', False) and not app.config.get('IS_CLI_EXECUTION', False):
        try:
            with app.app_context():
                from app.services import ApartmentService
                storage_ready, storage_code = ApartmentService.verify_persistent_media_storage(create_dirs=True)
                if not storage_ready:
                    app.logger.error(
                        f"[MEDIA] Persistent media storage is NOT ready on startup (reason={storage_code}). "
                        f"Private media reads/writes will fail closed until volume is mounted and writable."
                    )
        except Exception as storage_init_err:
            app.logger.error(f"[MEDIA] Startup storage verification raised {type(storage_init_err).__name__}.")

    # Register all routes cleanly without Blueprints
    from app.routes import init_routes
    init_routes(app)

    # Register CLI command for periodic background/cron execution
    @app.cli.command("expire-stale-bookings")
    def expire_stale_bookings_cli():
        """Expire stale pending bookings older than timeout (default 30 mins)."""
        from app.services import BookingService
        bs = BookingService()
        bs.expire_stale_pending_bookings()
        print("[OK] Stale pending bookings expiration task completed.")

    return app
