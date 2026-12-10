import os
import time
import uuid
import json
import threading
import requests
import hashlib
from datetime import datetime, timedelta
from flask import has_request_context, session, current_app, url_for
from app.extensions import db
from app.models import User, Role, Agent, AgentCommission, Apartment, Category, Booking, Payment, Receipt, Availability


class AuditService:
    """
    Thin transactional & durable audit helper built strictly on the existing
    AuditLog and CorporateAuditLog models (no parallel audit tables).
    """

    @staticmethod
    def sanitize_csv_cell(value):
        """
        Neutralizes spreadsheet formula-injection payloads (=, +, -, @, TAB, CR, LF,
        including leading-whitespace bypasses) in untrusted CSV text cells while
        preserving legitimate numeric values (int, float, Decimal, and strict
        negative numeric literals like '-500.00').
        """
        from decimal import Decimal
        import re

        if value is None:
            return ''
        if isinstance(value, (int, float, Decimal)) and not isinstance(value, bool):
            return value
        text = str(value)
        if not text:
            return ''
        if re.fullmatch(r'-\d+(?:\.\d+)?', text):
            return text
        stripped = text.lstrip(' \t\r\n')
        if text[0] in ('=', '+', '-', '@', '\t', '\r', '\n') or (stripped and stripped[0] in ('=', '+', '-', '@')):
            return "'" + text
        return text

    @staticmethod
    def _scrub_secrets(text):
        raw = str(text or '')
        if has_request_context() or current_app:
            try:
                for key in ('MAIL_PASSWORD', 'PAYSTACK_SECRET_KEY', 'SUPERADMIN_TOTP_ENCRYPTION_KEY'):
                    secret = current_app.config.get(key) or ''
                    if secret and secret in raw:
                        raw = raw.replace(secret, '[REDACTED]')
            except RuntimeError:
                pass
        return raw

    @staticmethod
    def add_audit_log(user_id, action, activity_type, module, description, ip_address=None):
        """
        Adds an AuditLog row to the CURRENT db.session so it commits or rolls back
        atomically with the enclosing business transaction. Never suppresses errors.
        """
        from app.models import AuditLog

        entry = AuditLog(
            user_id=user_id,
            action=str(action)[:50],
            activity_type=str(activity_type)[:100],
            module=str(module)[:50],
            description=AuditService._scrub_secrets(description),
            ip_address=(str(ip_address)[:45] if ip_address else None),
            created_at=datetime.utcnow()
        )
        db.session.add(entry)
        return entry

    @staticmethod
    def record_durable_audit_event(
        user_id,
        action,
        activity_type,
        module,
        description,
        ip_address=None,
        corporate_enquiry_id=None,
        old_status=None,
        new_status=None,
        corporate_remarks=None
    ):
        """
        Records an AuditLog (and optional CorporateAuditLog) in an independent short-lived
        SQLAlchemy Session bound to db.engine so security-sensitive rejections and export
        audit records remain durable even when the request business transaction rolls back.
        Must NEVER commit pending business changes on db.session.
        """
        from sqlalchemy.orm import Session
        from app.models import AuditLog, CorporateAuditLog

        clean_desc = AuditService._scrub_secrets(description)
        clean_remarks = AuditService._scrub_secrets(corporate_remarks) if corporate_remarks is not None else clean_desc
        now_utc = datetime.utcnow()

        audit_session = Session(bind=db.engine)
        try:
            audit_session.add(AuditLog(
                user_id=user_id,
                action=str(action)[:50],
                activity_type=str(activity_type)[:100],
                module=str(module)[:50],
                description=clean_desc,
                ip_address=(str(ip_address)[:45] if ip_address else None),
                created_at=now_utc
            ))
            if corporate_enquiry_id is not None:
                audit_session.add(CorporateAuditLog(
                    enquiry_id=corporate_enquiry_id,
                    action=str(action)[:50],
                    old_status=(str(old_status)[:30] if old_status is not None else None),
                    new_status=(str(new_status)[:30] if new_status is not None else None),
                    performed_by=user_id,
                    ip_address=(str(ip_address)[:50] if ip_address else None),
                    remarks=clean_remarks,
                    created_at=now_utc
                ))
            audit_session.commit()
            return True
        except Exception as audit_err:
            try:
                audit_session.rollback()
            except Exception:
                pass
            try:
                current_app.logger.error(
                    f"[AUDIT] Durable audit persistence failed for action={action}: {type(audit_err).__name__}"
                )
            except RuntimeError:
                pass
            return False
        finally:
            audit_session.close()

    @staticmethod
    def record_superadmin_action_log(
        superadmin_id,
        action_type,
        reason,
        ip_address=None,
        target_admin_id=None,
        target_agent_id=None,
        previous_role=None,
        new_role=None,
    ):
        """
        Durably persists a SuperAdminActionLog row in an independent short-lived
        SQLAlchemy Session so privileged MFA lifecycle records survive rollbacks.
        """
        from sqlalchemy.orm import Session
        from app.models import SuperAdminActionLog

        clean_reason = AuditService._scrub_secrets(reason)
        log_session = Session(bind=db.engine)
        try:
            log_session.add(SuperAdminActionLog(
                superadmin_id=superadmin_id,
                target_admin_id=target_admin_id,
                target_agent_id=target_agent_id,
                action_type=str(action_type)[:100],
                previous_role=(str(previous_role)[:50] if previous_role is not None else None),
                new_role=(str(new_role)[:50] if new_role is not None else None),
                reason=clean_reason,
                ip_address=(str(ip_address)[:45] if ip_address else None),
                created_at=datetime.utcnow(),
            ))
            log_session.commit()
            return True
        except Exception as log_err:
            try:
                log_session.rollback()
            except Exception:
                pass
            try:
                current_app.logger.error(
                    f"[AUDIT] SuperAdminActionLog persistence failed for action={action_type}: {type(log_err).__name__}"
                )
            except RuntimeError:
                pass
            return False
        finally:
            log_session.close()

    @staticmethod
    def _canonical_corporate_action(action):
        norm = (action or '').strip().upper()
        if norm.startswith('STATUS_CHANGE_'):
            return 'CORPORATE_STATUS_' + norm[len('STATUS_CHANGE_'):]
        mapping = {
            'ASSIGN_ADMIN': 'ASSIGN_CORPORATE_ADMIN',
            'PREPARE_QUOTATION': 'PREPARE_CORPORATE_QUOTATION',
            'SEND_QUOTATION': 'SEND_CORPORATE_QUOTATION',
            'SEND_QUOTATION_FAILED': 'SEND_CORPORATE_QUOTATION_FAILED',
        }
        return mapping.get(norm, norm)

    @staticmethod
    def _corporate_audit_matches_audit_log(corp_row, audit_row):
        import re

        if (audit_row.module or '').strip().upper() not in ('CORPORATE', 'SECURITY'):
            return False
        if audit_row.user_id != corp_row.performed_by:
            return False
        if AuditService._canonical_corporate_action(corp_row.action) != AuditService._canonical_corporate_action(audit_row.action):
            return False
        if not corp_row.created_at or not audit_row.created_at:
            return False
        if abs((audit_row.created_at - corp_row.created_at).total_seconds()) > 5.0:
            return False

        audit_desc = audit_row.description or ''
        corp_remarks = corp_row.remarks or ''
        if re.search(rf'\bCORP-{int(corp_row.enquiry_id)}\b', audit_desc):
            return True
        if corp_remarks.strip() and corp_remarks.strip() == audit_desc.strip():
            return True
        corp_refs = re.findall(r'\bTHA-CORP-[A-Z0-9]+\b', corp_remarks)
        if any(ref in audit_desc for ref in corp_refs):
            return True
        return False

    @staticmethod
    def _format_historical_corporate_entry(corp_row):
        parts = [f"CORP-{corp_row.enquiry_id}"]
        if corp_row.old_status or corp_row.new_status:
            parts.append(f"status '{corp_row.old_status or ''}' -> '{corp_row.new_status or ''}'")
        if corp_row.remarks:
            parts.append(str(corp_row.remarks).strip())
        description = ": ".join([parts[0], " | ".join(parts[1:])]) if len(parts) > 1 else parts[0]

        class _UnifiedAuditEntry:
            __slots__ = (
                'log_id', 'user_id', 'activity_type', 'description',
                'module', 'action', 'ip_address', 'created_at', '_sort_source', '_sort_id'
            )

            def __init__(self, log_id, user_id, activity_type, description, module, action, ip_address, created_at, sort_source, sort_id):
                self.log_id = log_id
                self.user_id = user_id
                self.activity_type = activity_type
                self.description = description
                self.module = module
                self.action = action
                self.ip_address = ip_address
                self.created_at = created_at
                self._sort_source = sort_source
                self._sort_id = sort_id

        return _UnifiedAuditEntry(
            log_id=f"CORP-{corp_row.log_id}",
            user_id=corp_row.performed_by,
            activity_type='CORPORATE_HISTORICAL_AUDIT',
            description=description,
            module='CORPORATE',
            action=corp_row.action,
            ip_address=corp_row.ip_address,
            created_at=corp_row.created_at,
            sort_source=0,
            sort_id=int(corp_row.log_id or 0)
        )

    @staticmethod
    def get_unified_audit_logs(module_filter='', search_query='', page=None, per_page=15):
        """
        Read-only unified view over AuditLog and historical CorporateAuditLog entries.
        Surfaces historical CorporateAuditLog rows not already represented in AuditLog
        without duplicating paired events and without modifying, rewriting, deleting,
        or backfilling either audit table.
        Returns (entries, pagination_or_none, metrics_dict).
        """
        import math
        from app.models import AuditLog, CorporateAuditLog

        class _UnifiedAuditPagination:
            def __init__(self, items, page_num, per_page_num, total_count):
                self.items = items
                self.page = page_num
                self.per_page = per_page_num
                self.total = total_count
                self.pages = math.ceil(total_count / per_page_num) if total_count > 0 else 0
                self.has_prev = page_num > 1
                self.has_next = page_num < self.pages
                self.prev_num = page_num - 1 if self.has_prev else None
                self.next_num = page_num + 1 if self.has_next else None

            def iter_pages(self, left_edge=2, left_current=2, right_current=5, right_edge=2):
                last = 0
                for num in range(1, self.pages + 1):
                    if (
                        num <= left_edge
                        or (self.page - left_current <= num <= self.page + right_current)
                        or num > self.pages - right_edge
                    ):
                        if last + 1 != num:
                            yield None
                        yield num
                        last = num

        audit_rows = AuditLog.query.order_by(AuditLog.created_at.desc(), AuditLog.log_id.desc()).all()
        corp_rows = CorporateAuditLog.query.order_by(CorporateAuditLog.created_at.desc(), CorporateAuditLog.log_id.desc()).all()

        corp_or_sec_audits = [
            a for a in audit_rows
            if (a.module or '').strip().upper() in ('CORPORATE', 'SECURITY')
        ]
        used_audit_ids = set()
        historical_corp_entries = []

        for c in corp_rows:
            best_match = None
            best_delta = None
            for a in corp_or_sec_audits:
                if a.log_id in used_audit_ids:
                    continue
                if AuditService._corporate_audit_matches_audit_log(c, a):
                    delta = abs((a.created_at - c.created_at).total_seconds())
                    if best_delta is None or delta < best_delta:
                        best_delta = delta
                        best_match = a
            if best_match is not None:
                used_audit_ids.add(best_match.log_id)
            else:
                historical_corp_entries.append(AuditService._format_historical_corporate_entry(c))

        unified = list(audit_rows) + historical_corp_entries
        unified.sort(
            key=lambda row: (
                row.created_at or datetime.min,
                getattr(row, '_sort_source', 1),
                getattr(row, '_sort_id', row.log_id if isinstance(row.log_id, int) else 0)
            ),
            reverse=True
        )

        metrics = {
            'total_logs': len(unified),
            'booking_logs': sum(1 for r in unified if (r.module or '').strip().upper() == 'BOOKINGS'),
            'review_logs': sum(1 for r in unified if (r.module or '').strip().upper() == 'REVIEWS'),
            'security_logs': sum(1 for r in unified if (r.module or '').strip().upper() in ('SECURITY', 'AUTH')),
        }

        filtered = unified
        clean_module = (module_filter or '').strip().lower()
        if clean_module:
            filtered = [r for r in filtered if (r.module or '').strip().lower() == clean_module]

        clean_search = (search_query or '').strip().lower()
        if clean_search:
            filtered = [
                r for r in filtered
                if clean_search in (r.activity_type or '').lower()
                or clean_search in (r.description or '').lower()
                or clean_search in (r.action or '').lower()
            ]

        if page is None:
            return filtered, None, metrics

        safe_page = max(1, int(page))
        safe_per_page = max(1, int(per_page))
        total_filtered = len(filtered)
        start = (safe_page - 1) * safe_per_page
        page_items = filtered[start:start + safe_per_page]
        pagination = _UnifiedAuditPagination(page_items, safe_page, safe_per_page, total_filtered)
        return page_items, pagination, metrics


class UserService:
    def authenticate(self, email, password):
        user = User.query.filter_by(email=email).first()
        if user and user.check_password(password):
            return user, "Authentication successful."
        return None, "Invalid email or password."

    def register_user(self, full_name, email, phone, password, role_name='Customer'):
        existing_user = User.query.filter_by(email=email).first()
        if existing_user:
            return None, "Email address is already registered."

        role = Role.query.filter_by(role_name=role_name).first()
        if not role:
            role = Role(role_name=role_name, hierarchy_level=1)
            db.session.add(role)
            db.session.commit()

        user = User(
            full_name=full_name,
            email=email,
            phone=phone,
            role_id=role.role_id,
            status='active'
        )
        user.set_password(password)

        db.session.add(user)
        db.session.commit()
        return user, "User registered successfully."

class ApartmentService:
    MAX_UNITS_PER_BOOKABLE_CATEGORY = 2
    BOOKABLE_CATEGORY_SPECS = {
        '3-bedrooms': {
            'category_name': '3-Bedrooms',
            'display_name': '3-Bedrooms Premium Apartment',
            'address': '6 Olorunadaba Street, Off Hassan Oyo Street, Dopemu, Ikeja, Lagos.',
            'description': 'Panoramic city views, private terrace, workstation & king-size master suite with 24/7 power.',
            'max_units': 2,
            'bedrooms': 3,
        },
        '2-bedrooms': {
            'category_name': '2-Bedrooms',
            'display_name': '2-Bedrooms Premium Apartment',
            'address': '6 Olorunadaba Street, Off Hassan Oyo Street, Dopemu, Ikeja, Lagos.',
            'description': 'Expansive living room, private terrace & king-size master suite with 24/7 power.',
            'max_units': 2,
            'bedrooms': 2,
        },
    }

    @classmethod
    def get_bookable_category_spec(cls, category_or_name):
        if category_or_name is None:
            return None
        if isinstance(category_or_name, Category):
            if category_or_name.is_active is False:
                return None
            raw_name = category_or_name.name
        else:
            raw_name = str(category_or_name)
        norm = (raw_name or '').strip().lower()
        return cls.BOOKABLE_CATEGORY_SPECS.get(norm)

    @classmethod
    def get_bookable_units_for_category(cls, category_id, for_update=False):
        if not category_id:
            return []
        cat = Category.query.get(category_id)
        spec = cls.get_bookable_category_spec(cat)
        if not spec:
            return []
        q = Apartment.query.filter_by(category_id=category_id, status='available').order_by(Apartment.apartment_id.asc())
        if for_update:
            q = q.with_for_update()
        return q.limit(spec['max_units']).all()

    @classmethod
    def is_apartment_bookable(cls, apartment):
        if not apartment:
            return False
        if (apartment.status or '').strip().lower() != 'available':
            return False
        spec = cls.get_bookable_category_spec(apartment.category)
        if not spec:
            return False
        bookable_ids = [u.apartment_id for u in cls.get_bookable_units_for_category(apartment.category_id)]
        return apartment.apartment_id in bookable_ids

    def get_all_active_apartments(self):
        categories = Category.query.filter_by(is_active=True).order_by(Category.sort_order.asc(), Category.category_id.asc()).all()
        active_units = []
        for cat in categories:
            if self.get_bookable_category_spec(cat):
                active_units.extend(self.get_bookable_units_for_category(cat.category_id))
        return active_units

    def get_featured_apartments(self, limit=4):
        from sqlalchemy.exc import DBAPIError, OperationalError, ProgrammingError
        try:
            categories = Category.query.filter_by(is_active=True).order_by(Category.sort_order.asc(), Category.category_id.asc()).all()
            featured = []
            for cat in categories:
                if not self.get_bookable_category_spec(cat):
                    continue
                units = self.get_bookable_units_for_category(cat.category_id)
                if not units:
                    continue
                featured_unit = next((u for u in units if u.is_featured), units[0])
                featured.append(featured_unit)
                if len(featured) >= limit:
                    break
            return featured
        except (ProgrammingError, OperationalError, DBAPIError) as e:
            err_str = str(e).lower()
            if '1146' in err_str or "doesn't exist" in err_str or 'no such table' in err_str:
                if has_request_context():
                    current_app.logger.warning(f"[DATABASE TABLE WARNING] 'apartments' table unavailable: {e}")
                else:
                    print(f"[DATABASE TABLE WARNING] 'apartments' table unavailable: {e}")
                db.session.rollback()
                return []
            raise

    def get_apartment_by_id(self, apartment_id):
        return Apartment.query.get(apartment_id)

    def get_category_availability(self, category_id, check_in_date=None, check_out_date=None):
        """
        Read-only calculation of category availability based on physical unit inventory
        minus active reservations (confirmed, checked-in, active, corporate pending, and
        unexpired non-corporate pending holds) and management-blocked dates.
        Never modifies database records.
        """
        from sqlalchemy import and_, or_

        units = self.get_bookable_units_for_category(category_id)
        if not units:
            return 0, []
        if not check_in_date or not check_out_date:
            return len(units), units

        if isinstance(check_in_date, str):
            try:
                check_in_date = datetime.strptime(check_in_date.strip(), '%Y-%m-%d').date()
            except ValueError:
                return 0, []
        if isinstance(check_out_date, str):
            try:
                check_out_date = datetime.strptime(check_out_date.strip(), '%Y-%m-%d').date()
            except ValueError:
                return 0, []

        if check_in_date >= check_out_date:
            return 0, []

        if has_request_context():
            timeout_minutes = current_app.config.get('PENDING_BOOKING_TIMEOUT_MINUTES', 30)
        else:
            timeout_minutes = 30
        pending_cutoff = datetime.utcnow() - timedelta(minutes=timeout_minutes)

        free_units = []
        for u in units:
            overlap = Booking.query.filter(
                Booking.apartment_id == u.apartment_id,
                or_(
                    Booking.status.in_(['CONFIRMED', 'confirmed', 'CHECKED_IN', 'checked_in', 'ACTIVE', 'active']),
                    and_(
                        Booking.status.in_(['pending', 'PENDING']),
                        or_(
                            Booking.source == 'corporate',
                            Booking.created_at >= pending_cutoff
                        )
                    )
                ),
                Booking.check_in < check_out_date,
                Booking.check_out > check_in_date
            ).first()
            blocked = Availability.query.filter(
                Availability.apartment_id == u.apartment_id,
                Availability.status == 'blocked',
                Availability.date >= check_in_date,
                Availability.date < check_out_date
            ).first()
            if not overlap and not blocked:
                free_units.append(u)

        return len(free_units), free_units

    def get_category_showcase(self, check_in_date=None, check_out_date=None, category_filter=None):
        categories = Category.query.filter_by(is_active=True).order_by(Category.sort_order.asc(), Category.category_id.asc()).all()
        clean_filter = (category_filter or '').strip().lower()
        showcase = []
        for cat in categories:
            spec = self.get_bookable_category_spec(cat)
            if not spec:
                continue
            if clean_filter and (cat.name or '').strip().lower() != clean_filter:
                continue
            units = self.get_bookable_units_for_category(cat.category_id)
            if not units:
                continue
            primary_unit = units[0]
            avail_count, free_units = self.get_category_availability(cat.category_id, check_in_date, check_out_date)
            showcase.append({
                'category_id': cat.category_id,
                'name': cat.name,
                'description': spec['description'],
                'address': spec['address'],
                'price_per_night': primary_unit.price_per_night,
                'bedrooms': primary_unit.bedrooms,
                'bathrooms': primary_unit.bathrooms,
                'capacity': primary_unit.capacity,
                'cover_image': primary_unit.cover_image,
                'apartment_id': primary_unit.apartment_id,
                'display_title': spec['display_name'],
                'total_units': len(units),
                'available_units_count': avail_count,
                'is_available': avail_count > 0,
                'apartment': primary_unit
            })
        return showcase

    ALLOWED_IMAGE_EXTENSIONS = {'jpg', 'jpeg', 'png', 'webp'}
    ALLOWED_PIL_FORMATS = {'JPEG': 'jpg', 'PNG': 'png', 'WEBP': 'webp'}
    MAX_SINGLE_IMAGE_BYTES = 8 * 1024 * 1024  # 8 MB per image
    MAX_IMAGE_PIXELS = 40_000_000
    MAX_IMAGE_DIMENSION = 10000
    MIN_PUBLISHED_IMAGES = 5
    MAX_IMAGES_PER_APARTMENT = 8
    RECOMMENDED_CATEGORIES = ('bedroom', 'kitchen', 'bathroom', 'sitting_room')
    _s3_health_cache_lock = threading.Lock()
    _s3_health_cache = {}

    @classmethod
    def clear_s3_health_cache(cls):
        """Clears the per-process /health S3 telemetry cache cleanly."""
        with cls._s3_health_cache_lock:
            cls._s3_health_cache.clear()

    @staticmethod
    def _s3_health_config_fingerprint():
        """
        Computes a non-sensitive SHA-256 fingerprint of the active S3 storage
        configuration so /health cache entries are never reused across config changes
        and raw credentials/endpoints are never stored as cache keys.
        """
        cfg = current_app.config
        parts = (
            str(cfg.get('STORAGE_BACKEND') or 'local').strip().lower(),
            str(cfg.get('S3_BUCKET') or '').strip(),
            str(cfg.get('S3_ENDPOINT_URL') or '').strip(),
            str(cfg.get('S3_REGION') or 'auto').strip(),
            str(cfg.get('S3_ACCESS_KEY_ID') or '').strip(),
            str(cfg.get('S3_SECRET_ACCESS_KEY') or '').strip(),
            str(cfg.get('S3_ADDRESSING_STYLE') or 'auto').strip().lower(),
            str(cfg.get('S3_KEY_PREFIX') or '').strip(),
        )
        return hashlib.sha256('\x00'.join(parts).encode('utf-8')).hexdigest()

    @classmethod
    def verify_persistent_media_storage_status(cls, create_dirs=False, use_health_cache=False):
        """
        Consolidated read+write private-media readiness check returning
        (read_ok: bool, write_ok: bool, status_code: str).

        - For STORAGE_BACKEND='s3': executes a single consolidated probe
          (1 head_bucket + PUT + GET + single DELETE) rather than duplicate calls.
          When use_health_cache=True (ONLY for /health liveness telemetry) and
          S3_HEALTH_PROBE_CACHE_TTL > 0, caches both successful and failed results
          per-process using time.monotonic(), threading.Lock, and a SHA-256 config
          fingerprint. /ready and startup MUST keep use_health_cache=False.
        - For STORAGE_BACKEND='local': preserves existing mountpoint and directory checks.
        - Any unsupported STORAGE_BACKEND fails closed.
        """
        from app.storage import get_storage_backend_name, S3PrivateMediaStorage

        backend = get_storage_backend_name()
        if backend == 's3':
            ttl = 0.0
            if use_health_cache:
                raw_ttl = current_app.config.get('S3_HEALTH_PROBE_CACHE_TTL', 30)
                try:
                    ttl = float(raw_ttl) if raw_ttl is not None else 30.0
                except (TypeError, ValueError):
                    ttl = 30.0

            fingerprint = None
            if use_health_cache and ttl > 0:
                fingerprint = cls._s3_health_config_fingerprint()
                now_mono = time.monotonic()
                with cls._s3_health_cache_lock:
                    cached = cls._s3_health_cache.get(fingerprint)
                    if cached is not None and now_mono < cached['expires_at']:
                        return cached['read_ok'], cached['write_ok'], cached['status_code']

            read_ok, write_ok, status_code = S3PrivateMediaStorage.from_app(
                current_app
            ).verify_read_write_status(require_writable=True)

            if use_health_cache and ttl > 0 and fingerprint is not None:
                expires_at = time.monotonic() + ttl
                with cls._s3_health_cache_lock:
                    if len(cls._s3_health_cache) >= 16 and fingerprint not in cls._s3_health_cache:
                        cls._s3_health_cache.clear()
                    cls._s3_health_cache[fingerprint] = {
                        'expires_at': expires_at,
                        'read_ok': read_ok,
                        'write_ok': write_ok,
                        'status_code': status_code,
                    }

            return read_ok, write_ok, status_code

        if backend != 'local':
            return False, False, 'unsupported_storage_backend'

        read_ok, read_code = cls.verify_persistent_media_storage(
            create_dirs=create_dirs,
            require_writable=False,
        )
        if not read_ok:
            return False, False, read_code

        write_ok, write_code = cls.verify_persistent_media_storage(
            create_dirs=create_dirs,
            require_writable=True,
        )
        return True, write_ok, write_code

    @staticmethod
    def _is_genuine_mountpoint(mount_path):
        """
        Verifies that mount_path is an actual mounted filesystem (not merely an ordinary
        directory on the container's ephemeral overlay filesystem).
        """
        try:
            if not mount_path or not os.path.isdir(mount_path):
                return False
            real_mount = os.path.realpath(mount_path)
            if not os.path.ismount(real_mount):
                return False
            parent = os.path.dirname(real_mount.rstrip(os.sep)) or os.sep
            if parent == real_mount:
                return False
            return os.stat(real_mount).st_dev != os.stat(parent).st_dev
        except OSError:
            return False

    @classmethod
    def _is_path_inside_static(cls, candidate_path):
        """
        Returns True if candidate_path equals or resides beneath Flask's public static
        directory (app/static). Private media must NEVER resolve inside static storage.
        """
        import posixpath

        if not candidate_path:
            return False
        raw_posix = str(candidate_path).strip().replace('\\', '/')
        if not raw_posix:
            return False
        norm_posix = (
            posixpath.normpath(raw_posix).rstrip('/').lower()
            if raw_posix.startswith('/')
            else posixpath.normpath('/' + raw_posix).rstrip('/').lower()
        )
        if (
            norm_posix in ('/app/app/static', '/app/static')
            or norm_posix.startswith(('/app/app/static/', '/app/static/'))
        ):
            return True
        try:
            static_root = current_app.static_folder or os.path.join(current_app.root_path, 'static')
            real_static = os.path.realpath(static_root)
            real_cand = os.path.realpath(candidate_path)
            return os.path.commonpath([real_static, real_cand]) == real_static
        except (ValueError, OSError):
            return False

    @classmethod
    def _resolve_actual_private_mount(cls):
        """
        Resolves the configured actual persistent mount path for private media.
        Configuration variables alone NEVER prove a mounted persistent volume; callers
        must verify genuine mountpoint status via _is_genuine_mountpoint().
        Priority:
          1. Explicit PRIVATE_VOLUME_MOUNT_PATH (app config or env) — separates a dedicated
             private volume from Railway's public static `room-photos` volume mount.
          2. RAILWAY_VOLUME_MOUNT_PATH env var (single-volume setups where Railway's volume
             is mounted at the non-static private mount path).
        """
        explicit_private = (
            current_app.config.get('PRIVATE_VOLUME_MOUNT_PATH')
            or os.environ.get('PRIVATE_VOLUME_MOUNT_PATH')
            or ''
        ).strip()
        if explicit_private:
            return explicit_private
        return (os.environ.get('RAILWAY_VOLUME_MOUNT_PATH') or '').strip()

    @classmethod
    def _resolve_private_media_base(cls):
        """
        Single authoritative resolution of the private media base directory (parent of
        'properties/', 'payment_proofs/', and 'legacy_recovery/').
        Never derives private storage from a public static upload mount (app/static/...).
        Priority:
          1. Explicit PRIVATE_MEDIA_ROOT app config
          2. Explicit PRIVATE_VOLUME_MOUNT_PATH/private_uploads
          3. RAILWAY_VOLUME_MOUNT_PATH/private_uploads ONLY when RAILWAY_VOLUME_MOUNT_PATH
             is set and does NOT reside inside Flask's static directory
          4. EXPECTED_RAILWAY_VOLUME_MOUNT_PATH/private_uploads when persistent volume is required
          5. <app.instance_path>/private_uploads (local development & isolated testing)
        """
        configured_root = (current_app.config.get('PRIVATE_MEDIA_ROOT') or '').strip()
        if configured_root:
            return configured_root

        explicit_private = (
            current_app.config.get('PRIVATE_VOLUME_MOUNT_PATH')
            or os.environ.get('PRIVATE_VOLUME_MOUNT_PATH')
            or ''
        ).strip()
        if explicit_private:
            return os.path.join(explicit_private, 'private_uploads')

        railway_mount = (os.environ.get('RAILWAY_VOLUME_MOUNT_PATH') or '').strip()
        if railway_mount and not cls._is_path_inside_static(railway_mount):
            return os.path.join(railway_mount, 'private_uploads')

        if current_app.config.get('REQUIRE_PERSISTENT_MEDIA_VOLUME', False):
            raw_expected = current_app.config.get('EXPECTED_RAILWAY_VOLUME_MOUNT_PATH', '/app/instance')
            expected_mount = ('/app/instance' if raw_expected is None else str(raw_expected)).strip()
            if expected_mount:
                return os.path.join(expected_mount, 'private_uploads')

        return os.path.join(current_app.instance_path, 'private_uploads')

    @classmethod
    def verify_persistent_media_storage(cls, create_dirs=False, require_writable=True):
        """
        Verifies private media storage readiness for the active STORAGE_BACKEND:
          - 's3': Verifies S3 bucket configuration, credentials, bucket reachability,
                  and (when require_writable=True) executes a safe write/read/delete probe
                  in the dedicated 'private/_health_probes/' prefix. Never falls back to local.
          - 'local': Verifies private storage never resides inside Flask's static directory,
                     enforces genuine mounted persistent volume + containment when
                     REQUIRE_PERSISTENT_MEDIA_VOLUME is enabled, and verifies all three
                     required directories ('properties/', 'payment_proofs/', 'legacy_recovery/')
                     with individual write probes when require_writable=True.
          - Any unsupported STORAGE_BACKEND fails closed ('unsupported_storage_backend').
        Returns (is_ready: bool, status_code: str).
        """
        import errno
        import tempfile
        from app.storage import get_storage_backend_name, S3PrivateMediaStorage

        backend = get_storage_backend_name()
        if backend == 's3':
            return S3PrivateMediaStorage.from_app(current_app).verify_readiness(
                require_writable=require_writable
            )
        if backend != 'local':
            return False, 'unsupported_storage_backend'

        require_volume = bool(current_app.config.get('REQUIRE_PERSISTENT_MEDIA_VOLUME', False))
        base_dir = cls._resolve_private_media_base()

        if not base_dir:
            return False, 'missing_private_root'
        if cls._is_path_inside_static(base_dir):
            return False, 'private_root_inside_static'
        if os.path.islink(base_dir):
            return False, 'private_root_is_symlink'

        if require_volume:
            raw_expected = current_app.config.get('EXPECTED_RAILWAY_VOLUME_MOUNT_PATH', '/app/instance')
            expected_mount = ('/app/instance' if raw_expected is None else str(raw_expected)).strip()
            if not expected_mount:
                return False, 'missing_expected_mount'
            if cls._is_path_inside_static(expected_mount):
                return False, 'expected_mount_inside_static'
            actual_mount = cls._resolve_actual_private_mount()
            if not actual_mount:
                return False, 'missing_railway_volume_env'
            if cls._is_path_inside_static(actual_mount):
                return False, 'actual_mount_inside_static'
            if os.path.islink(actual_mount):
                return False, 'invalid_mount_path'
            try:
                real_expected = os.path.realpath(expected_mount)
                real_actual = os.path.realpath(actual_mount)
                real_base_check = os.path.realpath(base_dir)
            except OSError:
                return False, 'invalid_mount_path'
            if real_actual != real_expected:
                return False, 'unexpected_mount_path'
            if not cls._is_genuine_mountpoint(real_actual):
                return False, 'volume_not_mounted'
            if not cls._is_path_within(real_actual, real_base_check):
                return False, 'media_root_outside_volume'
            if real_base_check == real_actual:
                return False, 'media_root_equals_mount'

        required_subdirs = (
            ('properties', 'properties_dir_missing'),
            ('payment_proofs', 'payment_proofs_dir_missing'),
            ('legacy_recovery', 'legacy_recovery_dir_missing'),
        )

        try:
            real_base = os.path.realpath(base_dir)
        except OSError:
            return False, 'invalid_private_root'

        if cls._is_path_inside_static(real_base):
            return False, 'private_root_inside_static'

        resolved_subdirs = []
        for subdir_name, missing_code in required_subdirs:
            subdir_path = os.path.join(base_dir, subdir_name)
            if os.path.islink(subdir_path):
                return False, 'invalid_private_subdir'

            if create_dirs:
                try:
                    os.makedirs(subdir_path, exist_ok=True)
                except OSError as err:
                    if err.errno == errno.EROFS:
                        return False, 'read_only_filesystem'
                    if err.errno in (errno.EACCES, errno.EPERM):
                        return False, 'permission_denied'
                    if err.errno == errno.ENOSPC:
                        return False, 'no_space_left'
                    return False, 'directory_init_failed'

            if not os.path.isdir(subdir_path) or os.path.islink(subdir_path):
                return False, missing_code

            try:
                real_sub = os.path.realpath(subdir_path)
            except OSError:
                return False, 'invalid_private_subdir'

            if (
                real_sub == real_base
                or not cls._is_path_within(real_base, real_sub)
                or cls._is_path_inside_static(real_sub)
            ):
                return False, 'invalid_private_subdir'

            if not os.access(subdir_path, os.R_OK):
                return False, 'storage_not_readable'

            resolved_subdirs.append((subdir_name, subdir_path))

        if not require_writable:
            return True, 'ready'

        # Genuine write-and-unlink probe in EACH required private directory (catches EROFS/EACCES/ENOSPC
        # on properties/, payment_proofs/, or legacy_recovery/ individually)
        for _subdir_name, subdir_path in resolved_subdirs:
            probe_path = None
            try:
                fd, probe_path = tempfile.mkstemp(prefix='.probe_', dir=subdir_path)
                os.close(fd)
                os.remove(probe_path)
                probe_path = None
            except OSError as err:
                if err.errno == errno.EROFS:
                    return False, 'read_only_filesystem'
                if err.errno in (errno.EACCES, errno.EPERM):
                    return False, 'permission_denied'
                if err.errno == errno.ENOSPC:
                    return False, 'no_space_left'
                return False, 'storage_not_writable'
            finally:
                if probe_path and os.path.exists(probe_path):
                    try:
                        os.remove(probe_path)
                    except OSError:
                        pass

        return True, 'ready'

    @classmethod
    def _private_upload_dir(cls, create_dirs=True, require_writable=None):
        must_write = bool(create_dirs) if require_writable is None else bool(require_writable)
        base_dir = cls._resolve_private_media_base()
        if cls._is_path_inside_static(base_dir):
            raise OSError("Private media storage cannot reside inside Flask static storage.")
        if current_app.config.get('REQUIRE_PERSISTENT_MEDIA_VOLUME', False):
            ok, reason = cls.verify_persistent_media_storage(create_dirs=create_dirs, require_writable=must_write)
            if not ok:
                raise OSError(f"Persistent media storage unavailable ({reason}).")
        path = os.path.join(base_dir, 'properties')
        if create_dirs:
            os.makedirs(path, exist_ok=True)
        return path

    @classmethod
    def _legacy_recovery_dir(cls, create_dirs=True, require_writable=None):
        must_write = bool(create_dirs) if require_writable is None else bool(require_writable)
        base_dir = cls._resolve_private_media_base()
        if cls._is_path_inside_static(base_dir):
            raise OSError("Private media storage cannot reside inside Flask static storage.")
        if current_app.config.get('REQUIRE_PERSISTENT_MEDIA_VOLUME', False):
            ok, reason = cls.verify_persistent_media_storage(create_dirs=create_dirs, require_writable=must_write)
            if not ok:
                raise OSError(f"Persistent media storage unavailable ({reason}).")
        path = os.path.join(base_dir, 'legacy_recovery')
        if create_dirs:
            os.makedirs(path, exist_ok=True)
        return path

    @staticmethod
    def _friendly_storage_error(err):
        import errno
        err_no = getattr(err, 'errno', None)
        if err_no == errno.ENOSPC:
            return "Media storage is full. Please free space or expand persistent storage before uploading."
        if err_no == errno.EROFS:
            return "Media storage is currently read-only. Please contact the system administrator."
        if err_no == errno.EACCES:
            return "Media storage permission denied. Please verify persistent volume permissions."
        return "Persistent media storage is currently unavailable. Upload aborted safely."

    @classmethod
    def _atomic_write_bytes(cls, target_dir, abs_path, data):
        """
        Writes bytes to a same-directory hidden temp file, flushes/fsyncs, applies restrictive
        file mode (0640 on POSIX), and atomically moves into place via os.replace().
        Always cleans up incomplete temporary files on failure.
        """
        import tempfile

        if not cls._is_path_within(target_dir, abs_path):
            raise OSError("Resolved target path failed security containment check.")

        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(mode='wb', prefix='.tmp_', dir=target_dir, delete=False) as tmp_f:
                tmp_path = tmp_f.name
                tmp_f.write(data)
                tmp_f.flush()
                try:
                    os.fsync(tmp_f.fileno())
                except OSError:
                    pass
            try:
                if os.name == 'posix':
                    os.chmod(tmp_path, 0o640)
            except OSError:
                pass
            os.replace(tmp_path, abs_path)
            tmp_path = None
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    @staticmethod
    def _is_path_within(base_dir, candidate_path):
        try:
            real_base = os.path.realpath(base_dir)
            real_cand = os.path.realpath(candidate_path)
            return os.path.commonpath([real_base, real_cand]) == real_base
        except (ValueError, OSError):
            return False

    @classmethod
    def resolve_image_disk_path(cls, image_url):
        """
        Safely resolves an ApartmentImage.image_url to an absolute filesystem path,
        enforcing strict real-path containment inside either validated private storage
        or app/static. Returns absolute path or None if invalid/outside allowed roots.
        """
        raw = (image_url or '').strip().replace('\\', '/')
        if not raw or '\x00' in raw or raw.startswith(('http://', 'https://', '/')) or '..' in raw.split('/'):
            return None

        if raw.startswith('private/properties/'):
            rel_name = raw[len('private/properties/'):]
            if not rel_name or '/' in rel_name:
                return None
            try:
                base_dir = cls._private_upload_dir(create_dirs=False, require_writable=False)
            except OSError:
                return None
            candidate = os.path.join(base_dir, rel_name)
            if os.path.islink(candidate):
                return None
            return candidate if cls._is_path_within(base_dir, candidate) else None

        if raw.startswith(('uploads/', 'images/')):
            static_base = os.path.join(current_app.root_path, 'static')
            candidate = os.path.join(static_base, *raw.split('/'))
            if os.path.islink(candidate):
                return None
            return candidate if cls._is_path_within(static_base, candidate) else None

        return None

    @classmethod
    def normalize_image_category(cls, raw_category, allow_default=True):
        from app.models import ApartmentImage
        if raw_category is None or str(raw_category).strip() == '':
            return ('other', None) if allow_default else (None, "Invalid photograph category.")
        clean = str(raw_category).strip().lower().replace(' ', '_').replace('-', '_')
        if clean not in ApartmentImage.ALLOWED_CATEGORIES:
            return None, f"Unsupported photograph category '{raw_category}'. Allowed: Bedroom, Kitchen, Bathroom, Sitting Room, Other."
        return clean, None

    @classmethod
    def validate_and_save_private_image(cls, file_obj):
        """
        Validates uploaded image extension, byte size (<= 8 MB), binary Pillow integrity,
        verified format (JPEG/PNG/WEBP), and pixel/dimension limits, then saves to
        non-static private storage using a random UUID filename.
        Returns (rel_url, abs_path, error_message).
        """
        from io import BytesIO
        from PIL import Image as PILImage
        from werkzeug.utils import secure_filename

        if not file_obj or not getattr(file_obj, 'filename', None):
            return None, None, "No image file provided."

        raw_name = secure_filename(file_obj.filename) or ''
        ext = raw_name.rsplit('.', 1)[-1].lower() if '.' in raw_name else ''
        if ext not in cls.ALLOWED_IMAGE_EXTENSIONS:
            return None, None, "Invalid file extension. Allowed formats: JPG, JPEG, PNG, WEBP."

        # Do not trust browser-supplied MIME type alone, but reject explicitly non-image MIME claims
        mime = (getattr(file_obj, 'mimetype', None) or '').strip().lower()
        if mime and mime not in ('application/octet-stream',) and not mime.startswith('image/'):
            return None, None, "Uploaded file MIME type is not a valid image."

        try:
            stream = file_obj.stream
            try:
                stream.seek(0)
            except Exception:
                pass
            data = stream.read(cls.MAX_SINGLE_IMAGE_BYTES + 1)
        except Exception:
            return None, None, "Unable to read uploaded image file."

        if not data:
            return None, None, "Uploaded image file is empty."
        if len(data) > cls.MAX_SINGLE_IMAGE_BYTES:
            return None, None, "Image exceeds maximum allowed size of 8 MB per photograph."

        # Thread-safe Pillow validation: never mutate module-global PILImage.MAX_IMAGE_PIXELS per request.
        # Enforce explicit dimension and total pixel bounds from image headers before decoding.
        try:
            with PILImage.open(BytesIO(data)) as img:
                pil_format = (img.format or '').upper()
                if pil_format not in cls.ALLOWED_PIL_FORMATS:
                    return None, None, "Invalid or unsupported image content. Allowed formats: JPEG, PNG, WEBP."
                width, height = img.size
                if width < 1 or height < 1 or width > cls.MAX_IMAGE_DIMENSION or height > cls.MAX_IMAGE_DIMENSION:
                    return None, None, "Image dimensions exceed allowed limits."
                if (width * height) > cls.MAX_IMAGE_PIXELS:
                    return None, None, "Image pixel count exceeds allowed security limit."
                img.verify()

            # Second pass to decode image payload and reject truncated/corrupted files
            with PILImage.open(BytesIO(data)) as img_decode:
                img_decode.load()
        except Exception:
            return None, None, "Invalid or corrupted image file content."

        canonical_ext = cls.ALLOWED_PIL_FORMATS[pil_format]
        safe_filename = f"{uuid.uuid4().hex}.{canonical_ext}"
        rel_url = f"private/properties/{safe_filename}"
        try:
            from app.storage import get_private_storage_adapter, guess_content_type
            storage = get_private_storage_adapter()
            stored_locator = storage.put_object(
                rel_url,
                data,
                content_type=guess_content_type(rel_url),
                allow_overwrite=False,
            )
        except OSError as disk_err:
            try:
                reason = getattr(disk_err, 'reason_code', type(disk_err).__name__)
                current_app.logger.error(f"[MEDIA] Failed write to private storage ({reason}).")
            except RuntimeError:
                pass
            return None, None, cls._friendly_storage_error(disk_err)

        return rel_url, stored_locator, None

    @classmethod
    def cleanup_staged_private_object(cls, rel_key=None, disk_path=None):
        """
        Best-effort rollback cleanup for an uncommitted staged private object across
        either 'local' or 's3' storage backends. Never raises.
        """
        from app.storage import get_storage_backend_name, get_private_storage_adapter, is_private_storage_key

        backend = get_storage_backend_name()
        if backend == 's3':
            if rel_key and is_private_storage_key(rel_key):
                try:
                    get_private_storage_adapter().delete_object(rel_key)
                except OSError:
                    pass
            return

        if disk_path:
            try:
                if os.path.isfile(disk_path):
                    os.remove(disk_path)
            except OSError:
                pass

    @classmethod
    def read_image_bytes(cls, image_url):
        """
        Reads bytes and metadata for an ApartmentImage.image_url:
          - 'private/properties/<filename>' -> active private storage adapter ('local' or 's3').
          - Legacy public 'uploads/...' or 'images/...' -> local static filesystem ONLY
            (public room photos are never redirected to S3).
        Returns (bytes_data, mime_type, etag_suffix) or (None, None, None) if not found.
        Raises PrivateStorageError / OSError if private storage is unavailable.
        """
        import mimetypes
        from app.storage import (
            PrivateStorageError,
            get_storage_backend_name,
            get_private_storage_adapter,
            guess_content_type,
            validate_private_object_key,
        )

        raw = (image_url or '').strip().replace('\\', '/')
        if not raw or '\x00' in raw or raw.startswith(('http://', 'https://', '/')) or '..' in raw.split('/'):
            return None, None, None

        if raw.startswith('private/properties/'):
            try:
                clean_key = validate_private_object_key(raw, allow_probe=False)
            except PrivateStorageError:
                return None, None, None

            backend = get_storage_backend_name()
            if backend == 's3':
                res = get_private_storage_adapter().get_object(clean_key)
                if res is None:
                    return None, None, None
                data, meta = res
                mime_type = (meta or {}).get('content_type') or guess_content_type(clean_key)
                etag_hint = (meta or {}).get('etag') or str((meta or {}).get('size', len(data)))
                return data, mime_type, etag_hint
            if backend != 'local':
                raise PrivateStorageError("Unsupported storage backend.", reason_code='unsupported_storage_backend')

            abs_path = cls.resolve_image_disk_path(clean_key)
            if not abs_path or not os.path.isfile(abs_path):
                return None, None, None
            st = os.stat(abs_path)
            with open(abs_path, 'rb') as img_f:
                data = img_f.read()
            mime_type, _ = mimetypes.guess_type(abs_path)
            return data, (mime_type or 'application/octet-stream'), f"{int(st.st_mtime)}-{st.st_size}"

        if raw.startswith(('uploads/', 'images/')):
            abs_path = cls.resolve_image_disk_path(raw)
            if not abs_path or not os.path.isfile(abs_path):
                return None, None, None
            st = os.stat(abs_path)
            with open(abs_path, 'rb') as img_f:
                data = img_f.read()
            mime_type, _ = mimetypes.guess_type(abs_path)
            return data, (mime_type or 'application/octet-stream'), f"{int(st.st_mtime)}-{st.st_size}"

        return None, None, None

    @classmethod
    def _safe_unlink_managed_file(cls, image_url, exclude_image_id=None):
        """
        Safely deletes a managed file ONLY AFTER database commit, ONLY for managed
        private/properties/ (via active private backend) or uploads/properties/ (local static),
        and ONLY when no other ApartmentImage record still references that exact image_url.
        Built-in seed assets under images/apartments/ are never deleted.
        """
        from app.models import ApartmentImage
        from app.storage import get_storage_backend_name, get_private_storage_adapter

        raw = (image_url or '').strip().replace('\\', '/')
        if not raw.startswith(('private/properties/', 'uploads/properties/')):
            return True

        still_referenced = ApartmentImage.query.filter(
            ApartmentImage.image_url == raw,
            ApartmentImage.image_id != (exclude_image_id or -1)
        ).first()
        if still_referenced is not None:
            return True

        if raw.startswith('private/properties/'):
            backend = get_storage_backend_name()
            if backend == 's3':
                try:
                    get_private_storage_adapter().delete_object(raw)
                    return True
                except OSError as unlink_err:
                    try:
                        reason = getattr(unlink_err, 'reason_code', type(unlink_err).__name__)
                        current_app.logger.warning(
                            f"[MEDIA] Post-commit cleanup left orphaned private object '{raw}': {reason}"
                        )
                    except RuntimeError:
                        pass
                    return False
            if backend != 'local':
                return False

        abs_path = cls.resolve_image_disk_path(raw)
        if not abs_path or not os.path.exists(abs_path):
            return True

        try:
            os.remove(abs_path)
            return True
        except OSError as unlink_err:
            try:
                current_app.logger.warning(
                    f"[MEDIA] Post-commit cleanup left orphaned file '{raw}': {type(unlink_err).__name__}"
                )
            except RuntimeError:
                pass
            return False

    @classmethod
    def _stage_legacy_static_to_private(cls, image_url):
        """
        Atomically copies a legacy static file into validated private storage ('local' or 's3'),
        preserving a non-overwriting recoverable copy under private/legacy_recovery/ for
        uploads/properties/ assets so unpublishing removes direct static exposure without
        destructive loss. Returns (new_rel_url, new_locator, old_static_url_to_remove).
        """
        from app.storage import get_private_storage_adapter, guess_content_type

        raw = (image_url or '').strip().replace('\\', '/')
        if not raw.startswith(('uploads/properties/', 'images/apartments/')):
            return None, None, None

        old_abs = cls.resolve_image_disk_path(raw)
        if not old_abs or not os.path.isfile(old_abs):
            return None, None, None

        ext = raw.rsplit('.', 1)[-1].lower() if '.' in raw else 'jpg'
        if ext not in cls.ALLOWED_IMAGE_EXTENSIONS:
            ext = 'jpg'

        with open(old_abs, 'rb') as src_f:
            payload = src_f.read()

        new_name = f"{uuid.uuid4().hex}.{ext}"
        new_rel_url = f"private/properties/{new_name}"
        storage = get_private_storage_adapter()
        new_locator = storage.put_object(
            new_rel_url,
            payload,
            content_type=guess_content_type(new_rel_url),
            allow_overwrite=False,
        )

        old_to_remove = None
        if raw.startswith('uploads/properties/'):
            recovery_name = os.path.basename(old_abs)
            recovery_rel = f"private/legacy_recovery/{recovery_name}"
            try:
                if not storage.exists(recovery_rel):
                    storage.put_object(
                        recovery_rel,
                        payload,
                        content_type=guess_content_type(recovery_rel),
                        allow_overwrite=False,
                    )
            except OSError:
                cls.cleanup_staged_private_object(new_rel_url, new_locator)
                raise
            old_to_remove = raw

        return new_rel_url, new_locator, old_to_remove

    @classmethod
    def get_room_publication_readiness(cls, apartment_or_id):
        from app.models import ApartmentImage

        apt = apartment_or_id if isinstance(apartment_or_id, Apartment) else Apartment.query.get(apartment_or_id)
        if not apt:
            return None

        all_imgs = (
            ApartmentImage.query.filter_by(apartment_id=apt.apartment_id)
            .order_by(ApartmentImage.is_cover.desc(), ApartmentImage.sort_order.asc(), ApartmentImage.image_id.asc())
            .all()
        )
        published_imgs = [i for i in all_imgs if bool(i.is_published)]
        published_count = len(published_imgs)
        covered_categories = sorted({(i.category or 'other').strip().lower() for i in published_imgs})
        missing_categories = [c for c in cls.RECOMMENDED_CATEGORIES if c not in covered_categories]
        status_lower = (apt.status or '').strip().lower()

        return {
            'apartment_id': apt.apartment_id,
            'title': apt.display_title,
            'status': apt.status,
            'total_count': len(all_imgs),
            'published_count': published_count,
            'unpublished_count': len(all_imgs) - published_count,
            'min_required': cls.MIN_PUBLISHED_IMAGES,
            'max_allowed': cls.MAX_IMAGES_PER_APARTMENT,
            'remaining_slots': max(0, cls.MAX_IMAGES_PER_APARTMENT - len(all_imgs)),
            'meets_minimum': published_count >= cls.MIN_PUBLISHED_IMAGES,
            'shortfall': max(0, cls.MIN_PUBLISHED_IMAGES - published_count),
            'covered_categories': covered_categories,
            'missing_categories': missing_categories,
            'missing_category_labels': [ApartmentImage.CATEGORY_LABELS.get(c, c.title()) for c in missing_categories],
            'is_non_compliant_published': (status_lower == 'available' and published_count < cls.MIN_PUBLISHED_IMAGES),
        }

    def _ensure_single_published_cover(self, apartment_id, preferred_image=None):
        """
        Enforces invariant: a room has at most one cover image and a cover image MUST be published.
        """
        from app.models import ApartmentImage

        imgs = (
            ApartmentImage.query.filter_by(apartment_id=apartment_id)
            .order_by(ApartmentImage.sort_order.asc(), ApartmentImage.image_id.asc())
            .all()
        )
        for item in imgs:
            if not item.is_published and item.is_cover:
                item.is_cover = False

        published = [i for i in imgs if bool(i.is_published)]
        if not published:
            for item in imgs:
                item.is_cover = False
            return None

        if preferred_image is not None and preferred_image.is_published:
            for item in imgs:
                item.is_cover = (item.image_id == preferred_image.image_id)
            return preferred_image

        current_covers = [i for i in published if i.is_cover]
        if len(current_covers) == 1:
            return current_covers[0]

        chosen = current_covers[0] if current_covers else published[0]
        for item in imgs:
            item.is_cover = (item.image_id == chosen.image_id)
        return chosen

    def add_apartment_image(
        self,
        apartment_id,
        image_url,
        user_id=None,
        is_cover=False,
        caption=None,
        category='other',
        is_published=True,
        ip_address=None
    ):
        from app.models import ApartmentImage

        apartment = Apartment.query.filter_by(apartment_id=apartment_id).with_for_update().first()
        if not apartment:
            return None, "Apartment not found."

        existing_count = ApartmentImage.query.filter_by(apartment_id=apartment_id).count()
        if existing_count >= self.MAX_IMAGES_PER_APARTMENT:
            return None, (
                f"Cannot add image: '{apartment.display_title}' has reached the maximum capacity of "
                f"{self.MAX_IMAGES_PER_APARTMENT} images per apartment."
            )

        clean_cat, cat_err = self.normalize_image_category(category, allow_default=True)
        if cat_err:
            return None, cat_err

        pub_flag = bool(is_published)
        clean_caption = (str(caption).strip()[:150] if caption is not None and str(caption).strip() else None)

        try:
            max_sort = (
                db.session.query(db.func.max(ApartmentImage.sort_order))
                .filter_by(apartment_id=apartment_id)
                .scalar()
            ) or 0
            now_utc = datetime.utcnow()

            want_cover = bool(is_cover) and pub_flag
            if want_cover:
                ApartmentImage.query.filter_by(apartment_id=apartment_id).update({'is_cover': False})

            img = ApartmentImage(
                apartment_id=apartment_id,
                uploaded_by=user_id,
                image_url=image_url,
                is_cover=want_cover,
                caption=clean_caption,
                category=clean_cat,
                is_published=pub_flag,
                sort_order=int(max_sort) + 1,
                upload_date=now_utc,
                updated_at=now_utc
            )
            db.session.add(img)
            db.session.flush()

            self._ensure_single_published_cover(
                apartment_id,
                preferred_image=img if want_cover else None
            )
            apartment.updated_at = now_utc

            AuditService.add_audit_log(
                user_id=user_id,
                action='UPLOAD_APARTMENT_IMAGE',
                activity_type='APARTMENT_GALLERY',
                module='PROPERTIES',
                ip_address=ip_address,
                description=(
                    f"Uploaded image #{img.image_id} for Apartment #{apartment_id} ('{apartment.display_title}'): "
                    f"category='{clean_cat}', is_published={pub_flag}, is_cover={bool(img.is_cover)}, sort_order={img.sort_order}."
                )
            )
            db.session.commit()
            return img, "Image added successfully."
        except Exception as exc:
            db.session.rollback()
            try:
                current_app.logger.error(f"[MEDIA] Failed to persist apartment image for room #{apartment_id}: {type(exc).__name__}")
            except RuntimeError:
                pass
            return None, "Failed to save image record due to a database or audit error."

    def upload_apartment_image(
        self,
        apartment_id,
        file_obj,
        user_id,
        category='other',
        caption=None,
        is_published=False,
        is_cover=False,
        ip_address=None
    ):
        from app.models import ApartmentImage

        apartment = Apartment.query.get(apartment_id)
        if not apartment:
            return None, "Selected apartment does not exist."

        existing_count = ApartmentImage.query.filter_by(apartment_id=apartment_id).count()
        if existing_count >= self.MAX_IMAGES_PER_APARTMENT:
            return None, (
                f"Cannot upload image: '{apartment.display_title}' has reached the maximum capacity of "
                f"{self.MAX_IMAGES_PER_APARTMENT} images per apartment."
            )

        clean_cat, cat_err = self.normalize_image_category(category, allow_default=True)
        if cat_err:
            return None, cat_err

        rel_url, abs_path, val_err = self.validate_and_save_private_image(file_obj)
        if val_err:
            return None, val_err

        img, msg = self.add_apartment_image(
            apartment_id=apartment_id,
            image_url=rel_url,
            user_id=user_id,
            is_cover=is_cover,
            caption=caption,
            category=clean_cat,
            is_published=is_published,
            ip_address=ip_address
        )
        if not img:
            self.cleanup_staged_private_object(rel_url, abs_path)
            return None, msg

        return img, msg

    def replace_apartment_image(self, image_id, file_obj, user_id, ip_address=None):
        from app.models import ApartmentImage

        target_img = ApartmentImage.query.get(image_id)
        if not target_img:
            return None, "Image not found."

        new_rel_url, new_abs_path, val_err = self.validate_and_save_private_image(file_obj)
        if val_err:
            return None, val_err

        old_url = target_img.image_url
        apt_id = target_img.apartment_id
        apt = Apartment.query.get(apt_id)
        now_utc = datetime.utcnow()

        try:
            target_img.image_url = new_rel_url
            target_img.uploaded_by = user_id
            target_img.updated_at = now_utc
            if apt:
                apt.updated_at = now_utc

            AuditService.add_audit_log(
                user_id=user_id,
                action='REPLACE_APARTMENT_IMAGE',
                activity_type='APARTMENT_GALLERY',
                module='PROPERTIES',
                ip_address=ip_address,
                description=(
                    f"Replaced image #{image_id} for Apartment #{apt_id} "
                    f"('{apt.display_title if apt else apt_id}'): "
                    f"file '{os.path.basename(old_url or '')}' -> '{os.path.basename(new_rel_url)}' "
                    f"(category='{target_img.category}', is_published={bool(target_img.is_published)}, is_cover={bool(target_img.is_cover)})."
                )
            )
            db.session.commit()
        except Exception as exc:
            db.session.rollback()
            self.cleanup_staged_private_object(new_rel_url, new_abs_path)
            try:
                current_app.logger.error(f"[MEDIA] Failed replacing image #{image_id}: {type(exc).__name__}")
            except RuntimeError:
                pass
            return None, "Failed to replace image due to a database or audit error."

        # Remove superseded physical file strictly AFTER DB commit succeeds
        self._safe_unlink_managed_file(old_url, exclude_image_id=image_id)
        return target_img, "Photograph replaced successfully."

    def update_apartment_image(
        self,
        image_id,
        user_id,
        category=None,
        caption=None,
        is_published=None,
        emergency_override=False,
        emergency_reason=None,
        ip_address=None
    ):
        from app.models import ApartmentImage

        target_img = ApartmentImage.query.get(image_id)
        if not target_img:
            return None, "Image not found."

        apt_id = target_img.apartment_id
        # Concurrency protection: acquire row-level lock on parent Apartment (InnoDB FOR UPDATE)
        # before evaluating the five-published-photograph floor and applying mutations.
        apt = Apartment.query.filter_by(apartment_id=apt_id).with_for_update().first()
        if not apt:
            return None, "Associated apartment not found."

        # Re-read target image inside locked transaction scope
        target_img = ApartmentImage.query.get(image_id)
        if not target_img or target_img.apartment_id != apt_id:
            return None, "Image not found."

        old_category = target_img.category or 'other'
        old_caption = target_img.caption or ''
        old_published = bool(target_img.is_published)
        old_cover = bool(target_img.is_cover)

        new_category = old_category
        if category is not None:
            clean_cat, cat_err = self.normalize_image_category(category, allow_default=False)
            if cat_err:
                return None, cat_err
            new_category = clean_cat

        new_caption = target_img.caption
        if caption is not None:
            stripped_cap = str(caption).strip()
            new_caption = stripped_cap[:150] if stripped_cap else None

        new_published = old_published if is_published is None else bool(is_published)

        # Policy 3: Prevent ordinary unpublishing below 5 published photos on an available room
        is_unpublishing = old_published and (not new_published)
        is_emergency_unpublish = False
        clean_reason = (emergency_reason or '').strip()
        prev_pub_count = ApartmentImage.query.filter_by(apartment_id=apt_id, is_published=True).count()
        resulting_pub_count = prev_pub_count - 1 if is_unpublishing else (prev_pub_count + 1 if (not old_published and new_published) else prev_pub_count)

        if is_unpublishing and (apt.status or '').strip().lower() == 'available' and resulting_pub_count < self.MIN_PUBLISHED_IMAGES:
            if not emergency_override:
                return None, (
                    f"Cannot unpublish this photograph: published room '{apt.display_title}' requires at least "
                    f"{self.MIN_PUBLISHED_IMAGES} published photographs (currently {prev_pub_count}). "
                    f"Use Replace, unpublish the room first, or use Emergency Removal with a documented reason."
                )
            if len(clean_reason) < 10:
                return None, "Emergency removal requires a clear reason of at least 10 characters."
            is_emergency_unpublish = True

        staged_new_rel = None
        staged_new_abs = None
        old_static_to_remove = None
        now_utc = datetime.utcnow()
        apt_title_safe = apt.display_title

        try:
            # If unpublishing a legacy static asset, relocate to validated private storage so old static URL stops serving
            if is_unpublishing and not target_img.is_private_storage:
                relocated_url, relocated_abs, static_to_remove = self._stage_legacy_static_to_private(target_img.image_url)
                if relocated_url:
                    staged_new_rel = relocated_url
                    staged_new_abs = relocated_abs
                    old_static_to_remove = static_to_remove
                    target_img.image_url = relocated_url

            target_img.category = new_category
            target_img.caption = new_caption
            target_img.is_published = new_published
            if not new_published:
                target_img.is_cover = False
            target_img.updated_at = now_utc

            self._ensure_single_published_cover(apt_id)
            apt.updated_at = now_utc

            if is_emergency_unpublish:
                # Record COMPLETED security override audit ATOMICALLY in the same transaction so
                # a rolled-back DB transaction never leaves a misleading "completed" audit entry.
                AuditService.add_audit_log(
                    user_id=user_id,
                    action='EMERGENCY_UNPUBLISH_APARTMENT_IMAGE',
                    activity_type='SECURITY_EMERGENCY_OVERRIDE',
                    module='SECURITY',
                    ip_address=ip_address,
                    description=(
                        f"Emergency unpublish COMPLETED for image #{image_id} on available Apartment #{apt_id} "
                        f"('{apt_title_safe}'): outcome=COMPLETED, published_count {prev_pub_count} -> {resulting_pub_count}, "
                        f"is_published {old_published} -> False, was_cover={old_cover}, "
                        f"category='{old_category}' -> '{new_category}'. Reason: {clean_reason}"
                    )
                )
            else:
                if not old_published and new_published:
                    action_name = 'PUBLISH_APARTMENT_IMAGE'
                elif is_unpublishing:
                    action_name = 'UNPUBLISH_APARTMENT_IMAGE'
                else:
                    action_name = 'UPDATE_APARTMENT_IMAGE'

                AuditService.add_audit_log(
                    user_id=user_id,
                    action=action_name,
                    activity_type='APARTMENT_GALLERY',
                    module='PROPERTIES',
                    ip_address=ip_address,
                    description=(
                        f"Updated image #{image_id} on Apartment #{apt_id} ('{apt_title_safe}'): "
                        f"category '{old_category}' -> '{new_category}', "
                        f"is_published {old_published} -> {new_published}, "
                        f"caption_changed={old_caption != (new_caption or '')}, "
                        f"published_count {prev_pub_count} -> {resulting_pub_count}."
                    )
                )

            db.session.commit()
        except Exception as exc:
            db.session.rollback()
            if staged_new_rel or staged_new_abs:
                self.cleanup_staged_private_object(staged_new_rel, staged_new_abs)
            if is_emergency_unpublish:
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='EMERGENCY_UNPUBLISH_IMAGE_FAILED',
                    activity_type='SECURITY_EMERGENCY_OVERRIDE_FAILED',
                    module='SECURITY',
                    ip_address=ip_address,
                    description=(
                        f"Emergency unpublish FAILED (rolled back) for image #{image_id} on Apartment #{apt_id} "
                        f"('{apt_title_safe}'): outcome=FAILED_ROLLED_BACK, published_count remained {prev_pub_count}, "
                        f"error={type(exc).__name__}. Reason: {clean_reason}"
                    )
                )
            try:
                current_app.logger.error(f"[MEDIA] Failed updating image #{image_id}: {type(exc).__name__}")
            except RuntimeError:
                pass
            if isinstance(exc, OSError):
                return None, self._friendly_storage_error(exc)
            if is_emergency_unpublish:
                return None, "Emergency unpublish blocked: required security audit or database commit failed."
            return None, "Failed to update photograph due to a database or audit error."

        static_unlink_warning = ""
        if old_static_to_remove:
            unlinked = self._safe_unlink_managed_file(old_static_to_remove, exclude_image_id=image_id)
            if not unlinked:
                try:
                    current_app.logger.error(
                        f"[MEDIA][SECURITY] Legacy static file '{old_static_to_remove}' could not be removed after "
                        f"unpublishing image #{image_id}; manual cleanup required to eliminate static exposure."
                    )
                except RuntimeError:
                    pass
                static_unlink_warning = " (Warning: legacy static file removal failed; administrator cleanup required.)"

        if is_emergency_unpublish:
            return target_img, (
                f"Photograph unpublished via emergency override. WARNING: '{apt_title_safe}' now has "
                f"{resulting_pub_count} published photograph(s) (below the minimum of {self.MIN_PUBLISHED_IMAGES})."
                f"{static_unlink_warning}"
            )
        return target_img, f"Photograph updated successfully.{static_unlink_warning}"

    def reorder_apartment_images(self, apartment_id, ordered_image_ids, user_id, ip_address=None):
        from app.models import ApartmentImage

        apt = Apartment.query.get(apartment_id)
        if not apt:
            return False, "Apartment not found."

        if not isinstance(ordered_image_ids, list) or not ordered_image_ids:
            return False, "Ordered image ID list is required."

        try:
            clean_ids = [int(x) for x in ordered_image_ids]
        except (TypeError, ValueError):
            return False, "Invalid image ID format in reorder request."

        if len(clean_ids) != len(set(clean_ids)):
            return False, "Duplicate image IDs supplied in reorder request."

        existing_imgs = (
            ApartmentImage.query.filter_by(apartment_id=apartment_id)
            .order_by(ApartmentImage.sort_order.asc(), ApartmentImage.image_id.asc())
            .all()
        )
        existing_map = {img.image_id: img for img in existing_imgs}
        if not existing_map:
            return False, "No photographs exist for this apartment."

        invalid_ids = [iid for iid in clean_ids if iid not in existing_map]
        if invalid_ids:
            return False, "One or more image IDs do not belong to the selected apartment."

        # Append any images not present in the submitted list at the end in existing order
        remaining_ids = [img.image_id for img in existing_imgs if img.image_id not in clean_ids]
        final_order = clean_ids + remaining_ids
        prev_order = [img.image_id for img in existing_imgs]
        now_utc = datetime.utcnow()

        try:
            for position, img_id in enumerate(final_order, start=1):
                item = existing_map[img_id]
                item.sort_order = position
                item.updated_at = now_utc
            apt.updated_at = now_utc

            AuditService.add_audit_log(
                user_id=user_id,
                action='REORDER_APARTMENT_IMAGES',
                activity_type='APARTMENT_GALLERY',
                module='PROPERTIES',
                ip_address=ip_address,
                description=(
                    f"Reordered {len(final_order)} photograph(s) for Apartment #{apartment_id} ('{apt.display_title}'): "
                    f"{prev_order} -> {final_order}."
                )
            )
            db.session.commit()
            return True, "Photograph order updated successfully."
        except Exception as exc:
            db.session.rollback()
            try:
                current_app.logger.error(f"[MEDIA] Failed reordering images for room #{apartment_id}: {type(exc).__name__}")
            except RuntimeError:
                pass
            return False, "Failed to update photograph order due to a database or audit error."

    def delete_apartment_image(
        self,
        image_id,
        user_id=None,
        emergency_override=False,
        emergency_reason=None,
        ip_address=None
    ):
        from app.models import ApartmentImage

        img = ApartmentImage.query.get(image_id)
        if not img:
            return False, "Image not found."

        apt_id = img.apartment_id
        # Concurrency protection: acquire row-level lock on parent Apartment (InnoDB FOR UPDATE)
        # before evaluating the five-published-photograph floor and deleting.
        apt = Apartment.query.filter_by(apartment_id=apt_id).with_for_update().first()

        # Re-read target image inside locked transaction scope
        img = ApartmentImage.query.get(image_id)
        if not img or img.apartment_id != apt_id:
            return False, "Image not found."

        was_cover = bool(img.is_cover)
        was_published = bool(img.is_published)
        old_url = img.image_url
        old_category = img.category or 'other'

        prev_pub_count = ApartmentImage.query.filter_by(apartment_id=apt_id, is_published=True).count()
        resulting_pub_count = prev_pub_count - 1 if was_published else prev_pub_count

        is_emergency_delete = False
        clean_reason = (emergency_reason or '').strip()
        if (
            apt
            and was_published
            and (apt.status or '').strip().lower() == 'available'
            and resulting_pub_count < self.MIN_PUBLISHED_IMAGES
        ):
            if not emergency_override:
                return False, (
                    f"Cannot delete this photograph: published room '{apt.display_title}' requires at least "
                    f"{self.MIN_PUBLISHED_IMAGES} published photographs (currently {prev_pub_count}). "
                    f"Use Replace, unpublish the room first, or use Emergency Removal with a documented reason."
                )
            if len(clean_reason) < 10:
                return False, "Emergency removal requires a clear reason of at least 10 characters."
            is_emergency_delete = True

        now_utc = datetime.utcnow()
        apt_title_safe = apt.display_title if apt else str(apt_id)

        try:
            db.session.delete(img)
            db.session.flush()

            self._ensure_single_published_cover(apt_id)
            if apt:
                apt.updated_at = now_utc

            if is_emergency_delete:
                # Record COMPLETED emergency override audit ATOMICALLY with the deletion so
                # a rolled-back DB transaction never leaves a misleading "completed" audit record.
                AuditService.add_audit_log(
                    user_id=user_id,
                    action='EMERGENCY_REMOVE_APARTMENT_IMAGE',
                    activity_type='SECURITY_EMERGENCY_OVERRIDE',
                    module='SECURITY',
                    ip_address=ip_address,
                    description=(
                        f"Emergency deletion COMPLETED for image #{image_id} on available Apartment #{apt_id} "
                        f"('{apt_title_safe}'): outcome=COMPLETED, published_count {prev_pub_count} -> {resulting_pub_count}, "
                        f"was_cover={was_cover}, category='{old_category}', "
                        f"file='{os.path.basename(old_url or '')}'. Reason: {clean_reason}"
                    )
                )
            else:
                AuditService.add_audit_log(
                    user_id=user_id,
                    action='DELETE_APARTMENT_IMAGE',
                    activity_type='APARTMENT_GALLERY',
                    module='PROPERTIES',
                    ip_address=ip_address,
                    description=(
                        f"Deleted image #{image_id} from Apartment #{apt_id} "
                        f"('{apt_title_safe}'): "
                        f"was_published={was_published}, was_cover={was_cover}, category='{old_category}', "
                        f"published_count {prev_pub_count} -> {resulting_pub_count}."
                    )
                )

            db.session.commit()
        except Exception as exc:
            db.session.rollback()
            if is_emergency_delete:
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='EMERGENCY_REMOVE_IMAGE_FAILED',
                    activity_type='SECURITY_EMERGENCY_OVERRIDE_FAILED',
                    module='SECURITY',
                    ip_address=ip_address,
                    description=(
                        f"Emergency deletion FAILED (rolled back) for image #{image_id} on Apartment #{apt_id} "
                        f"('{apt_title_safe}'): outcome=FAILED_ROLLED_BACK, published_count remained {prev_pub_count}, "
                        f"error={type(exc).__name__}. Reason: {clean_reason}"
                    )
                )
            try:
                current_app.logger.error(f"[MEDIA] Failed deleting image #{image_id}: {type(exc).__name__}")
            except RuntimeError:
                pass
            if is_emergency_delete:
                return False, "Emergency deletion blocked: required security audit or database commit failed."
            return False, "Failed to delete photograph due to a database or audit error."

        # Delete physical file strictly AFTER database commit succeeds
        self._safe_unlink_managed_file(old_url, exclude_image_id=image_id)

        if is_emergency_delete:
            return True, (
                f"Photograph removed via emergency override. WARNING: '{apt_title_safe}' now has "
                f"{resulting_pub_count} published photograph(s) (below the minimum of {self.MIN_PUBLISHED_IMAGES})."
            )
        return True, "Image deleted successfully."

    def set_cover_image(self, image_id, user_id=None, ip_address=None):
        from app.models import ApartmentImage

        target_img = ApartmentImage.query.get(image_id)
        if not target_img:
            return False, "Image not found."

        if not target_img.is_published:
            return False, "Only published photographs can be set as the primary cover image. Publish the photograph first."

        apt_id = target_img.apartment_id
        apt = Apartment.query.get(apt_id)
        prev_cover = ApartmentImage.query.filter_by(apartment_id=apt_id, is_cover=True).first()
        prev_cover_id = prev_cover.image_id if prev_cover else None
        now_utc = datetime.utcnow()

        try:
            self._ensure_single_published_cover(apt_id, preferred_image=target_img)
            target_img.updated_at = now_utc
            if apt:
                apt.updated_at = now_utc

            AuditService.add_audit_log(
                user_id=user_id,
                action='SET_COVER_APARTMENT_IMAGE',
                activity_type='APARTMENT_GALLERY',
                module='PROPERTIES',
                ip_address=ip_address,
                description=(
                    f"Set cover photograph for Apartment #{apt_id} ('{apt.display_title if apt else apt_id}'): "
                    f"cover image #{prev_cover_id} -> #{image_id}."
                )
            )
            db.session.commit()
            return True, "Cover image set successfully."
        except Exception as exc:
            db.session.rollback()
            try:
                current_app.logger.error(f"[MEDIA] Failed setting cover image #{image_id}: {type(exc).__name__}")
            except RuntimeError:
                pass
            return False, "Failed to update cover photograph due to a database or audit error."

    def update_apartment_price(self, apartment_id, new_price, user_id=None, ip_address=None):
        apartment = Apartment.query.get(apartment_id)
        if not apartment:
            return None, "Apartment not found."

        cat_spec = self.get_bookable_category_spec(apartment.category)
        if not cat_spec or not self.is_apartment_bookable(apartment):
            return None, "Price updates are permitted only for active bookable 3-Bedrooms and 2-Bedrooms apartments."

        try:
            price_val = float(new_price)
            if price_val <= 0:
                return None, "Price must be a positive numeric value greater than zero."
        except (ValueError, TypeError):
            return None, "Invalid price format. Must be a numeric value."

        old_price = float(apartment.price_per_night or 0.0)
        units = self.get_bookable_units_for_category(apartment.category_id)
        for unit in units:
            unit.price_per_night = price_val

        display_name = cat_spec['display_name']
        if user_id is not None:
            AuditService.add_audit_log(
                user_id=user_id,
                action='UPDATE_APARTMENT_PRICE',
                activity_type='APARTMENT_PRICING',
                module='PROPERTIES',
                ip_address=ip_address,
                description=(
                    f"Updated nightly price for '{display_name}' "
                    f"(Apartment #{apartment.apartment_id}, Category #{apartment.category_id}) "
                    f"from ₦{old_price:,.2f} to ₦{price_val:,.2f}."
                ),
            )
        db.session.commit()
        return apartment, f"Price for '{display_name}' updated successfully to ₦{price_val:,.2f} per night."

class BookingService:
    @staticmethod
    def _reset_clean_read_transaction():
        """
        Ends any open read-only SQLAlchemy transaction before acquiring an Apartment
        FOR UPDATE lock so MySQL InnoDB REPEATABLE READ starts a fresh transaction
        without an older consistent-read snapshot. Never discards pending or
        already-flushed uncommitted ORM writes.
        """
        sess = db.session()
        if not sess.in_transaction():
            return
        if sess.new or sess.dirty or sess.deleted:
            return
        tx = sess.get_transaction()
        if tx is not None and (
            tx.nested
            or getattr(tx, '_new', None)
            or getattr(tx, '_dirty', None)
            or getattr(tx, '_deleted', None)
        ):
            return
        sess.rollback()

    @staticmethod
    def has_inventory_conflict(apartment_id, check_in_date, check_out_date, exclude_booking_id=None, include_pending=False, for_update=False):
        """
        Single source of truth for unit-level date availability checks.
        Checks apartment availability status, overlapping active bookings (including checked_in),
        and management-blocked Availability dates.
        When for_update=True (used inside locked write transactions after acquiring Apartment lock),
        uses locking current reads (SELECT ... FOR UPDATE) so MySQL InnoDB REPEATABLE READ always
        observes the latest committed Booking and Availability rows rather than a stale snapshot.
        Returns (has_conflict: bool, reason: str).
        """
        apt_query = Apartment.query.filter_by(apartment_id=apartment_id)
        if for_update:
            apt_query = apt_query.with_for_update()
        apartment = apt_query.first()
        if not apartment or apartment.status != 'available':
            return True, "Apartment is currently unavailable."

        active_statuses = ['confirmed', 'CONFIRMED', 'active', 'ACTIVE', 'checked_in', 'CHECKED_IN']
        if include_pending:
            active_statuses.extend(['pending', 'PENDING'])

        overlap_query = Booking.query.filter(
            Booking.apartment_id == apartment_id,
            Booking.status.in_(active_statuses),
            Booking.check_in < check_out_date,
            Booking.check_out > check_in_date
        )
        if exclude_booking_id is not None:
            overlap_query = overlap_query.filter(Booking.booking_id != exclude_booking_id)
        if for_update:
            overlap_query = overlap_query.order_by(Booking.booking_id.asc()).with_for_update()

        existing_overlap = overlap_query.first()
        if existing_overlap:
            return True, f"Selected dates overlap with existing reservation #{existing_overlap.booking_ref}."

        blocked_query = Availability.query.filter(
            Availability.apartment_id == apartment_id,
            Availability.status == 'blocked',
            Availability.date >= check_in_date,
            Availability.date < check_out_date
        )
        if for_update:
            blocked_query = blocked_query.order_by(Availability.availability_id.asc()).with_for_update()

        blocked_date = blocked_query.first()
        if blocked_date:
            return True, f"Selected date range includes management-blocked date {blocked_date.date.strftime('%Y-%m-%d')}."

        return False, ""

    @staticmethod
    def resolve_mandatory_caution_fee():
        """
        Resolves the approved mandatory refundable caution fee server-side.
        Uses PropertySettings.caution_fee_amount when configured and > 0;
        otherwise falls back to the approved NGN 50,000.00 standard fee.
        """
        from app.models import PropertySettings
        settings = PropertySettings.query.order_by(PropertySettings.settings_id.asc()).first()
        if settings and settings.caution_fee_amount is not None:
            try:
                configured = round(float(settings.caution_fee_amount), 2)
                if configured > 0:
                    return configured
            except (TypeError, ValueError):
                pass
        return 50000.00

    def expire_stale_pending_bookings(self, timeout_minutes=None):
        from sqlalchemy import or_

        if timeout_minutes is None:
            if has_request_context():
                timeout_minutes = current_app.config.get('PENDING_BOOKING_TIMEOUT_MINUTES', 30)
            else:
                timeout_minutes = 30

        cutoff_time = datetime.utcnow() - timedelta(minutes=timeout_minutes)
        stale_bookings = Booking.query.filter(
            Booking.status == 'pending',
            Booking.payment_status.in_(['PENDING_PAYMENT', 'pending', 'PENDING']),
            or_(Booking.source.is_(None), Booking.source != 'corporate'),
            Booking.created_at < cutoff_time
        ).all()

        for b in stale_bookings:
            b.status = 'EXPIRED'
            b.booking_status = 'EXPIRED'
            b.payment_status = 'TIMED_OUT'
            for p in Payment.query.filter_by(booking_id=b.booking_id, status='pending').all():
                p.status = 'expired'
                p.verification_status = 'expired'

        if stale_bookings:
            db.session.commit()

    def cancel_corporate_booking(self, booking_id, actor_user_id, allow_verified=False, remarks=None, ip_address=None):
        """
        Authoritative, transaction-safe corporate booking cancellation.
        Enforces canonical lock ordering (Apartment -> Booking -> Payment -> CorporateEnquiry),
        cancels associated pending payment rows, synchronises linked CorporateEnquiry status,
        never auto-refunds verified payments, and releases ONLY Availability(status='booked')
        dates not covered by another active booking while preserving all management 'blocked' dates.
        """
        from app.models import AuditLog, CorporateAuditLog, CorporateEnquiry

        initial_booking = Booking.query.get(booking_id)
        if not initial_booking:
            return False, "Corporate booking record not found."

        if (initial_booking.source or '').strip().lower() != 'corporate':
            return False, "Selected booking is not a corporate reservation."

        apartment_id = initial_booking.apartment_id

        try:
            BookingService._reset_clean_read_transaction()

            # Canonical lock order: Apartment -> Booking -> Payment -> CorporateEnquiry
            db.session.query(Apartment).filter_by(apartment_id=apartment_id).with_for_update().first()
            booking = db.session.query(Booking).filter_by(booking_id=booking_id).with_for_update().first()
            if not booking:
                db.session.rollback()
                return False, "Corporate booking record not found."

            b_ref = booking.booking_ref
            old_status = booking.status or 'pending'
            old_status_upper = old_status.strip().upper()
            if old_status_upper in ('CANCELLED', 'CANCELED'):
                db.session.rollback()
                return True, f"Corporate booking {b_ref} is already cancelled."

            if old_status_upper in ('CHECKED_IN', 'CHECKED_OUT', 'COMPLETED'):
                enq_row = CorporateEnquiry.query.filter_by(booking_id=booking.booking_id).first()
                enq_id_ref = enq_row.enquiry_id if enq_row else None
                enq_stat_ref = enq_row.status if enq_row else None
                b_status_now = booking.status
                db.session.rollback()
                audit_recorded = AuditService.record_durable_audit_event(
                    user_id=actor_user_id,
                    action='CANCEL_CORPORATE_REJECTED',
                    activity_type='BOOKING_CANCELLATION_REJECTED',
                    module='CORPORATE',
                    description=(
                        f"Rejected cancellation of corporate booking {b_ref}: "
                        f"current booking status '{b_status_now}' does not permit cancellation."
                    ),
                    ip_address=ip_address,
                    corporate_enquiry_id=enq_id_ref,
                    old_status=enq_stat_ref,
                    new_status=enq_stat_ref
                )
                if not audit_recorded:
                    current_app.logger.warning(
                        f"[AUDIT] Rejection CANCEL_CORPORATE_REJECTED for booking {b_ref} proceeded without persisted durable audit record."
                    )
                return False, f"Cannot cancel corporate booking {b_ref} in status '{b_status_now}'."

            payments = (
                Payment.query.filter_by(booking_id=booking.booking_id)
                .order_by(Payment.payment_id.asc())
                .with_for_update()
                .all()
            )
            verified_payment = next(
                (
                    p for p in payments
                    if (p.status or '').strip().lower() in ('verified', 'success', 'paid')
                    and (p.verification_status or '').strip().lower() in ('verified', 'success')
                ),
                None
            )
            payment_status_upper = (booking.payment_status or '').strip().upper()
            old_payment_status = booking.payment_status or 'PENDING_PAYMENT'
            is_verified = verified_payment is not None or payment_status_upper in ('VERIFIED', 'PAID', 'SUCCESS')

            if is_verified and not allow_verified:
                enq_row = CorporateEnquiry.query.filter_by(booking_id=booking.booking_id).first()
                enq_id_ref = enq_row.enquiry_id if enq_row else None
                enq_stat_ref = enq_row.status if enq_row else None
                db.session.rollback()
                audit_recorded = AuditService.record_durable_audit_event(
                    user_id=actor_user_id,
                    action='CANCEL_CORPORATE_REJECTED',
                    activity_type='BOOKING_CANCELLATION_REJECTED',
                    module='CORPORATE',
                    description=(
                        f"Rejected unpaid-cancellation request for verified corporate booking {b_ref} "
                        f"(payment_status='{old_payment_status}')."
                    ),
                    ip_address=ip_address,
                    corporate_enquiry_id=enq_id_ref,
                    old_status=enq_stat_ref,
                    new_status=enq_stat_ref
                )
                if not audit_recorded:
                    current_app.logger.warning(
                        f"[AUDIT] Rejection CANCEL_CORPORATE_REJECTED for verified booking {b_ref} proceeded without persisted durable audit record."
                    )
                return False, (
                    f"Cannot cancel corporate booking {b_ref} through unpaid cancellation: "
                    f"payment is already verified. Use standard booking cancellation and approved refund workflows."
                )

            enquiry = (
                CorporateEnquiry.query.filter_by(booking_id=booking.booking_id)
                .with_for_update()
                .first()
            )

            booking.status = 'cancelled'
            booking.booking_status = 'Cancelled'
            if not is_verified:
                booking.payment_status = 'CANCELLED'

            cancelled_payment_count = 0
            for p in payments:
                if (p.status or '').strip().lower() == 'pending':
                    p.status = 'cancelled'
                    p.verification_status = 'cancelled'
                    cancelled_payment_count += 1

            # Safe inventory release: delete ONLY 'booked' Availability dates for this booking's
            # [check_in, check_out) window when no other active booking covers that date.
            # Management 'blocked' dates and other active bookings are strictly preserved.
            released_dates_count = 0
            preserved_dates_count = 0
            if booking.check_in and booking.check_out and booking.check_in < booking.check_out:
                curr_d = booking.check_in
                while curr_d < booking.check_out:
                    other_active = (
                        Booking.query.filter(
                            Booking.apartment_id == booking.apartment_id,
                            Booking.booking_id != booking.booking_id,
                            Booking.status.in_(['confirmed', 'CONFIRMED', 'active', 'ACTIVE', 'checked_in', 'CHECKED_IN']),
                            Booking.check_in <= curr_d,
                            Booking.check_out > curr_d
                        )
                        .order_by(Booking.booking_id.asc())
                        .with_for_update()
                        .first()
                    )
                    if not other_active:
                        booked_avail = (
                            Availability.query.filter_by(
                                apartment_id=booking.apartment_id,
                                date=curr_d,
                                status='booked'
                            )
                            .with_for_update()
                            .all()
                        )
                        for row in booked_avail:
                            db.session.delete(row)
                            released_dates_count += 1
                    else:
                        preserved_dates_count += 1
                    curr_d += timedelta(days=1)

            cancel_reason = (remarks or '').strip() or 'Administrative cancellation'
            enq_ref_label = f"CORP-{enquiry.enquiry_id}" if enquiry else 'unlinked'

            if enquiry:
                old_enq_status = enquiry.status
                enquiry.status = 'cancelled'
                if not is_verified:
                    enquiry.payment_status = 'CANCELLED'
                db.session.add(CorporateAuditLog(
                    enquiry_id=enquiry.enquiry_id,
                    action='CANCEL_CORPORATE_BOOKING',
                    old_status=old_enq_status,
                    new_status='cancelled',
                    performed_by=actor_user_id,
                    ip_address=ip_address,
                    remarks=(
                        f"Cancelled corporate booking {booking.booking_ref} "
                        f"(booking_status: '{old_status}' -> 'cancelled', "
                        f"payment_status: '{old_payment_status}' -> '{booking.payment_status}', "
                        f"released_booked_dates={released_dates_count}, preserved_overlap_dates={preserved_dates_count}, "
                        f"cancelled_pending_payments={cancelled_payment_count}). Reason: {cancel_reason}"
                    )
                ))

            AuditService.add_audit_log(
                user_id=actor_user_id,
                action='CANCEL_CORPORATE_BOOKING',
                activity_type='BOOKING_CANCELLATION',
                module='CORPORATE',
                ip_address=ip_address,
                description=(
                    f"Cancelled corporate booking {booking.booking_ref} ({enq_ref_label}): "
                    f"status '{old_status}' -> 'cancelled', payment_status '{old_payment_status}' -> '{booking.payment_status}', "
                    f"payment_verified={is_verified}, released_dates={released_dates_count}, "
                    f"preserved_dates={preserved_dates_count}. Reason: {cancel_reason}"
                )
            )

            db.session.commit()
            return True, f"Corporate booking {booking.booking_ref} cancelled and allocated dates released safely."
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"Error cancelling corporate booking #{booking_id}: {type(e).__name__}")
            return False, "An internal error occurred while cancelling the corporate booking."

    def create_booking(self, apartment_id, check_in_date, check_out_date, guest_name, guest_email, guest_phone, guest_count=1, user_id=None, agent_id=None, referral_code=None, special_requests=None, source='website', booking_token=None, commit=True):
        self.expire_stale_pending_bookings()
        target_apartment = Apartment.query.get(apartment_id)
        if not target_apartment:
            return None, "Selected apartment does not exist."

        if check_in_date < datetime.utcnow().date():
            return None, "Check-in date cannot be in the past."

        if check_in_date >= check_out_date:
            return None, "Check-out date must be after check-in date."

        target_category_id = target_apartment.category_id
        requested_apartment_id = target_apartment.apartment_id

        cat_spec = ApartmentService.get_bookable_category_spec(target_apartment.category)
        if not cat_spec:
            return None, "This apartment type is not available for guest bookings."

        from app.models import Booking

        # Start a clean InnoDB transaction before locking Apartments so REPEATABLE READ
        # cannot pin an earlier pre-lock consistent-read snapshot.
        BookingService._reset_clean_read_transaction()

        # Category Physical-Unit Allocation Strategy with Transaction Lock
        # Strictly capped at the configured maximum units per apartment category (2 units).
        category_units = (
            Apartment.query
            .filter_by(category_id=target_category_id, status='available')
            .order_by(Apartment.apartment_id.asc())
            .with_for_update()
            .all()
        )[:cat_spec['max_units']]
        if not category_units:
            if commit:
                BookingService._reset_clean_read_transaction()
            return None, "No active physical units available in this category."
        if requested_apartment_id not in [u.apartment_id for u in category_units]:
            if commit:
                BookingService._reset_clean_read_transaction()
            return None, "This apartment unit is not available for guest bookings."

        def check_unit_free(unit_id):
            # Current locking reads (Apartment -> Booking -> Availability order) guarantee
            # visibility of the latest committed state under MySQL InnoDB REPEATABLE READ.
            overlap = (
                Booking.query.filter(
                    Booking.apartment_id == unit_id,
                    Booking.status.in_(['CONFIRMED', 'confirmed', 'CHECKED_IN', 'checked_in', 'pending', 'PENDING', 'ACTIVE', 'active']),
                    Booking.check_in < check_out_date,
                    Booking.check_out > check_in_date
                )
                .order_by(Booking.booking_id.asc())
                .with_for_update()
                .first()
            )
            blocked = (
                Availability.query.filter(
                    Availability.apartment_id == unit_id,
                    Availability.status == 'blocked',
                    Availability.date >= check_in_date,
                    Availability.date < check_out_date
                )
                .order_by(Availability.availability_id.asc())
                .with_for_update()
                .first()
            )
            if blocked:
                return False, None

            if (
                overlap
                and overlap.guest_email == guest_email
                and (overlap.status or '').strip().lower() == 'pending'
                and overlap.check_in == check_in_date
                and overlap.check_out == check_out_date
            ):
                return True, overlap
            return overlap is None, None

        assigned_unit = None
        reusable_booking = None

        # 1. Prefer requested physical unit if still available in the locked category set
        locked_target = next((u for u in category_units if u.apartment_id == requested_apartment_id), None)
        if locked_target is not None:
            is_free, existing_pend = check_unit_free(locked_target.apartment_id)
            if existing_pend:
                reusable_booking = existing_pend
                assigned_unit = locked_target
            elif is_free:
                assigned_unit = locked_target

        if not assigned_unit:
            # 2. Automatically find and assign available sister physical unit in the same category
            for sister_unit in category_units:
                if sister_unit.apartment_id == requested_apartment_id:
                    continue
                free, pend = check_unit_free(sister_unit.apartment_id)
                if pend:
                    reusable_booking = pend
                    assigned_unit = sister_unit
                    break
                elif free:
                    assigned_unit = sister_unit
                    break

        if not assigned_unit:
            if commit:
                BookingService._reset_clean_read_transaction()
            return None, "All units in this apartment category are fully booked for your selected dates. Please choose different dates."

        apartment = assigned_unit
        apartment_id = assigned_unit.apartment_id

        if reusable_booking:
            if commit:
                BookingService._reset_clean_read_transaction()
            return reusable_booking, "Existing pending reservation retrieved successfully."

        num_nights = (check_out_date - check_in_date).days
        original_price = float(apartment.price_per_night) * num_nights

        # Idempotency check: if existing pending booking exists for this guest & apartment & dates, reuse it
        existing_booking = Booking.query.filter_by(
            apartment_id=apartment_id,
            guest_email=guest_email,
            check_in=check_in_date,
            check_out=check_out_date,
            status='pending'
        ).order_by(Booking.created_at.desc()).with_for_update().first()

        if existing_booking:
            if commit:
                BookingService._reset_clean_read_transaction()
            return existing_booking, "Existing pending reservation retrieved successfully."

        # Server-side Referral Validation & Discount Engine (Strict Referral Flow)
        from app.utils import validate_referral_code
        if referral_code == "":
            ref_code = None
        elif referral_code:
            ref_code = referral_code
        else:
            ref_code = session.get('referral_code') if has_request_context() else None

        active_agent, is_valid_ref, val_msg = validate_referral_code(ref_code, customer_user_id=user_id, customer_email=guest_email)

        if is_valid_ref and active_agent:
            discount_pct = 3.00
            discount_amount = round(original_price * 0.03, 2)
            final_amount = round(original_price - discount_amount, 2)
            assigned_agent_id = active_agent.agent_id
            booking_source = 'agent'
            msg = f"Booking request created successfully with 3% Agent Referral Discount! (Saved ₦{discount_amount:,.2f}). Please note that a refundable ₦50,000 caution fee is included in your payment and will be refunded after checkout, subject to the applicable terms and conditions."
        else:
            ref_code = None
            active_agent = None
            is_valid_ref = False
            discount_pct = 0.00
            discount_amount = 0.00
            final_amount = original_price
            assigned_agent_id = None
            booking_source = source
            msg = "Booking request created successfully. Please note that a refundable ₦50,000 caution fee is included in your payment and will be refunded after checkout, subject to the applicable terms and conditions."

        # Defensive Forensic Logging
        if has_request_context():
            from flask import request
            print("=" * 60)
            print("Request Args:", request.args)
            print("Form Data:", request.form)
            print("Hidden Referral:", request.form.get('referral_code'))
            print("Referral Code:", ref_code)
            print("Agent ID:", assigned_agent_id)
            print("=" * 60)

        print(f"verified_agent: {active_agent}")
        print(f"discount_amount: {discount_amount}")
        print(f"booking.agent_id: {assigned_agent_id}")
        print(f"booking.final_amount: {final_amount}")

        booking_ref = f"THA-{uuid.uuid4().hex[:8].upper()}"
        caution_fee_val = 50000.00
        grand_total = round(final_amount + caution_fee_val, 2)

        booking = Booking(
            user_id=user_id,
            apartment_id=apartment_id,
            agent_id=assigned_agent_id,
            check_in=check_in_date,
            check_out=check_out_date,
            guest_count=guest_count,
            total_price=original_price,
            discount_amount=discount_amount,
            final_amount=final_amount,
            caution_fee_amount=caution_fee_val,
            caution_fee=caution_fee_val,
            apartment_fee=original_price,
            discount_percentage=discount_pct,
            total_amount=grand_total,
            payment_status='PENDING_PAYMENT',
            booking_status='Pending Payment',
            refund_status='NOT_APPLICABLE',
            booking_ref=booking_ref,
            status='pending',
            guest_name=guest_name,
            guest_email=guest_email,
            guest_phone=guest_phone,
            special_requests=special_requests,
            source=booking_source
        )

        db.session.add(booking)
        if commit:
            db.session.commit()

            # Trigger SuperAdmin Notification for New Booking
            NotificationService.create_notification(
                notification_type='BOOKING_CREATED',
                portal='BOOKINGS',
                title='New Booking Created',
                message=f"Booking #{booking_ref} created for {guest_name}.",
                priority='MEDIUM',
                requires_action=False,
                related_type='Booking',
                related_id=booking.booking_id,
                action_url='/admin/bookings'
            )

            # Dispatch pending-reservation received email strictly after commit (never on reused bookings)
            try:
                EmailService.send_reservation_notification_email(booking)
            except Exception as email_err:
                current_app.logger.warning(f"[EMAIL] Post-commit reservation email error for {booking_ref}: {EmailService._sanitize_error(email_err)}")
        else:
            db.session.flush()

        return booking, msg

    def get_booking_by_ref(self, booking_ref):
        return Booking.query.filter_by(booking_ref=booking_ref).first()

class PaymentService:
    def initialize_paystack_payment(self, booking_ref, user_id=None):
        BookingService().expire_stale_pending_bookings()
        booking = Booking.query.filter_by(booking_ref=booking_ref).first()
        if not booking:
            return None, "Booking record not found."

        if (booking.source or '').strip().lower() == 'corporate':
            return None, "Corporate bookings cannot use Paystack checkout. Payment must be completed by bank transfer and verified by an administrator."

        booking_status_upper = (booking.status or '').strip().upper()
        if booking_status_upper in ('CANCELLED', 'CANCELED'):
            return None, "This reservation has been cancelled and cannot be paid."
        if booking_status_upper in ('EXPIRED', 'TIMED_OUT'):
            return None, "This reservation has expired. Please create a new booking to check current availability."
        if booking_status_upper in ('CONFIRMED', 'ACTIVE', 'CHECKED_IN', 'CHECKED_OUT', 'COMPLETED'):
            return None, "This reservation is already confirmed and active."

        existing_verified = Payment.query.filter(
            Payment.booking_id == booking.booking_id,
            Payment.status.in_(['verified', 'SUCCESS', 'paid', 'PAID'])
        ).first()
        if existing_verified:
            return None, "A verified payment already exists for this reservation."

        # Unified availability check: prevent double booking against confirmed, checked-in, or management-blocked dates
        has_conflict, conflict_reason = BookingService.has_inventory_conflict(
            apartment_id=booking.apartment_id,
            check_in_date=booking.check_in,
            check_out_date=booking.check_out,
            exclude_booking_id=booking.booking_id,
            include_pending=False
        )
        if has_conflict:
            return None, f"Selected dates are no longer available. {conflict_reason}"

        # Build Paystack API secret check before mutating payment records
        secret_key = (current_app.config.get('PAYSTACK_SECRET_KEY') or '').strip()
        if not secret_key or not secret_key.startswith('sk_'):
            current_app.logger.error(f"[PAYSTACK_INIT_ERROR] Missing or invalid PAYSTACK_SECRET_KEY for booking={booking.booking_ref}")
            return {
                "success": False,
                "authorization_url": None,
                "reference": None,
                "amount": 0.0,
                "error": "Paystack payment gateway is not configured."
            }, "Paystack payment gateway is currently unavailable. Please try again later."

        # Dynamic Payment Calculation: Apartment Booking Amount + Refundable Caution Fee (₦50,000)
        apt_amount = float(booking.final_amount or booking.total_price or 0.0)
        caution_fee = float(booking.caution_fee or 50000.00)
        total_payable = round(apt_amount + caution_fee, 2)
        booking.total_amount = total_payable

        tx_ref = f"PAY-THA-{uuid.uuid4().hex[:8].upper()}"

        # Always preserve individual payment attempts with their own unique reference (never overwrite prior references)
        payment = Payment(
            booking_id=booking.booking_id,
            user_id=user_id or booking.user_id,
            amount=total_payable,
            payment_method='paystack',
            transaction_ref=tx_ref,
            paystack_reference=tx_ref,
            status='pending',
            payment_channel='card',
            payment_gateway='paystack',
            verification_status='pending'
        )
        db.session.add(payment)
        db.session.commit()

        # Build Paystack API Request Payload
        kobo_amount = int(round(total_payable * 100))
        
        configured_callback = current_app.config.get('PAYSTACK_CALLBACK_URL')
        if configured_callback and not configured_callback.endswith('_mock') and configured_callback.startswith('http'):
            callback_url = f"{configured_callback}?reference={tx_ref}" if '?' not in configured_callback else f"{configured_callback}&reference={tx_ref}"
        elif has_request_context():
            callback_url = url_for('payments.paystack_callback', reference=tx_ref, _external=True)
        else:
            callback_url = f"http://127.0.0.1:5050/payments/paystack/callback?reference={tx_ref}"
        
        payload = {
            "email": booking.guest_email or "guest@theheightapts.com",
            "amount": kobo_amount,
            "currency": "NGN",
            "reference": tx_ref,
            "callback_url": callback_url,
            "metadata": {
                "booking_ref": booking.booking_ref,
                "booking_id": booking.booking_id,
                "payment_id": payment.payment_id,
                "apartment_id": booking.apartment_id,
                "customer_id": booking.user_id,
                "apartment_fee": apt_amount,
                "caution_fee": caution_fee,
                "total_payable": total_payable,
                "custom_fields": [
                    {
                        "display_name": "Booking Reference",
                        "variable_name": "booking_ref",
                        "value": booking.booking_ref
                    },
                    {
                        "display_name": "Guest Name",
                        "variable_name": "guest_name",
                        "value": booking.guest_name or ""
                    }
                ]
            }
        }

        req_id = uuid.uuid4().hex[:6].upper()
        current_app.logger.info(f"[PAYSTACK_INIT_START] request_id={req_id} booking={booking.booking_ref} paystack_ref={tx_ref} endpoint=/transaction/initialize secret_key_fingerprint={hashlib.sha256(secret_key.encode()).hexdigest()[:8]}")

        init_url = current_app.config.get('PAYSTACK_INITIALIZE_URL', 'https://api.paystack.co/transaction/initialize')

        # If Paystack secret key configured, call Paystack REST Initialize API
        if secret_key and secret_key.startswith('sk_'):
            headers = {
                "Authorization": f"Bearer {secret_key}",
                "Content-Type": "application/json"
            }
            try:
                resp = requests.post(init_url, json=payload, headers=headers, timeout=10)
                res_data = resp.json() if resp.headers.get('content-type', '').startswith('application/json') else {}
                api_status = bool(res_data.get('status'))
                auth_url = res_data.get('data', {}).get('authorization_url') if api_status else None
                err_msg = res_data.get('message', f'Paystack REST API returned HTTP {resp.status_code}')

                current_app.logger.info(
                    f"[PAYSTACK_INIT_RESPONSE] request_id={req_id} http_status={resp.status_code} paystack_status={api_status} message='{err_msg}' authorization_url_present={bool(auth_url)}"
                )

                if resp.status_code == 200 and api_status and auth_url:
                    return {
                        "success": True,
                        "authorization_url": auth_url,
                        "reference": tx_ref,
                        "amount": total_payable
                    }, "Paystack payment initialized successfully."
                else:
                    current_app.logger.error(f"[PAYSTACK_INIT_ERROR] request_id={req_id} API Initialization Error: {err_msg}")
                    return {
                        "success": False,
                        "authorization_url": None,
                        "reference": tx_ref,
                        "amount": total_payable,
                        "error": err_msg
                    }, f"Paystack payment initialization failed: {err_msg}"
            except Exception as e:
                current_app.logger.error(f"[PAYSTACK_INIT_EXCEPTION] request_id={req_id} Exception: {str(e)}")
                return {
                    "success": False,
                    "authorization_url": None,
                    "reference": tx_ref,
                    "amount": total_payable,
                    "error": str(e)
                }, f"Paystack API connection error: {str(e)}"

        # Fallback redirect URL for offline local test environments
        return {
            "success": True,
            "authorization_url": callback_url,
            "reference": tx_ref,
            "amount": total_payable
        }, "Paystack payment initialized successfully."

    def verify_paystack_payment(self, reference):
        result = self.verify_paystack_payment_detailed(reference)
        return result['success'], result['booking'], result['message']

    def verify_paystack_payment_detailed(self, reference):
        if not reference or not str(reference).strip():
            return {
                'success': False,
                'booking': None,
                'message': "Invalid or missing transaction reference.",
                'outcome': 'not_found'
            }

        reference = str(reference).strip()

        payment = Payment.query.filter(
            (Payment.transaction_ref == reference) | (Payment.paystack_reference == reference)
        ).first()

        if not payment:
            return {
                'success': False,
                'booking': None,
                'message': "Payment transaction reference not found in database.",
                'outcome': 'not_found'
            }

        booking = payment.booking
        if not booking:
            return {
                'success': False,
                'booking': None,
                'message': "Associated reservation not found.",
                'outcome': 'not_found'
            }

        booking_status_upper = (booking.status or '').strip().upper()

        # Corporate Booking Protection: corporate stays settle via admin-verified bank transfer, never Paystack
        if (
            (booking.source or '').strip().lower() == 'corporate'
            or (payment.payment_method or '').strip().lower() == 'corporate_bank_transfer'
        ):
            return {
                'success': False,
                'booking': booking,
                'message': "Corporate bookings cannot be verified through Paystack.",
                'outcome': 'terminal_failure'
            }

        # Cancelled Booking Protection: never confirm a cancelled booking through payment callbacks or webhooks
        if booking_status_upper in ('CANCELLED', 'CANCELED'):
            current_app.logger.warning(f"[PAYSTACK] Verification rejected: Booking #{booking.booking_ref} is cancelled.")
            NotificationService.create_notification(
                notification_type='CANCELLED_BOOKING_PAYMENT_EVENT',
                portal='BOOKINGS',
                title='Payment Event Received for Cancelled Booking',
                message=(
                    f"Payment verification/webhook event ({reference}) arrived for cancelled "
                    f"Booking #{booking.booking_ref}. Confirmation was blocked; verify in Paystack if manual refund is needed."
                ),
                priority='HIGH',
                requires_action=True,
                related_type='Payment',
                related_id=payment.payment_id,
                action_url='/admin/bookings'
            )
            return {
                'success': False,
                'booking': booking,
                'message': "This reservation has been cancelled and cannot be confirmed.",
                'outcome': 'terminal_failure'
            }

        # Idempotency Check: Already flagged as duplicate successful charge
        if payment.status == 'duplicate_charge':
            return {
                'success': True,
                'booking': booking,
                'message': "Duplicate successful payment already recorded for manual review (idempotent).",
                'outcome': 'duplicate_charge'
            }

        # Idempotency Check: Already flagged as verified payment with inventory conflict
        if payment.status in ('verified', 'SUCCESS') and payment.verification_status in ('inventory_conflict', 'cancelled_conflict'):
            return {
                'success': False,
                'booking': booking,
                'message': "Your payment was verified, but the selected dates are no longer available. Our desk has been notified for manual resolution.",
                'outcome': 'inventory_conflict'
            }

        # Idempotency Check: Prevent duplicate processing or status downgrade if this payment is already verified
        if payment.status in ['verified', 'SUCCESS'] and booking_status_upper in ('CONFIRMED', 'ACTIVE', 'CHECKED_IN', 'CHECKED_OUT', 'COMPLETED'):
            return {
                'success': True,
                'booking': booking,
                'message': "Payment already verified successfully (idempotent).",
                'outcome': 'already_verified'
            }

        # Check whether the booking is already paid/confirmed via a DIFFERENT payment attempt
        other_verified_payment = Payment.query.filter(
            Payment.booking_id == booking.booking_id,
            Payment.payment_id != payment.payment_id,
            Payment.status.in_(['verified', 'SUCCESS'])
        ).first()
        booking_already_confirmed = (
            other_verified_payment is not None
            or booking_status_upper in ('CONFIRMED', 'ACTIVE', 'CHECKED_IN', 'CHECKED_OUT', 'COMPLETED')
        )

        expected_total = float(payment.amount or booking.total_amount or (float(booking.final_amount or 0) + float(booking.caution_fee or 50000)))
        expected_kobo = int(round(expected_total * 100))

        # Capture scalar IDs and close the pre-HTTP read-only transaction so no stale
        # InnoDB REPEATABLE READ snapshot is held across the external Paystack API call.
        target_payment_id = payment.payment_id
        target_booking_id = booking.booking_id
        target_apartment_id = booking.apartment_id
        target_booking_ref = booking.booking_ref

        current_app.logger.info(f"[PAYSTACK] Verification started")
        current_app.logger.info(f"[PAYSTACK] Booking reference: {target_booking_ref}")
        current_app.logger.info(f"[PAYSTACK] Paystack reference: {reference}")
        current_app.logger.info(f"[PAYSTACK] Expected booking amount: ₦{expected_total:,.2f}")
        current_app.logger.info(f"[PAYSTACK] Expected amount in kobo: {expected_kobo} kobo")

        BookingService._reset_clean_read_transaction()

        secret_key = (current_app.config.get('PAYSTACK_SECRET_KEY') or '').strip()
        verify_base_url = current_app.config.get('PAYSTACK_VERIFY_URL', 'https://api.paystack.co/transaction/verify')
        is_valid_paystack = False
        failure_outcome = 'terminal_failure'
        failure_reason = "Paystack verification failed: Unknown error."
        paystack_res_data = None

        if not secret_key:
            current_app.logger.error(f"[PAYSTACK] Error: PAYSTACK_SECRET_KEY is missing in configuration.")
            return {
                'success': False,
                'booking': booking,
                'message': "Paystack verification failed: Secret key configuration missing.",
                'outcome': 'config_error'
            }

        headers = {"Authorization": f"Bearer {secret_key}"}
        try:
            verify_url = f"{verify_base_url}/{reference}"
            current_app.logger.info(f"[PAYSTACK] Calling verification API: {verify_url}")
            resp = requests.get(verify_url, headers=headers, timeout=10)
            current_app.logger.info(f"[PAYSTACK] Verification HTTP status: {resp.status_code}")

            if resp.status_code == 200:
                try:
                    paystack_res_data = resp.json()
                except ValueError:
                    failure_outcome = 'transient_error'
                    failure_reason = "Paystack verification failed: Invalid JSON response from Paystack."
                    current_app.logger.error(f"[PAYSTACK] {failure_reason}")
                    paystack_res_data = None

                if isinstance(paystack_res_data, dict):
                    api_status = paystack_res_data.get('status')
                    tx_data = paystack_res_data.get('data') if api_status and isinstance(paystack_res_data.get('data'), dict) else {}

                    tx_status = str(tx_data.get('status', '')).lower().strip()
                    paid_kobo = int(tx_data.get('amount', 0) or 0)
                    paid_currency = str(tx_data.get('currency', 'NGN')).upper().strip()
                    returned_ref = str(tx_data.get('reference') or '').strip()

                    current_app.logger.info(f"[PAYSTACK] Paystack transaction status: {tx_status}")
                    current_app.logger.info(f"[PAYSTACK] Paystack returned amount: {paid_kobo} kobo")
                    current_app.logger.info(f"[PAYSTACK] Paystack returned currency: {paid_currency}")

                    if api_status is True and tx_status in ['pending', 'ongoing', 'processing', 'queued']:
                        failure_outcome = 'pending'
                        failure_reason = f"Paystack payment is still '{tx_status}'."
                    elif api_status is True and tx_status in ['success', 'successful']:
                        if returned_ref and returned_ref != reference:
                            failure_outcome = 'terminal_failure'
                            failure_reason = f"Paystack verification failed: reference mismatch."
                        elif paid_kobo != expected_kobo:
                            failure_outcome = 'terminal_failure'
                            failure_reason = f"Paystack verification failed: amount mismatch. Expected {expected_kobo:,} kobo; Paystack returned {paid_kobo:,} kobo."
                        elif paid_currency != 'NGN':
                            failure_outcome = 'terminal_failure'
                            failure_reason = f"Paystack verification failed: currency mismatch. Expected NGN; Paystack returned {paid_currency}."
                        else:
                            is_valid_paystack = True
                            failure_reason = ""
                    elif tx_status and tx_status not in ['success', 'successful']:
                        failure_outcome = 'terminal_failure'
                        failure_reason = f"Paystack verification failed: transaction status is '{tx_status}' (expected 'success')."
                    else:
                        failure_outcome = 'terminal_failure'
                        failure_reason = "Paystack verification failed: API response status is false."
                elif paystack_res_data is not None:
                    failure_outcome = 'transient_error'
                    failure_reason = "Paystack verification failed: Unexpected response structure."
            elif resp.status_code >= 500 or resp.status_code == 429:
                failure_outcome = 'transient_error'
                failure_reason = f"Paystack verification temporarily unavailable: HTTP {resp.status_code}."
                current_app.logger.error(f"[PAYSTACK] {failure_reason}")
            else:
                err_body = resp.json() if resp.headers.get('content-type', '').startswith('application/json') else {}
                err_msg = err_body.get('message', f'HTTP {resp.status_code}')
                failure_outcome = 'terminal_failure'
                failure_reason = f"Paystack verification failed: Paystack API returned HTTP {resp.status_code} ({err_msg})."
                current_app.logger.error(f"[PAYSTACK] {failure_reason}")
        except requests.exceptions.RequestException as e:
            failure_outcome = 'transient_error'
            failure_reason = f"Paystack verification failed: Paystack API connection error ({str(e)})."
            current_app.logger.error(f"[PAYSTACK] {failure_reason}")
        except Exception as e:
            failure_outcome = 'transient_error'
            failure_reason = f"Paystack verification failed: Unexpected verification error ({str(e)})."
            current_app.logger.error(f"[PAYSTACK] {failure_reason}")

        if not is_valid_paystack:
            # Do not expire bookings or mark payments failed on transient API errors or pending/ongoing states
            if failure_outcome in ('transient_error', 'pending'):
                current_app.logger.warning(f"[PAYSTACK] Non-terminal verification result ({failure_outcome}) for Booking #{target_booking_ref}: {failure_reason}")
                return {
                    'success': False,
                    'booking': Booking.query.get(target_booking_id),
                    'message': failure_reason,
                    'outcome': failure_outcome
                }

            # Start a fresh transaction and lock Booking -> Payment before applying terminal failure
            BookingService._reset_clean_read_transaction()
            locked_booking = db.session.query(Booking).filter_by(booking_id=target_booking_id).with_for_update().first()
            locked_payment = db.session.query(Payment).filter_by(payment_id=target_payment_id).with_for_update().first()

            locked_booking_status = (locked_booking.status or '').strip().upper()
            locked_other_verified = (
                Payment.query.filter(
                    Payment.booking_id == locked_booking.booking_id,
                    Payment.payment_id != locked_payment.payment_id,
                    Payment.status.in_(['verified', 'SUCCESS'])
                )
                .order_by(Payment.payment_id.asc())
                .with_for_update()
                .first()
            )
            locked_booking_protected = (
                locked_other_verified is not None
                or locked_booking_status in ('CONFIRMED', 'ACTIVE', 'CHECKED_IN', 'CHECKED_OUT', 'COMPLETED', 'CANCELLED', 'CANCELED')
            )

            if locked_payment.status not in ('verified', 'SUCCESS', 'duplicate_charge'):
                locked_payment.status = 'failed'
                locked_payment.verification_status = 'failed'

            # Never overwrite an already-confirmed/active/cancelled booking when a secondary or stale attempt fails
            if not locked_booking_protected:
                locked_booking.status = 'EXPIRED'
                locked_booking.payment_status = 'PAYMENT_FAILED'
                locked_booking.booking_status = 'Payment Failed'

            db.session.commit()

            if not locked_booking_protected:
                NotificationService.create_notification(
                    notification_type='PAYMENT_FAILED',
                    portal='BOOKINGS',
                    title='Payment Verification Failed',
                    message=f"Payment attempt for Booking #{locked_booking.booking_ref} failed: {failure_reason}",
                    priority='HIGH',
                    requires_action=True,
                    related_type='Booking',
                    related_id=locked_booking.booking_id,
                    action_url='/admin/bookings'
                )
            return {
                'success': False,
                'booking': locked_booking,
                'message': failure_reason,
                'outcome': 'terminal_failure'
            }

        # Atomic Locked Transaction Execution for Reservation Activation / Conflict / Duplicate Resolution
        # Fresh transaction boundary (NOT a savepoint inside an older pre-HTTP read transaction) +
        # canonical lock order: Apartment -> Booking -> Payment + locking current reads for inventory validation.
        post_commit_notification = None
        outcome_payload = None

        try:
            BookingService._reset_clean_read_transaction()
            db.session.query(Apartment).filter_by(apartment_id=target_apartment_id).with_for_update().first()
            locked_booking = db.session.query(Booking).filter_by(booking_id=target_booking_id).with_for_update().first()
            locked_payment = db.session.query(Payment).filter_by(payment_id=target_payment_id).with_for_update().first()

            locked_booking_status = (locked_booking.status or '').strip().upper()

            # Re-check 1: Booking was cancelled while verification request was in flight
            if locked_booking_status in ('CANCELLED', 'CANCELED'):
                locked_payment.status = 'verified'
                locked_payment.verification_status = 'cancelled_conflict'
                locked_payment.verified_at = datetime.utcnow()
                if paystack_res_data:
                    locked_payment.callback_payload = json.dumps(paystack_res_data)
                locked_payment.notes = (
                    f"Verified Paystack payment ({reference}) arrived after Booking #{locked_booking.booking_ref} "
                    "was cancelled. Booking kept cancelled; manual refund review required."
                )
                post_commit_notification = {
                    'notification_type': 'PAYMENT_CANCELLED_CONFLICT',
                    'portal': 'BOOKINGS',
                    'title': 'Verified Payment on Cancelled Booking — Manual Review Required',
                    'message': (
                        f"Verified Paystack payment ({reference}, ₦{expected_total:,.2f}) arrived for cancelled "
                        f"Booking #{locked_booking.booking_ref}. Booking was NOT confirmed; manual review/refund required."
                    ),
                    'priority': 'CRITICAL',
                    'requires_action': True,
                    'related_type': 'Payment',
                    'related_id': locked_payment.payment_id,
                    'action_url': '/admin/bookings'
                }
                outcome_payload = {
                    'success': False,
                    'booking': locked_booking,
                    'message': "This reservation has been cancelled and cannot be confirmed. Our desk has been notified to review your payment.",
                    'outcome': 'inventory_conflict'
                }

            # Re-check 2: Already verified by a concurrent worker on this same payment
            elif locked_payment.status in ('verified', 'SUCCESS') and locked_booking_status in ('CONFIRMED', 'ACTIVE', 'CHECKED_IN', 'CHECKED_OUT', 'COMPLETED'):
                outcome_payload = {
                    'success': True,
                    'booking': locked_booking,
                    'message': "Payment already verified successfully (idempotent).",
                    'outcome': 'already_verified'
                }

            # Re-check 3: Already flagged as inventory conflict by a concurrent worker
            elif locked_payment.status in ('verified', 'SUCCESS') and locked_payment.verification_status in ('inventory_conflict', 'cancelled_conflict'):
                outcome_payload = {
                    'success': False,
                    'booking': locked_booking,
                    'message': "Your payment was verified, but the selected dates are no longer available. Our desk has been notified for manual resolution.",
                    'outcome': 'inventory_conflict'
                }

            # Re-check 4: Already flagged as duplicate charge by a concurrent worker
            elif locked_payment.status == 'duplicate_charge':
                outcome_payload = {
                    'success': True,
                    'booking': locked_booking,
                    'message': "Duplicate successful payment already recorded for manual review (idempotent).",
                    'outcome': 'duplicate_charge'
                }

            else:
                # Re-check 5: Another payment already confirmed this booking -> Duplicate Successful Charge
                locked_other_verified = (
                    Payment.query.filter(
                        Payment.booking_id == locked_booking.booking_id,
                        Payment.payment_id != locked_payment.payment_id,
                        Payment.status.in_(['verified', 'SUCCESS'])
                    )
                    .order_by(Payment.payment_id.asc())
                    .with_for_update()
                    .first()
                )
                if locked_other_verified is not None or locked_booking_status in ('CONFIRMED', 'ACTIVE', 'CHECKED_IN', 'CHECKED_OUT', 'COMPLETED'):
                    locked_payment.status = 'duplicate_charge'
                    locked_payment.verification_status = 'duplicate_review'
                    locked_payment.verified_at = datetime.utcnow()
                    if paystack_res_data:
                        locked_payment.callback_payload = json.dumps(paystack_res_data)
                    locked_payment.notes = (
                        f"Duplicate successful Paystack charge detected for already-confirmed "
                        f"Booking #{locked_booking.booking_ref}. Manual refund review required."
                    )
                    post_commit_notification = {
                        'notification_type': 'DUPLICATE_PAYMENT_DETECTED',
                        'portal': 'BOOKINGS',
                        'title': 'Duplicate Successful Payment — Manual Review Required',
                        'message': (
                            f"Duplicate verified Paystack charge ({reference}, ₦{expected_total:,.2f}) detected for "
                            f"already-confirmed Booking #{locked_booking.booking_ref}. No duplicate receipt generated; manual review/refund required."
                        ),
                        'priority': 'CRITICAL',
                        'requires_action': True,
                        'related_type': 'Payment',
                        'related_id': locked_payment.payment_id,
                        'action_url': '/admin/bookings'
                    }
                    outcome_payload = {
                        'success': True,
                        'booking': locked_booking,
                        'message': "Reservation is already confirmed. Duplicate payment has been recorded and flagged for manual review.",
                        'outcome': 'duplicate_charge'
                    }
                else:
                    # Re-check 6: Locked current-read availability & conflict check
                    # (observes latest committed Booking and Availability state under InnoDB REPEATABLE READ)
                    has_conflict, conflict_reason = BookingService.has_inventory_conflict(
                        apartment_id=locked_booking.apartment_id,
                        check_in_date=locked_booking.check_in,
                        check_out_date=locked_booking.check_out,
                        exclude_booking_id=locked_booking.booking_id,
                        include_pending=False,
                        for_update=True
                    )

                    if has_conflict:
                        locked_payment.status = 'verified'
                        locked_payment.verification_status = 'inventory_conflict'
                        locked_payment.verified_at = datetime.utcnow()
                        if paystack_res_data:
                            locked_payment.callback_payload = json.dumps(paystack_res_data)
                        locked_payment.notes = (
                            f"Verified Paystack payment ({reference}) could not confirm Booking #{locked_booking.booking_ref} "
                            f"due to inventory conflict: {conflict_reason} Manual resolution required."
                        )
                        # Keep booking strictly unconfirmed; preserve EXPIRED status or mark CONFLICT_REVIEW if pending
                        if locked_booking_status not in ('EXPIRED', 'TIMED_OUT'):
                            locked_booking.status = 'CONFLICT_REVIEW'
                            locked_booking.booking_status = 'Conflict Review'
                        locked_booking.payment_status = 'VERIFIED_CONFLICT'
                        locked_booking.payment_reference = reference
                        locked_booking.verified_at = datetime.utcnow()

                        post_commit_notification = {
                            'notification_type': 'PAYMENT_INVENTORY_CONFLICT',
                            'portal': 'BOOKINGS',
                            'title': 'Late/Conflicting Verified Payment — Manual Resolution Required',
                            'message': (
                                f"Verified Paystack payment ({reference}, ₦{expected_total:,.2f}) for Booking #{locked_booking.booking_ref} "
                                f"could not be confirmed because original dates are no longer available ({conflict_reason}). "
                                "Booking kept unconfirmed; manual resolution required."
                            ),
                            'priority': 'CRITICAL',
                            'requires_action': True,
                            'related_type': 'Payment',
                            'related_id': locked_payment.payment_id,
                            'action_url': '/admin/bookings'
                        }
                        outcome_payload = {
                            'success': False,
                            'booking': locked_booking,
                            'message': "Your payment was verified, but the selected dates are no longer available. Our desk has been notified for manual resolution.",
                            'outcome': 'inventory_conflict'
                        }
                    else:
                        current_app.logger.info(f"[PAYSTACK] Booking #{locked_booking.booking_ref} marked PAID")

                        # Mark Payment SUCCESS / verified
                        locked_payment.status = 'verified'
                        locked_payment.verification_status = 'verified'
                        locked_payment.verified_at = datetime.utcnow()
                        if paystack_res_data:
                            locked_payment.callback_payload = json.dumps(paystack_res_data)

                        # Mark Reservation ACTIVE / CONFIRMED (reinstating expired booking only when dates remain free)
                        locked_booking.status = 'confirmed'
                        locked_booking.booking_status = 'CONFIRMED'
                        locked_booking.payment_status = 'VERIFIED'
                        locked_booking.payment_reference = reference
                        locked_booking.verified_at = datetime.utcnow()

                        # Block selected dates on Availability calendar
                        current_date = locked_booking.check_in
                        while current_date < locked_booking.check_out:
                            avail = Availability.query.filter_by(
                                apartment_id=locked_booking.apartment_id,
                                date=current_date
                            ).with_for_update().first()
                            if not avail:
                                avail = Availability(
                                    apartment_id=locked_booking.apartment_id,
                                    date=current_date,
                                    status='booked'
                                )
                                db.session.add(avail)
                            else:
                                avail.status = 'booked'
                            current_date += timedelta(days=1)

                        # Agent referral commission is earned only after completed stay checkout
                        # (booking.agent_id, discount_amount, and payment_reference are preserved on Booking).

                        # Idempotent Receipt Generation
                        existing_receipt = Receipt.query.filter_by(payment_id=locked_payment.payment_id).with_for_update().first()
                        if not existing_receipt:
                            receipt = Receipt(
                                payment_id=locked_payment.payment_id,
                                receipt_number=f"RCP-THA-{uuid.uuid4().hex[:6].upper()}",
                                generated_at=datetime.utcnow()
                            )
                            db.session.add(receipt)

                        post_commit_notification = {
                            'notification_type': 'PAYMENT_VERIFIED',
                            'portal': 'BOOKINGS',
                            'title': 'Payment Successfully Verified',
                            'message': f"Payment for Booking #{locked_booking.booking_ref} verified (₦{expected_total:,.2f}).",
                            'priority': 'MEDIUM',
                            'requires_action': False,
                            'related_type': 'Booking',
                            'related_id': locked_booking.booking_id,
                            'action_url': '/admin/bookings'
                        }
                        outcome_payload = {
                            'success': True,
                            'booking': locked_booking,
                            'message': "Reservation activated, calendar dates blocked, and receipt generated!",
                            'outcome': 'verified'
                        }

            db.session.commit()

            if post_commit_notification:
                NotificationService.create_notification(**post_commit_notification)

            if outcome_payload and outcome_payload['outcome'] == 'verified':
                try:
                    EmailService.send_booking_confirmation_email(outcome_payload['booking'])
                except Exception as email_err:
                    current_app.logger.warning(
                        f"[EMAIL] Post-commit Paystack confirmation email error for Booking #{target_booking_ref}: "
                        f"{EmailService._sanitize_error(email_err)}"
                    )
                from app.utils import clear_booking_session
                clear_booking_session()

            return outcome_payload
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"Error activating booking for reference {reference}: {str(e)}")
            return {
                'success': False,
                'booking': Booking.query.get(target_booking_id),
                'message': f"Database transaction error during activation: {str(e)}",
                'outcome': 'db_error'
            }

    ALLOWED_PROOF_EXTENSIONS = {'jpg', 'jpeg', 'png', 'webp', 'pdf'}
    ALLOWED_PROOF_MIMES = {
        'image/jpeg',
        'image/jpg',
        'image/png',
        'image/webp',
        'application/pdf',
        'application/octet-stream',
    }
    PROOF_PIL_FORMATS = {
        'JPEG': 'jpg',
        'PNG': 'png',
        'WEBP': 'webp',
    }
    MAX_PAYMENT_PROOF_BYTES = 8 * 1024 * 1024  # 8 MB per payment proof file
    MAX_PROOF_IMAGE_DIMENSION = 10000
    MAX_PROOF_IMAGE_PIXELS = 40_000_000

    @classmethod
    def _private_payment_proofs_dir(cls, create_dirs=True, require_writable=None):
        must_write = bool(create_dirs) if require_writable is None else bool(require_writable)
        base_dir = ApartmentService._resolve_private_media_base()
        if ApartmentService._is_path_inside_static(base_dir):
            raise OSError("Private payment proof storage cannot reside inside Flask static storage.")
        if current_app.config.get('REQUIRE_PERSISTENT_MEDIA_VOLUME', False):
            ok, reason = ApartmentService.verify_persistent_media_storage(
                create_dirs=create_dirs,
                require_writable=must_write
            )
            if not ok:
                raise OSError(f"Persistent media storage unavailable ({reason}).")
        proofs_dir = os.path.join(base_dir, 'payment_proofs')
        if create_dirs:
            os.makedirs(proofs_dir, exist_ok=True)
        return proofs_dir

    @classmethod
    def validate_and_save_payment_proof(cls, file_obj, booking_ref=''):
        """
        Strictly validates a bank-transfer payment proof upload (filename safety, extension
        allowlist, MIME type consistency, byte size <= 8 MB, and binary content/magic-byte
        integrity via Pillow or PDF header verification) and writes it atomically into
        private non-static storage.
        Returns (rel_proof_path, abs_path, error_message).
        """
        from io import BytesIO
        from PIL import Image as PILImage
        from werkzeug.utils import secure_filename

        if not file_obj or not getattr(file_obj, 'filename', None):
            return None, None, "Please upload a valid bank transfer payment proof document or image."

        raw_filename = str(file_obj.filename).strip()
        if (
            not raw_filename
            or '\x00' in raw_filename
            or '/' in raw_filename
            or '\\' in raw_filename
            or '..' in raw_filename
        ):
            return None, None, "Invalid filename. Unsafe characters or path traversal sequences are not allowed."

        safe_orig = secure_filename(raw_filename) or ''
        if not safe_orig or '.' not in safe_orig:
            return None, None, "Invalid payment proof file. Allowed formats: JPG, JPEG, PNG, WEBP, PDF."

        ext = safe_orig.rsplit('.', 1)[-1].lower()
        if ext not in cls.ALLOWED_PROOF_EXTENSIONS:
            return None, None, "Unsupported payment proof file type. Allowed formats: JPG, JPEG, PNG, WEBP, PDF."

        mime = (getattr(file_obj, 'mimetype', None) or '').strip().lower()
        if mime and mime not in cls.ALLOWED_PROOF_MIMES:
            return None, None, "Uploaded payment proof MIME type is not allowed."
        if ext == 'pdf' and mime and mime not in ('application/pdf', 'application/octet-stream'):
            return None, None, "Uploaded PDF proof has an invalid MIME type."
        if ext in ('jpg', 'jpeg', 'png', 'webp') and mime and mime not in ('application/octet-stream',) and not mime.startswith('image/'):
            return None, None, "Uploaded image proof has an invalid MIME type."

        try:
            stream = file_obj.stream
            try:
                stream.seek(0)
            except Exception:
                pass
            data = stream.read(cls.MAX_PAYMENT_PROOF_BYTES + 1)
        except Exception:
            return None, None, "Unable to read uploaded payment proof file."

        if not data:
            return None, None, "Uploaded payment proof file is empty."
        if len(data) > cls.MAX_PAYMENT_PROOF_BYTES:
            return None, None, "Payment proof exceeds the maximum allowed file size of 8 MB."

        if ext == 'pdf':
            if not data.startswith(b'%PDF-') or b'%%EOF' not in data[-2048:]:
                return None, None, "Invalid or corrupted PDF payment proof file."
            canonical_ext = 'pdf'
            payload_to_write = data
        else:
            expected_pil = 'JPEG' if ext in ('jpg', 'jpeg') else ext.upper()
            try:
                with PILImage.open(BytesIO(data)) as img:
                    pil_format = (img.format or '').upper()
                    if pil_format not in cls.PROOF_PIL_FORMATS or pil_format != expected_pil:
                        return None, None, "Payment proof image content does not match the declared image format."
                    width, height = img.size
                    if width < 1 or height < 1 or width > cls.MAX_PROOF_IMAGE_DIMENSION or height > cls.MAX_PROOF_IMAGE_DIMENSION:
                        return None, None, "Payment proof image dimensions exceed allowed limits."
                    if (width * height) > cls.MAX_PROOF_IMAGE_PIXELS:
                        return None, None, "Payment proof image exceeds maximum allowed pixel count."
                    img.verify()

                with PILImage.open(BytesIO(data)) as img_decode:
                    img_decode.load()
                    out_buf = BytesIO()
                    if pil_format == 'JPEG':
                        if img_decode.mode not in ('RGB', 'L'):
                            img_decode = img_decode.convert('RGB')
                        img_decode.save(out_buf, format='JPEG', quality=90)
                    else:
                        img_decode.save(out_buf, format=pil_format)
                    payload_to_write = out_buf.getvalue()
            except Exception:
                return None, None, "Invalid or corrupted image file content for payment proof."
            canonical_ext = cls.PROOF_PIL_FORMATS[pil_format]

        safe_ref = ''.join(ch for ch in str(booking_ref or 'BK') if ch.isalnum() or ch in ('-', '_'))[:32] or 'BK'
        safe_filename = f"proof_{safe_ref}_{uuid.uuid4().hex[:16]}.{canonical_ext}"
        rel_proof_key = f"private/payment_proofs/{safe_filename}"

        try:
            from app.storage import get_private_storage_adapter, guess_content_type
            storage = get_private_storage_adapter()
            stored_locator = storage.put_object(
                rel_proof_key,
                payload_to_write,
                content_type=guess_content_type(rel_proof_key),
                allow_overwrite=False,
            )
        except OSError as disk_err:
            try:
                reason = getattr(disk_err, 'reason_code', type(disk_err).__name__)
                current_app.logger.error(f"[PAYMENT_PROOF] Failed write to private storage ({reason}).")
            except RuntimeError:
                pass
            return None, None, ApartmentService._friendly_storage_error(disk_err)

        return rel_proof_key, stored_locator, None

    @classmethod
    def read_payment_proof_bytes(cls, stored_path):
        """
        Reads bytes and metadata for Payment.payment_proof_path:
          - 'private/payment_proofs/<filename>' -> active private storage adapter ('local' or 's3').
          - Legacy 'uploads/<subpath>' -> local app/static/uploads filesystem ONLY.
        Returns (bytes_data, mime_type, ext) or (None, None, None) if file is missing.
        Raises PrivateStorageError / OSError if private storage is unavailable.
        """
        import mimetypes
        from app.storage import (
            PrivateStorageError,
            get_storage_backend_name,
            get_private_storage_adapter,
            guess_content_type,
            validate_private_object_key,
        )

        raw = (stored_path or '').strip().replace('\\', '/')
        if not raw or '\x00' in raw or raw.startswith(('http://', 'https://', '/')) or '..' in raw.split('/'):
            return None, None, None

        if raw.startswith('private/payment_proofs/'):
            try:
                clean_key = validate_private_object_key(raw, allow_probe=False)
            except PrivateStorageError:
                return None, None, None

            backend = get_storage_backend_name()
            if backend == 's3':
                res = get_private_storage_adapter().get_object(clean_key)
                if res is None:
                    return None, None, None
                data, meta = res
                mime_type = (meta or {}).get('content_type') or guess_content_type(clean_key)
                ext = os.path.splitext(clean_key)[1].lstrip('.').lower() or 'bin'
                return data, mime_type, ext
            if backend != 'local':
                raise PrivateStorageError("Unsupported storage backend.", reason_code='unsupported_storage_backend')

            abs_path = cls.resolve_payment_proof_disk_path(clean_key)
            if not abs_path or not os.path.isfile(abs_path):
                return None, None, None
            with open(abs_path, 'rb') as pf:
                data = pf.read()
            mime_type, _ = mimetypes.guess_type(abs_path)
            ext = os.path.splitext(abs_path)[1].lstrip('.').lower() or 'bin'
            return data, (mime_type or 'application/octet-stream'), ext

        if raw.startswith('uploads/'):
            abs_path = cls.resolve_payment_proof_disk_path(raw)
            if not abs_path or not os.path.isfile(abs_path):
                return None, None, None
            with open(abs_path, 'rb') as pf:
                data = pf.read()
            mime_type, _ = mimetypes.guess_type(abs_path)
            ext = os.path.splitext(abs_path)[1].lstrip('.').lower() or 'bin'
            return data, (mime_type or 'application/octet-stream'), ext

        return None, None, None

    @classmethod
    def resolve_payment_proof_disk_path(cls, stored_path):
        """
        Safely resolves Payment.payment_proof_path to an absolute path on disk.
        Supports:
          - New private evidence: 'private/payment_proofs/<filename>'
          - Existing legacy evidence: 'uploads/<subpath>' inside app/static/uploads
        Enforces strict realpath containment to prevent path traversal or symlink escape.
        """
        raw = (stored_path or '').strip().replace('\\', '/')
        if not raw or '\x00' in raw or raw.startswith(('http://', 'https://', '/')) or '..' in raw.split('/'):
            return None

        if raw.startswith('private/payment_proofs/'):
            rel_name = raw[len('private/payment_proofs/'):]
            if not rel_name or '/' in rel_name:
                return None
            try:
                proofs_dir = cls._private_payment_proofs_dir(create_dirs=False, require_writable=False)
            except OSError:
                return None
            candidate = os.path.join(proofs_dir, rel_name)
            if os.path.islink(candidate):
                return None
            return candidate if ApartmentService._is_path_within(proofs_dir, candidate) else None

        if raw.startswith('uploads/'):
            static_base = os.path.join(current_app.root_path, 'static')
            uploads_base = os.path.join(static_base, 'uploads')
            candidate = os.path.join(static_base, *raw.split('/'))
            if os.path.islink(candidate):
                return None
            return candidate if ApartmentService._is_path_within(uploads_base, candidate) else None

        return None

    def process_bank_transfer_deposit(self, booking_id, amount, proof_file, upload_folder=None, user_id=None):
        BookingService().expire_stale_pending_bookings()
        booking = Booking.query.get(booking_id)
        if not booking:
            return None, "Booking record not found."

        if (booking.source or '').strip().lower() == 'corporate':
            return None, "Corporate bookings are managed by administrators and cannot use ordinary website checkout."

        booking_status_upper = (booking.status or '').strip().upper()
        if booking_status_upper in ('CANCELLED', 'CANCELED'):
            return None, "This reservation has been cancelled and cannot accept bank transfer proof."
        if booking_status_upper in ('EXPIRED', 'TIMED_OUT'):
            return None, "This reservation has expired. Please create a new booking."
        if booking_status_upper in ('CONFIRMED', 'ACTIVE', 'CHECKED_IN', 'CHECKED_OUT', 'COMPLETED'):
            return None, "This reservation is already confirmed."

        proof_path, abs_path, err_msg = self.validate_and_save_payment_proof(
            proof_file,
            booking_ref=booking.booking_ref
        )
        if err_msg or not proof_path:
            return None, err_msg or "Please upload a valid bank transfer payment proof document or image."

        # Compute authoritative server-side expected total (never trust client-submitted amount)
        apt_amount = float(booking.final_amount or booking.total_price or 0.0)
        caution_fee = float(booking.caution_fee or 50000.00)
        expected_total = round(apt_amount + caution_fee, 2)
        booking.total_amount = expected_total

        tx_ref = f"TXN-{uuid.uuid4().hex[:10].upper()}"

        payment = Payment(
            booking_id=booking_id,
            user_id=user_id or booking.user_id,
            amount=expected_total,
            payment_method='bank_transfer',
            transaction_ref=tx_ref,
            payment_proof_path=proof_path,
            status='pending',
            payment_channel='bank_transfer',
            payment_gateway='bank_transfer',
            verification_status='pending'
        )

        try:
            db.session.add(payment)
            db.session.commit()
        except Exception:
            db.session.rollback()
            ApartmentService.cleanup_staged_private_object(proof_path, abs_path)
            return None, "Unable to save payment proof record right now. Please try again."

        return payment, "Bank transfer proof uploaded successfully. Verification by Finance is pending."

    def verify_corporate_bank_transfer_payment(
        self,
        payment_id,
        verified_by_user_id,
        bank_reference=None,
        received_amount=None,
        ip_address=None
    ):
        """
        Single authoritative service operation for verifying a corporate bank-transfer payment.
        Enforces corporate payment identification, genuine bank-transfer reference (no synthetic refs),
        mandatory caution fee inclusion, exact total payable validation, canonical lock ordering
        (Apartment -> Booking -> Payment -> CorporateEnquiry), idempotent receipt generation,
        audit logging, and strictly post-commit confirmation email dispatch.
        """
        from app.models import AuditLog, CorporateAuditLog, CorporateEnquiry

        initial_payment = Payment.query.get(payment_id)
        if not initial_payment:
            return False, "Corporate payment record not found."

        if not initial_payment.booking_id or not initial_payment.booking:
            return False, "Associated corporate booking record not found."

        init_method = (initial_payment.payment_method or '').strip().lower()
        init_source = (initial_payment.payment_source or '').strip().lower()
        init_booking_source = (initial_payment.booking.source or '').strip().lower()
        if init_method != 'corporate_bank_transfer' or init_booking_source != 'corporate':
            return False, "Selected payment is not a corporate bank-transfer payment."
        if init_source and init_source not in ('corporate', 'website'):
            return False, "Unsupported payment source for corporate bank-transfer verification."

        booking_id = initial_payment.booking_id
        apartment_id = initial_payment.booking.apartment_id

        try:
            BookingService._reset_clean_read_transaction()

            # Strict canonical lock order: Apartment -> Booking -> Payment -> CorporateEnquiry
            db.session.query(Apartment).filter_by(apartment_id=apartment_id).with_for_update().first()
            booking = db.session.query(Booking).filter_by(booking_id=booking_id).with_for_update().first()
            payment = db.session.query(Payment).filter_by(payment_id=payment_id).with_for_update().first()

            if not payment or not booking:
                db.session.rollback()
                return False, "Corporate payment or booking record not found."

            if (payment.payment_method or '').strip().lower() != 'corporate_bank_transfer' or (booking.source or '').strip().lower() != 'corporate':
                db.session.rollback()
                return False, "Selected payment is not a corporate bank-transfer payment."

            enquiry = (
                CorporateEnquiry.query.filter_by(booking_id=booking.booking_id)
                .with_for_update()
                .first()
            )

            booking_status_upper = (booking.status or '').strip().upper()
            payment_status_lower = (payment.status or '').strip().lower()
            verif_status_lower = (payment.verification_status or '').strip().lower()

            def _reject_verification(reason_msg):
                b_ref_local = booking.booking_ref if booking else f"#{booking_id}"
                enq_id_local = enquiry.enquiry_id if enquiry else None
                enq_stat_local = enquiry.status if enquiry else None
                db.session.rollback()
                audit_recorded = AuditService.record_durable_audit_event(
                    user_id=verified_by_user_id,
                    action='VERIFY_CORPORATE_PAYMENT_REJECTED',
                    activity_type='PAYMENT_VERIFICATION_REJECTED',
                    module='CORPORATE',
                    description=(
                        f"Rejected corporate payment verification for Payment #{payment_id} "
                        f"(Booking: {b_ref_local}, submitted_ref='{bank_reference or ''}', "
                        f"submitted_received_amount='{received_amount if received_amount is not None else ''}'). "
                        f"Reason: {reason_msg}"
                    ),
                    ip_address=ip_address,
                    corporate_enquiry_id=enq_id_local,
                    old_status=enq_stat_local,
                    new_status=enq_stat_local
                )
                if not audit_recorded:
                    current_app.logger.warning(
                        f"[AUDIT] Rejection VERIFY_CORPORATE_PAYMENT_REJECTED for Payment #{payment_id} "
                        f"proceeded without persisted durable audit record."
                    )
                return False, reason_msg

            if booking_status_upper in ('CANCELLED', 'CANCELED', 'EXPIRED', 'TIMED_OUT'):
                return _reject_verification("Cannot verify corporate payment for a cancelled or expired booking.")

            # Idempotent check: already verified cleanly -> return existing receipt without duplicating
            if payment_status_lower == 'verified' and verif_status_lower == 'verified':
                existing_receipt = Receipt.query.filter_by(payment_id=payment.payment_id).with_for_update().first()
                receipt_num = existing_receipt.receipt_number if existing_receipt else 'N/A'
                db.session.rollback()
                return True, f"Corporate payment already verified (idempotent). Receipt #{receipt_num}."

            if payment_status_lower != 'pending':
                return _reject_verification(
                    f"Cannot verify corporate payment in status '{payment.status}'. Only pending payments may be verified."
                )

            # Genuine bank-transfer reference required (never generate synthetic references)
            clean_ref = (bank_reference if bank_reference is not None else (payment.transaction_ref or '')).strip()
            if not clean_ref or len(clean_ref) < 3:
                return _reject_verification("A genuine bank-transfer reference is required before verifying corporate payment.")
            if len(clean_ref) > 100:
                return _reject_verification("Bank-transfer reference must not exceed 100 characters.")

            # Prevent verifying a second payment when another payment already verified this booking
            other_verified = (
                Payment.query.filter(
                    Payment.booking_id == booking.booking_id,
                    Payment.payment_id != payment.payment_id,
                    Payment.status.in_(['verified', 'SUCCESS'])
                )
                .order_by(Payment.payment_id.asc())
                .with_for_update()
                .first()
            )
            if other_verified:
                return _reject_verification("Another verified payment already exists for this corporate reservation.")

            # Mandatory caution fee & authoritative server-side total payable check
            caution_val = round(float(booking.caution_fee or 0.0), 2)
            if caution_val <= 0:
                return _reject_verification("Cannot verify corporate payment: booking is missing the mandatory refundable caution fee.")

            net_room = round(
                float(booking.final_amount if booking.final_amount is not None else (booking.total_price or 0.0)),
                2
            )
            if net_room <= 0:
                return _reject_verification("Cannot verify corporate payment: booking accommodation amount is invalid.")

            expected_total = round(net_room + caution_val, 2)
            recorded_amount = round(float(payment.amount or 0.0), 2)
            if recorded_amount <= 0 or abs(recorded_amount - expected_total) > 0.01:
                return _reject_verification(
                    f"Corporate payment amount mismatch: expected ₦{expected_total:,.2f} "
                    f"(net accommodation + mandatory caution fee), recorded ₦{recorded_amount:,.2f}."
                )

            # Mandatory explicit received_amount validation (cannot be omitted)
            if received_amount is None or str(received_amount).strip() == '':
                return _reject_verification(
                    f"The actual received bank-transfer amount (expected ₦{expected_total:,.2f}, including mandatory caution fee) "
                    f"must be explicitly entered before verifying corporate payment."
                )
            try:
                actual_received = round(float(received_amount), 2)
            except (TypeError, ValueError):
                return _reject_verification("Invalid received bank-transfer amount format.")
            if actual_received <= 0 or abs(actual_received - expected_total) > 0.01:
                return _reject_verification(
                    f"Actual bank-transfer amount mismatch: expected ₦{expected_total:,.2f} "
                    f"(including ₦{caution_val:,.2f} mandatory caution fee), received ₦{actual_received:,.2f}."
                )

            # Revalidate inventory under Apartment lock (excluding this corporate booking itself)
            has_conflict, conflict_reason = BookingService.has_inventory_conflict(
                apartment_id=booking.apartment_id,
                check_in_date=booking.check_in,
                check_out_date=booking.check_out,
                exclude_booking_id=booking.booking_id,
                include_pending=False,
                for_update=True
            )
            if has_conflict:
                return _reject_verification(f"Cannot verify corporate payment due to inventory conflict: {conflict_reason}")

            old_pay_status = payment.status
            old_booking_pay_status = booking.payment_status
            now_utc = datetime.utcnow()
            payment.transaction_ref = clean_ref
            payment.paystack_reference = None  # Never store corporate bank refs in paystack_reference
            payment.payment_method = 'corporate_bank_transfer'
            payment.payment_channel = 'bank_transfer'
            payment.payment_gateway = 'corporate'
            payment.payment_source = 'corporate'
            payment.status = 'verified'
            payment.verification_status = 'verified'
            payment.verified_by = verified_by_user_id
            payment.verified_at = now_utc

            if booking_status_upper not in ('CHECKED_IN', 'CHECKED_OUT', 'COMPLETED'):
                booking.status = 'confirmed'
                booking.booking_status = 'Confirmed'
            booking.payment_status = 'VERIFIED'
            booking.payment_reference = clean_ref
            booking.total_amount = expected_total
            booking.caution_fee = caution_val
            booking.caution_fee_amount = caution_val
            if not booking.verified_at:
                booking.verified_at = now_utc

            # Ensure selected dates remain booked on Availability calendar atomically
            curr_d = booking.check_in
            while curr_d < booking.check_out:
                avail = Availability.query.filter_by(apartment_id=booking.apartment_id, date=curr_d).with_for_update().first()
                if not avail:
                    db.session.add(Availability(apartment_id=booking.apartment_id, date=curr_d, status='booked'))
                else:
                    avail.status = 'booked'
                curr_d += timedelta(days=1)

            # Idempotent Corporate Receipt Generation (exactly one receipt)
            existing_receipt = Receipt.query.filter_by(payment_id=payment.payment_id).with_for_update().first()
            if not existing_receipt:
                receipt_num = f"RCP-CORP-{uuid.uuid4().hex[:6].upper()}"
                receipt = Receipt(
                    payment_id=payment.payment_id,
                    receipt_number=receipt_num,
                    generated_at=now_utc
                )
                db.session.add(receipt)
                db.session.flush()
            else:
                receipt_num = existing_receipt.receipt_number

            payment.receipt_number = receipt_num

            enq_label = f"CORP-{enquiry.enquiry_id}" if enquiry else 'unlinked'
            if enquiry:
                old_enq_status = enquiry.status
                enquiry.status = 'confirmed'
                enquiry.payment_status = 'VERIFIED'
                enquiry.payment_reference = clean_ref
                enquiry.caution_fee = caution_val
                enquiry.total_amount = expected_total
                db.session.add(CorporateAuditLog(
                    enquiry_id=enquiry.enquiry_id,
                    action='VERIFY_CORPORATE_PAYMENT',
                    old_status=old_enq_status,
                    new_status='confirmed',
                    performed_by=verified_by_user_id,
                    ip_address=ip_address,
                    remarks=(
                        f"Verified corporate bank transfer ref {clean_ref} for Payment #{payment.payment_id} "
                        f"(received_amount=NGN {actual_received:,.2f}, expected_total=NGN {expected_total:,.2f}; "
                        f"Net Room: NGN {net_room:,.2f} + Mandatory Caution: NGN {caution_val:,.2f}); "
                        f"payment_status '{old_booking_pay_status}' -> 'VERIFIED'; Receipt {receipt_num}."
                    )
                ))

            AuditService.add_audit_log(
                user_id=verified_by_user_id,
                action='VERIFY_CORPORATE_PAYMENT',
                activity_type='PAYMENT_VERIFICATION',
                module='CORPORATE',
                ip_address=ip_address,
                description=(
                    f"Verified corporate bank transfer Payment #{payment.payment_id} ({enq_label}, Booking: {booking.booking_ref}): "
                    f"Ref={clean_ref}, Receipt={receipt_num}, received_amount=NGN {actual_received:,.2f} "
                    f"(Net Room NGN {net_room:,.2f} + Caution NGN {caution_val:,.2f}), "
                    f"payment '{old_pay_status}' -> 'verified', booking payment_status '{old_booking_pay_status}' -> 'VERIFIED'."
                )
            )

            booking_ref_verified = booking.booking_ref
            verified_booking_id = booking.booking_id
            verified_payment_id = payment.payment_id
            db.session.commit()

            # Dispatch payment-verified booking confirmation email strictly AFTER commit
            try:
                confirmed_booking = Booking.query.get(verified_booking_id)
                confirmed_receipt = Receipt.query.filter_by(payment_id=verified_payment_id).first()
                EmailService.send_booking_confirmation_email(confirmed_booking, receipt=confirmed_receipt)
            except Exception as email_err:
                current_app.logger.warning(
                    f"[EMAIL] Post-commit corporate confirmation email error for Booking #{booking_ref_verified}: "
                    f"{EmailService._sanitize_error(email_err)}"
                )

            return True, f"Corporate bank transfer verified successfully. Branded Receipt #{receipt_num} generated."
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"Error verifying corporate payment #{payment_id}: {type(e).__name__}")
            return False, "An internal error occurred while verifying this corporate payment."

    def verify_payment(self, payment_id, verified_by_user_id, bank_reference=None, received_amount=None, ip_address=None):
        """
        Explicit administrative verification of a pending manual/bank-transfer payment.
        Delegates corporate bank-transfer payments to verify_corporate_bank_transfer_payment()
        so all corporate verification entry points use one authoritative operation while
        preserving ordinary individual bank-transfer verification behaviour unchanged.
        """
        initial_payment = Payment.query.get(payment_id)
        if not initial_payment:
            return False, "Payment record not found."

        if not initial_payment.booking_id or not initial_payment.booking:
            return False, "Associated booking record not found."

        if (
            (initial_payment.payment_method or '').strip().lower() == 'corporate_bank_transfer'
            or (initial_payment.payment_source or '').strip().lower() == 'corporate'
            or (initial_payment.booking.source or '').strip().lower() == 'corporate'
        ):
            return self.verify_corporate_bank_transfer_payment(
                payment_id=payment_id,
                verified_by_user_id=verified_by_user_id,
                bank_reference=bank_reference,
                received_amount=received_amount,
                ip_address=ip_address
            )

        booking_id = initial_payment.booking_id
        apartment_id = initial_payment.booking.apartment_id

        try:
            # Reset any pre-lock read transaction so InnoDB REPEATABLE READ starts fresh
            BookingService._reset_clean_read_transaction()

            # Strict canonical lock order: Apartment -> Booking -> Payment
            db.session.query(Apartment).filter_by(apartment_id=apartment_id).with_for_update().first()
            booking = db.session.query(Booking).filter_by(booking_id=booking_id).with_for_update().first()
            payment = db.session.query(Payment).filter_by(payment_id=payment_id).with_for_update().first()

            if not payment or not booking:
                db.session.rollback()
                return False, "Payment or booking record not found."

            booking_status_upper = (booking.status or '').strip().upper()
            payment_status_lower = (payment.status or '').strip().lower()
            verif_status_lower = (payment.verification_status or '').strip().lower()

            if booking_status_upper in ('CANCELLED', 'CANCELED'):
                db.session.rollback()
                return False, "Cannot verify payment for a cancelled booking."

            # Idempotent check: already verified cleanly
            if payment_status_lower == 'verified' and verif_status_lower == 'verified':
                existing_receipt = Receipt.query.filter_by(payment_id=payment.payment_id).with_for_update().first()
                receipt_num = existing_receipt.receipt_number if existing_receipt else 'N/A'
                db.session.rollback()
                return True, f"Payment already verified (idempotent). Receipt #{receipt_num}."

            # Reject invalid, failed, expired, cancelled, or conflicted payment attempts
            if payment_status_lower != 'pending':
                db.session.rollback()
                return False, f"Cannot verify payment in status '{payment.status}'. Only pending payment attempts may be verified."

            if (payment.payment_method or '').strip().lower() == 'bank_transfer' and not payment.payment_proof_path:
                db.session.rollback()
                return False, "Cannot verify bank transfer payment without uploaded payment proof."

            # Prevent verifying a second payment when another payment already verified this booking
            other_verified = (
                Payment.query.filter(
                    Payment.booking_id == booking.booking_id,
                    Payment.payment_id != payment.payment_id,
                    Payment.status.in_(['verified', 'SUCCESS'])
                )
                .order_by(Payment.payment_id.asc())
                .with_for_update()
                .first()
            )
            if other_verified:
                db.session.rollback()
                return False, "Another verified payment already exists for this reservation."

            # Authoritative server-side amount verification against Booking total
            expected_total = round(
                float(booking.final_amount or booking.total_price or 0.0) + float(booking.caution_fee or 50000.00),
                2
            )
            recorded_amount = round(float(payment.amount or 0.0), 2)
            if recorded_amount <= 0 or abs(recorded_amount - expected_total) > 0.01:
                db.session.rollback()
                return False, (
                    f"Payment amount mismatch: expected ₦{expected_total:,.2f} "
                    f"(accommodation + caution fee), recorded ₦{recorded_amount:,.2f}."
                )

            # Revalidate inventory under Apartment lock using locking current reads
            has_conflict, conflict_reason = BookingService.has_inventory_conflict(
                apartment_id=booking.apartment_id,
                check_in_date=booking.check_in,
                check_out_date=booking.check_out,
                exclude_booking_id=booking.booking_id,
                include_pending=False,
                for_update=True
            )
            if has_conflict:
                db.session.rollback()
                return False, f"Cannot verify and confirm booking due to inventory conflict: {conflict_reason}"

            now_utc = datetime.utcnow()
            payment.status = 'verified'
            payment.verification_status = 'verified'
            payment.verified_by = verified_by_user_id
            payment.verified_at = now_utc

            if booking_status_upper not in ('CHECKED_IN', 'CHECKED_OUT', 'COMPLETED'):
                booking.status = 'confirmed'
                booking.booking_status = 'CONFIRMED'
            booking.payment_status = 'VERIFIED'
            if not booking.verified_at:
                booking.verified_at = now_utc
            if not booking.payment_reference:
                booking.payment_reference = payment.transaction_ref or payment.paystack_reference or f"TXN-{booking.booking_ref}"

            # Block selected dates on Availability calendar atomically
            curr_d = booking.check_in
            while curr_d < booking.check_out:
                avail = Availability.query.filter_by(apartment_id=booking.apartment_id, date=curr_d).with_for_update().first()
                if not avail:
                    db.session.add(Availability(apartment_id=booking.apartment_id, date=curr_d, status='booked'))
                else:
                    avail.status = 'booked'
                curr_d += timedelta(days=1)

            # Agent referral commission is earned only after completed stay checkout.

            # Idempotent Receipt Generation
            existing_receipt = Receipt.query.filter_by(payment_id=payment.payment_id).with_for_update().first()
            if not existing_receipt:
                receipt_num = f"RCP-THA-{uuid.uuid4().hex[:6].upper()}"
                receipt = Receipt(
                    payment_id=payment.payment_id,
                    receipt_number=receipt_num,
                    generated_at=now_utc
                )
                db.session.add(receipt)
            else:
                receipt_num = existing_receipt.receipt_number

            payment.receipt_number = receipt_num
            AuditService.add_audit_log(
                user_id=verified_by_user_id,
                action='VERIFY_BANK_TRANSFER_PAYMENT',
                activity_type='PAYMENT_VERIFICATION',
                module='PAYMENTS',
                description=(
                    f"Acting officer #{verified_by_user_id} verified payment #{payment.payment_id} "
                    f"(Booking {booking.booking_ref}, amount=NGN {recorded_amount:,.2f}, "
                    f"status={payment_status_lower}->verified, receipt={receipt_num})."
                ),
                ip_address=ip_address
            )
            db.session.commit()

            # Dispatch payment-verified booking confirmation email strictly after commit
            try:
                confirmed_receipt = Receipt.query.filter_by(payment_id=payment.payment_id).first()
                EmailService.send_booking_confirmation_email(booking, receipt=confirmed_receipt)
            except Exception as email_err:
                current_app.logger.warning(
                    f"[EMAIL] Post-commit bank-transfer confirmation email error for payment #{payment_id}: "
                    f"{EmailService._sanitize_error(email_err)}"
                )

            return True, f"Payment verified successfully. Branded Receipt #{receipt_num} generated."
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"Error verifying payment #{payment_id}: {str(e)}")
            return False, "An internal error occurred while verifying this payment."

class InspectionService:
    def create_inspection(self, booking_id, inspector_id, data):
        from app.models import Inspection, Booking
        booking = Booking.query.get(booking_id)
        if not booking:
            return None, "Booking not found."

        damage_found = bool(data.get('damage_found', False))
        est_cost = float(data.get('estimated_repair_cost', 0.00))

        inspection = Inspection(
            booking_id=booking_id,
            inspector_id=inspector_id,
            property_condition=data.get('property_condition', 'excellent'),
            furniture_status=data.get('furniture_status', 'good'),
            electronics_status=data.get('electronics_status', 'good'),
            kitchen_status=data.get('kitchen_status', 'good'),
            bathroom_status=data.get('bathroom_status', 'good'),
            keys_status=data.get('keys_status', 'returned'),
            remotes_status=data.get('remotes_status', 'returned'),
            damage_found=damage_found,
            damage_description=data.get('damage_description', ''),
            estimated_repair_cost=est_cost,
            recommendation=data.get('recommendation', 'full_refund' if not damage_found else 'partial_refund'),
            approval_status='pending'
        )

        booking.inspection_status = 'INSPECTED_DAMAGES' if damage_found else 'INSPECTED_CLEAN'
        booking.refund_status = 'PENDING_INSPECTION_REVIEW'

        db.session.add(inspection)
        db.session.commit()
        return inspection, "Inspection report filed successfully."

class RefundService:
    def create_refund_request(self, booking_id, admin_user_id, refund_type, amount, reason, notes=""):
        from app.models import Refund, Booking
        booking = Booking.query.get(booking_id)
        if not booking:
            return None, "Booking not found."

        refund = Refund(
            booking_id=booking_id,
            approved_by=admin_user_id,
            refund_amount=amount,
            refund_reason=reason,
            refund_type=refund_type,
            refund_status='processed',
            processed_at=datetime.utcnow(),
            notes=notes
        )

        booking.refund_status = f"REFUND_{refund_type.upper()}"
        booking.caution_fee_status = 'Refund Processed'

        db.session.add(refund)
        db.session.commit()

        return refund, f"Manual {refund_type.capitalize()} Refund of ₦{amount:,.2f} recorded permanently."


class CommissionService:
    """
    Enterprise Commission Service managing referral entitlements, approvals, payouts, audit logging, and reporting.
    """

    @staticmethod
    def generate_commission_for_booking(booking_id, payment_reference, ip_address=None, user_agent=None):
        """
        Creates an enterprise Commission record for an eligible completed-stay booking.
        Enforces stay completion, verified payment, non-cancelled status, valid agent attribution,
        and idempotency.
        Formula: Commission = Accommodation Fee (excluding Caution Fee) * 7.00%
        """
        from app.models import Booking, Commission, CommissionAuditLog, Agent, AgentCommission
        from app.extensions import db

        booking = db.session.query(Booking).filter_by(booking_id=booking_id).with_for_update().first()
        if not booking:
            return None, "Booking record not found."

        if not booking.agent_id:
            return None, "Booking is not associated with any agent."

        agent = Agent.query.get(booking.agent_id)
        if not agent:
            return None, "Associated referring agent is invalid or not found."

        booking_status_upper = (booking.status or '').strip().upper()
        if booking_status_upper in ('CANCELLED', 'CANCELED'):
            return None, "Commission cannot be generated for a cancelled booking."

        has_completed_checkout = (
            booking_status_upper == 'CHECKED_OUT'
            or (booking_status_upper == 'COMPLETED' and booking.checked_out_at is not None)
        )
        if not has_completed_checkout:
            return None, "Commission can only be generated after the guest has completed checkout."

        payment_status_upper = (booking.payment_status or '').strip().upper()
        if payment_status_upper not in ('VERIFIED', 'PAID', 'SUCCESS'):
            return None, "Commission can only be generated for bookings with verified payment."

        effective_payment_ref = (
            (payment_reference or '').strip()
            or (booking.payment_reference or '').strip()
            or f"TXN-{booking.booking_ref}"
        )

        # Idempotency Check: prevent duplicate commissions for the same booking or payment reference
        existing = Commission.query.filter(
            (Commission.booking_id == booking.booking_id) |
            (Commission.payment_reference == effective_payment_ref)
        ).first()
        if existing:
            return existing, "Commission record already exists."

        if booking.commission_generated and booking.commission_id:
            existing_by_id = Commission.query.get(booking.commission_id)
            if existing_by_id:
                return existing_by_id, "Commission record already exists."

        # Original apartment fee before discount (caution fee excluded)
        orig_amount = float(booking.total_price or booking.final_amount or 0.0)
        disc_pct = float(booking.discount_percentage or 3.00)
        disc_amt = float(booking.discount_amount or 0.0)
        net_amt = float(booking.final_amount or orig_amount)
        comm_pct = 7.00
        comm_amount = round(orig_amount * 0.07, 2)

        comm_ref = f"COM-THA-{uuid.uuid4().hex[:8].upper()}"

        commission = Commission(
            commission_reference=comm_ref,
            booking_id=booking.booking_id,
            agent_id=booking.agent_id,
            referral_code=agent.agent_code,
            customer_id=booking.user_id,
            property_id=booking.apartment.property_id if booking.apartment else None,
            payment_reference=effective_payment_ref,
            payment_provider='PAYSTACK',
            booking_amount=orig_amount,
            discount_percentage=disc_pct,
            discount_amount=disc_amt,
            net_booking_amount=net_amt,
            commission_percentage=comm_pct,
            commission_amount=comm_amount,
            currency='NGN',
            commission_status='PENDING',
            payment_status='PENDING',
            commission_type='REFERRAL',
            generated_at=datetime.utcnow()
        )
        db.session.add(commission)
        db.session.flush()

        # Update Booking link
        booking.commission_generated = True
        booking.commission_id = commission.commission_id

        # Update Agent pending earnings
        agent.pending_commission = float(agent.pending_commission or 0) + comm_amount

        # Create Immutable Audit Log
        audit = CommissionAuditLog(
            commission_id=commission.commission_id,
            action='CREATED',
            old_status=None,
            new_status='PENDING',
            performed_by=None,
            ip_address=ip_address,
            device=user_agent,
            remarks='Enterprise referral commission generated upon completed stay checkout.'
        )
        db.session.add(audit)

        # Legacy AgentCommission backward compatibility
        legacy_comm = AgentCommission.query.filter_by(booking_id=booking.booking_id).first()
        if not legacy_comm:
            db.session.add(AgentCommission(
                agent_id=booking.agent_id,
                booking_id=booking.booking_id,
                booking_amount=orig_amount,
                commission_percentage=comm_pct,
                commission_rate=comm_pct,
                commission_amount=comm_amount,
                payment_status='verified',
                payment_verified=True,
                payout_status='pending',
                payment_reference=effective_payment_ref
            ))

        return commission, "Commission generated successfully."

    @staticmethod
    def update_commission_status(commission_id, new_status, performed_by_user_id=None, remarks=None, ip_address=None, device=None):
        """
        Updates commission status (PENDING -> APPROVED -> PROCESSING -> PAID / CANCELLED / REVERSED) and writes an immutable audit record.
        Enforces stay-completion, non-cancellation, and verified-payment guards for referral commissions before approval or manual mark-paid.
        """
        from app.models import Booking, Commission, CommissionAuditLog
        from app.extensions import db

        comm = Commission.query.get(commission_id)
        if not comm:
            return False, "Commission record not found."

        old_status = comm.commission_status
        new_status = new_status.upper().strip()

        if old_status == new_status:
            return True, f"Commission is already in status {new_status}."

        # Defensive eligibility guard for booking-linked referral commissions before approval or manual mark-paid
        if new_status in ('APPROVED', 'PAID') and (comm.booking_id is not None or (comm.commission_type or '').upper() == 'REFERRAL'):
            booking = comm.booking or (Booking.query.get(comm.booking_id) if comm.booking_id else None)
            if not booking:
                return False, f"Cannot mark commission as {new_status}: associated booking record not found."

            booking_status_upper = (booking.status or '').strip().upper()
            if booking_status_upper in ('CANCELLED', 'CANCELED'):
                return False, f"Cannot mark commission as {new_status}: associated booking is cancelled."

            has_completed_checkout = (
                booking_status_upper == 'CHECKED_OUT'
                or (booking_status_upper == 'COMPLETED' and booking.checked_out_at is not None)
            )
            if not has_completed_checkout:
                return False, f"Cannot mark commission as {new_status}: customer stay checkout is not completed."

            payment_status_upper = (booking.payment_status or '').strip().upper()
            if payment_status_upper not in ('VERIFIED', 'PAID', 'SUCCESS'):
                return False, f"Cannot mark commission as {new_status}: booking payment is not verified."

        comm.commission_status = new_status
        comm.updated_at = datetime.utcnow()

        if new_status == 'APPROVED':
            comm.approved_at = datetime.utcnow()
            comm.approved_by = performed_by_user_id
        elif new_status == 'PAID':
            comm.paid_at = datetime.utcnow()
            comm.payment_status = 'SUCCESS'
            if comm.agent:
                comm.agent.pending_commission = max(0.0, float(comm.agent.pending_commission or 0) - float(comm.commission_amount))
                comm.agent.total_earnings = float(comm.agent.total_earnings or 0) + float(comm.commission_amount)
        elif new_status in ['CANCELLED', 'REVERSED', 'FAILED']:
            comm.cancelled_at = datetime.utcnow()
            if old_status in ['PENDING', 'APPROVED'] and comm.agent:
                comm.agent.pending_commission = max(0.0, float(comm.agent.pending_commission or 0) - float(comm.commission_amount))

        audit = CommissionAuditLog(
            commission_id=comm.commission_id,
            action=f"STATUS_CHANGE_{new_status}",
            old_status=old_status,
            new_status=new_status,
            performed_by=performed_by_user_id,
            ip_address=ip_address,
            device=device,
            remarks=remarks or f"Commission status updated from {old_status} to {new_status}."
        )
        db.session.add(audit)
        db.session.commit()
        return True, f"Commission status successfully updated to {new_status}."

    @staticmethod
    def create_manual_commission(agent_id, amount, commission_type='BONUS', notes=None, performed_by_user_id=None):
        """
        Creates a manual bonus or adjustment commission for an agent.
        """
        from app.models import Commission, CommissionAuditLog, Agent
        from app.extensions import db

        agent = Agent.query.get(agent_id)
        if not agent:
            return None, "Agent not found."

        amount = round(float(amount), 2)
        comm_ref = f"COM-MAN-{uuid.uuid4().hex[:8].upper()}"

        comm = Commission(
            commission_reference=comm_ref,
            booking_id=None,
            agent_id=agent.agent_id,
            referral_code=agent.agent_code,
            customer_id=None,
            property_id=None,
            payment_reference=f"MANUAL-{uuid.uuid4().hex[:6].upper()}",
            payment_provider='MANUAL',
            booking_amount=0.00,
            discount_percentage=0.00,
            discount_amount=0.00,
            net_booking_amount=0.00,
            commission_percentage=0.00,
            commission_amount=amount,
            currency='NGN',
            commission_status='APPROVED',
            payment_status='PENDING',
            commission_type=commission_type.upper(),
            generated_at=datetime.utcnow(),
            approved_at=datetime.utcnow(),
            approved_by=performed_by_user_id,
            notes=notes
        )
        db.session.add(comm)
        db.session.flush()

        agent.pending_commission = float(agent.pending_commission or 0) + amount

        audit = CommissionAuditLog(
            commission_id=comm.commission_id,
            action=f"MANUAL_CREATION_{commission_type}",
            old_status=None,
            new_status='APPROVED',
            performed_by=performed_by_user_id,
            remarks=f"Manual {commission_type} of ₦{amount:,.2f} recorded. Notes: {notes or 'N/A'}"
        )
        db.session.add(audit)
        db.session.commit()
        return comm, f"Manual {commission_type} of ₦{amount:,.2f} successfully created."

    @staticmethod
    def get_commission_metrics(agent_id=None):
        """
        Returns aggregate financial metrics for Commissions.
        """
        from app.models import Commission

        query = Commission.query
        if agent_id:
            query = query.filter_by(agent_id=agent_id)

        all_comms = query.all()
        total_referrals = len(all_comms)
        successful_referrals = len([c for c in all_comms if c.commission_status in ['APPROVED', 'PAID']])
        pending_comms = len([c for c in all_comms if c.commission_status == 'PENDING'])
        approved_comms = len([c for c in all_comms if c.commission_status == 'APPROVED'])
        paid_comms = len([c for c in all_comms if c.commission_status == 'PAID'])
        cancelled_comms = len([c for c in all_comms if c.commission_status in ['CANCELLED', 'REVERSED', 'FAILED']])

        total_earned = sum(float(c.commission_amount) for c in all_comms if c.commission_status in ['APPROVED', 'PAID'])
        total_paid = sum(float(c.commission_amount) for c in all_comms if c.commission_status == 'PAID')
        outstanding_balance = sum(float(c.commission_amount) for c in all_comms if c.commission_status in ['PENDING', 'APPROVED'])

        avg_booking_val = (sum(float(c.booking_amount) for c in all_comms) / total_referrals) if total_referrals > 0 else 0.0
        highest_comm = max([float(c.commission_amount) for c in all_comms], default=0.0)

        return {
            "total_referrals": total_referrals,
            "successful_referrals": successful_referrals,
            "pending_count": pending_comms,
            "approved_count": approved_comms,
            "paid_count": paid_comms,
            "cancelled_count": cancelled_comms,
            "total_earned": total_earned,
            "total_paid": total_paid,
            "outstanding_balance": outstanding_balance,
            "avg_booking_value": avg_booking_val,
            "highest_commission": highest_comm
        }

class NotificationService:
    @staticmethod
    def create_notification(recipient_id=None, notification_type=None, portal=None, title=None, message=None,
                            priority="MEDIUM", requires_action=False, related_type=None, related_id=None, action_url=None):
        """
        Centralized Notification Helper to trigger notifications across all portals.
        Includes duplicate notification prevention and automatic SuperAdmin targeting.
        """
        from app.models import Notification, User, Role
        from app.extensions import db
        from datetime import datetime, timedelta

        if not portal or not notification_type or not title or not message:
            return None, "Portal, notification_type, title, and message are required."

        priority = priority.upper() if priority else "MEDIUM"
        if priority not in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
            priority = "MEDIUM"

        dedup_key = f"{portal}_{notification_type}_{related_type or ''}_{related_id or ''}"

        # Prevent duplicate active notifications within last 24 hours
        time_threshold = datetime.utcnow() - timedelta(hours=24)
        existing = Notification.query.filter(
            Notification.dedup_key == dedup_key,
            Notification.status.in_(["UNREAD", "READ", "ACTION_REQUIRED"]),
            Notification.created_at >= time_threshold
        ).first()

        if existing:
            return existing, "Duplicate notification prevented (already generated)."

        status_val = "ACTION_REQUIRED" if requires_action else "UNREAD"

        # If no recipient specified, target SuperAdmin users
        if not recipient_id:
            superadmin_role = Role.query.filter_by(role_name='SuperAdmin').first()
            superadmin_user = User.query.filter_by(role_id=superadmin_role.role_id).first() if superadmin_role else None
            recipient_id = superadmin_user.user_id if superadmin_user else None

        notification = Notification(
            recipient_id=recipient_id,
            notification_type=notification_type,
            portal=portal.upper(),
            title=title,
            message=message,
            priority=priority,
            status=status_val,
            is_read=False,
            requires_action=requires_action,
            related_id=related_id,
            related_type=related_type,
            action_url=action_url,
            dedup_key=dedup_key,
            created_at=datetime.utcnow()
        )

        db.session.add(notification)
        try:
            db.session.commit()
            return notification, "Notification created successfully."
        except Exception as e:
            db.session.rollback()
            return None, f"Failed to create notification: {str(e)}"

    @staticmethod
    def mark_as_read(notification_id, user_id=None):
        from app.models import Notification
        from app.extensions import db
        from datetime import datetime

        notification = Notification.query.get(notification_id)
        if not notification:
            return False, "Notification not found."

        notification.is_read = True
        if notification.status == "UNREAD":
            notification.status = "READ"
        notification.read_at = datetime.utcnow()
        db.session.commit()
        return True, "Notification marked as read."

    @staticmethod
    def mark_as_unread(notification_id, user_id=None):
        from app.models import Notification
        from app.extensions import db

        notification = Notification.query.get(notification_id)
        if not notification:
            return False, "Notification not found."

        notification.is_read = False
        if notification.status == "READ":
            notification.status = "UNREAD"
        notification.read_at = None
        db.session.commit()
        return True, "Notification marked as unread."

    @staticmethod
    def resolve_notification(notification_id, user_id=None):
        from app.models import Notification
        from app.extensions import db
        from datetime import datetime

        notification = Notification.query.get(notification_id)
        if not notification:
            return False, "Notification not found."

        notification.status = "RESOLVED"
        notification.requires_action = False
        notification.is_read = True
        notification.resolved_at = datetime.utcnow()
        db.session.commit()
        return True, "Notification resolved successfully."

class WhatsAppService:
    @staticmethod
    def send_superadmin_2fa_otp(recipient_phone, otp_code):
        import requests
        import os
        from datetime import datetime
        from flask import current_app
        from app.models import WhatsAppLog
        from app.extensions import db

        target_phone = (recipient_phone or os.environ.get('SUPERADMIN_2FA_PHONE', '+2348028331603')).strip()
        clean_recipient = target_phone.replace(' ', '').replace('-', '').replace('+', '')

        msg_text = (
            f"The Height AMRS Security Code: {otp_code}\n\n"
            "This code expires in 5 minutes and can only be used once.\n\n"
            "If you did not attempt to sign in to the Superadmin account, secure the account immediately."
        )

        api_url = current_app.config.get('WHATSAPP_API_URL') or os.environ.get('WHATSAPP_API_URL', 'https://graph.facebook.com/v18.0')
        access_token = current_app.config.get('WHATSAPP_ACCESS_TOKEN') or os.environ.get('WHATSAPP_ACCESS_TOKEN', '')
        phone_number_id = current_app.config.get('WHATSAPP_PHONE_NUMBER_ID') or os.environ.get('WHATSAPP_PHONE_NUMBER_ID', '')

        status = 'pending'
        err_msg = None

        if access_token and phone_number_id:
            try:
                endpoint = f"{api_url.rstrip('/')}/{phone_number_id}/messages"
                headers = {
                    "Authorization": f"Bearer {access_token}",
                    "Content-Type": "application/json"
                }
                payload = {
                    "messaging_product": "whatsapp",
                    "recipient_type": "individual",
                    "to": clean_recipient,
                    "type": "text",
                    "text": {"preview_url": False, "body": msg_text}
                }
                resp = requests.post(endpoint, json=payload, headers=headers, timeout=10)
                if resp.status_code in [200, 201]:
                    status = 'sent'
                    current_app.logger.info(f"[2FA_WHATSAPP] OTP dispatch successful to WhatsApp ending in {clean_recipient[-4:]}")
                else:
                    status = 'failed'
                    err_msg = f"HTTP {resp.status_code}: {resp.text[:100]}"
                    current_app.logger.warning(f"[2FA_WHATSAPP] Dispatch error: {err_msg}")
            except Exception as e:
                status = 'failed'
                err_msg = str(e)
                current_app.logger.error(f"[2FA_WHATSAPP] Connection Exception: {err_msg}")
        else:
            status = 'not_configured'
            err_msg = "WhatsApp API provider credentials not configured in environment variables."
            current_app.logger.info(f"[2FA_WHATSAPP] OTP generated (WhatsApp API credentials not configured). Destination: WhatsApp ending in {clean_recipient[-4:]}")

        # Log WhatsApp entry without plaintext OTP
        try:
            log_entry = WhatsAppLog(
                recipient=clean_recipient[-4:],
                message="Superadmin 2FA Verification Code",
                status=status,
                error_message=err_msg,
                sent_at=datetime.utcnow()
            )
            db.session.add(log_entry)
            db.session.commit()
        except Exception as log_err:
            db.session.rollback()
            current_app.logger.error(f"[2FA_WHATSAPP_LOG_ERROR] {str(log_err)}")

        return (status == 'sent'), err_msg or "OTP dispatch processed."


class Superadmin2FAService:
    """
    Stage-2 Super Admin Email OTP service.
    Dispatches 6-digit single-use OTPs via the existing Zoho Mail SMTP layer
    EXCLUSIVELY to the strictly approved `SUPERADMIN_2FA_EMAIL` mailbox.
    Never uses `User.email` and never falls back to another address or channel.
    """
    APPROVED_SUPERADMIN_2FA_EMAIL = 'wolajide@icloud.com'
    OTP_EXPIRY_MINUTES = 5
    MAX_ATTEMPTS_PER_OTP = 5
    RESEND_COOLDOWN_SECONDS = 60
    MAX_DISPATCHES_PER_ACCOUNT_15M = 5
    MAX_DISPATCHES_PER_IP_15M = 10
    MAX_FAILED_ATTEMPTS_15M = 10

    @staticmethod
    def mask_email(email):
        raw = (email or '').strip()
        if '@' not in raw:
            return '***'
        local, domain = raw.split('@', 1)
        local_masked = (local[0] + '***') if local else '***'
        if '.' in domain:
            d_head, d_tail = domain.rsplit('.', 1)
            domain_masked = ((d_head[0] + '***') if d_head else '***') + '.' + d_tail
        else:
            domain_masked = (domain[0] + '***') if domain else '***'
        return f"{local_masked}@{domain_masked}"

    @staticmethod
    def get_approved_recipient_email():
        """
        Validates that `SUPERADMIN_2FA_EMAIL` is explicitly configured and matches
        the exact approved Super Admin OTP mailbox (`wolajide@icloud.com`).
        Fails closed on missing, invalid, or mismatched values.
        """
        import hmac

        expected = Superadmin2FAService.APPROVED_SUPERADMIN_2FA_EMAIL.strip().lower()
        cfg_expected = (current_app.config.get('APPROVED_SUPERADMIN_2FA_EMAIL') or expected).strip().lower()
        configured = (current_app.config.get('SUPERADMIN_2FA_EMAIL') or '').strip().lower()

        if not configured or '@' not in configured:
            return None, "Super Admin 2FA email destination is not configured."
        if not hmac.compare_digest(cfg_expected, expected):
            return None, "Super Admin 2FA email policy configuration mismatch."
        if not hmac.compare_digest(configured, expected):
            return None, "Super Admin 2FA email destination is not authorised."
        return expected, "Authorised recipient verified."

    @staticmethod
    def _resolve_client_ip(client_ip=None):
        if client_ip:
            return str(client_ip).strip()[:45]
        try:
            return EmailOTPService.get_trusted_client_ip()
        except Exception:
            return '127.0.0.1'

    @staticmethod
    def check_rate_limits(user_id, client_ip=None):
        """
        Server-side database-backed rate limits for Super Admin Email OTP:
        1. 60-second resend cooldown per account.
        2. Max 5 OTP dispatches per account within 15 minutes.
        3. Max 10 OTP dispatches per client IP within 15 minutes.
        4. Max 10 cumulative failed verification attempts per account within 15 minutes.
        Fails closed on database errors.
        """
        from datetime import datetime, timedelta
        from app.models import SuperadminOTP
        from app.extensions import db

        try:
            now = datetime.utcnow()
            window_start = now - timedelta(minutes=15)

            last_otp = SuperadminOTP.query.filter_by(user_id=user_id).order_by(SuperadminOTP.created_at.desc()).first()
            if last_otp:
                elapsed = (now - last_otp.created_at).total_seconds()
                if elapsed < Superadmin2FAService.RESEND_COOLDOWN_SECONDS:
                    cooldown_rem = max(1, int(Superadmin2FAService.RESEND_COOLDOWN_SECONDS - elapsed))
                    return False, 'cooldown', f"Please wait {cooldown_rem} seconds before requesting a new verification code."

            user_gen_count = SuperadminOTP.query.filter(
                SuperadminOTP.user_id == user_id,
                SuperadminOTP.created_at >= window_start
            ).count()
            if user_gen_count >= Superadmin2FAService.MAX_DISPATCHES_PER_ACCOUNT_15M:
                return False, 'account_rate_limit', "Too many verification code requests for this account. Please wait 15 minutes before trying again."

            is_testing_env = bool(current_app.config.get('TESTING', False))
            if client_ip and not (is_testing_env and client_ip == '127.0.0.1'):
                ip_gen_count = SuperadminOTP.query.filter(
                    SuperadminOTP.ip_address == client_ip,
                    SuperadminOTP.created_at >= window_start
                ).count()
                if ip_gen_count >= Superadmin2FAService.MAX_DISPATCHES_PER_IP_15M:
                    return False, 'ip_rate_limit', "Too many verification code requests from your network. Please try again later."

            total_failed_attempts = db.session.query(
                db.func.coalesce(db.func.sum(SuperadminOTP.attempts), 0)
            ).filter(
                SuperadminOTP.user_id == user_id,
                SuperadminOTP.created_at >= window_start
            ).scalar()
            if int(total_failed_attempts or 0) >= Superadmin2FAService.MAX_FAILED_ATTEMPTS_15M:
                return False, 'attempt_lockout', "Account temporarily locked due to excessive failed verification attempts. Please try again in 15 minutes."

            return True, 'ok', "Rate limits satisfied."
        except Exception as rate_err:
            current_app.logger.error(f"[SUPERADMIN_MFA] Rate-limit check failed closed: {type(rate_err).__name__}")
            return False, 'error', "Unable to verify security rate limits. Please try again later."

    @staticmethod
    def generate_otp(user_id, client_ip=None, session_nonce=None, purpose='login'):
        import secrets
        from datetime import datetime, timedelta
        from werkzeug.security import generate_password_hash
        from flask import current_app, render_template, has_request_context, session as flask_session
        from app.models import SuperadminOTP, User
        from app.extensions import db

        resolved_ip = Superadmin2FAService._resolve_client_ip(client_ip)
        if session_nonce is None and has_request_context():
            session_nonce = flask_session.get('2fa_pending_nonce')
        resolved_nonce = (str(session_nonce).strip()[:64] if session_nonce else secrets.token_urlsafe(32)[:64])

        # Enforce strict approved-recipient policy BEFORE generating any OTP
        approved_email, email_cfg_msg = Superadmin2FAService.get_approved_recipient_email()
        if not approved_email:
            AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_EMAIL_OTP_FAILED',
                activity_type='SECURITY_MFA_DISPATCH_FAILED',
                module='SECURITY',
                description=f"Blocked SuperAdmin Email OTP ({purpose}) for user #{user_id}: {email_cfg_msg}",
                ip_address=resolved_ip,
            )
            return None, False, "Super Admin verification email service is not properly configured."

        try:
            user = db.session.query(User).filter_by(user_id=user_id).with_for_update().one_or_none()
            user_role = getattr(user, 'role', None) if user else None
            if (
                not user
                or not getattr(user, 'is_superadmin', False)
                or user_role is None
                or getattr(user_role, 'hierarchy_level', 0) != 4
                or (getattr(user, 'status', None) or '').strip().lower() != 'active'
            ):
                db.session.rollback()
                return None, False, "Super Admin account is not eligible for MFA dispatch."

            ok, reason_code, limit_msg = Superadmin2FAService.check_rate_limits(user_id, resolved_ip)
            if not ok:
                db.session.rollback()
                audit_action = 'SUPERADMIN_MFA_LOCKED' if reason_code == 'attempt_lockout' else 'SUPERADMIN_MFA_RATE_LIMITED'
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action=audit_action,
                    activity_type='SECURITY_MFA_RATE_LIMIT',
                    module='SECURITY',
                    description=f"Blocked SuperAdmin Email OTP ({purpose}) for user #{user_id}: reason={reason_code}.",
                    ip_address=resolved_ip,
                )
                return None, False, limit_msg

            # Atomically invalidate any active unused OTP for this user
            SuperadminOTP.query.filter_by(user_id=user_id, used=False).update({'used': True})
            db.session.flush()

            digits = '0123456789'
            otp_code = ''.join(secrets.choice(digits) for _ in range(6))
            otp_hash = generate_password_hash(otp_code, method='scrypt')
            now_utc = datetime.utcnow()
            expires_at = now_utc + timedelta(minutes=Superadmin2FAService.OTP_EXPIRY_MINUTES)

            otp_record = SuperadminOTP(
                user_id=user_id,
                session_nonce=resolved_nonce,
                otp_hash=otp_hash,
                ip_address=resolved_ip,
                expires_at=expires_at,
                attempts=0,
                used=False,
                created_at=now_utc
            )
            db.session.add(otp_record)
            db.session.commit()
        except Exception as db_err:
            db.session.rollback()
            current_app.logger.error(f"[SUPERADMIN_MFA] Database error generating Email OTP for user_id={user_id}: {type(db_err).__name__}")
            return None, False, "An internal error occurred while generating the verification code."

        # Dispatch strictly to the approved mailbox via existing Zoho Mail SMTP (never User.email)
        masked_dest = Superadmin2FAService.mask_email(approved_email)
        subject = 'Super Admin Verification Code — The Height Apartments'
        try:
            html_body = render_template(
                'emails/superadmin_login_otp.html',
                user=user,
                otp_code=otp_code,
                expiry_minutes=Superadmin2FAService.OTP_EXPIRY_MINUTES,
                purpose=purpose,
            )
            text_body = (
                f"Super Admin Security Verification\n\n"
                f"A Super Admin authentication request ({purpose}) was initiated for account {user.full_name}.\n"
                f"Your six-digit verification code is: {otp_code}\n\n"
                f"This code expires in {Superadmin2FAService.OTP_EXPIRY_MINUTES} minutes and can only be used once.\n"
                f"Never share this code with anyone.\n\n"
                f"The Height Apartments Security"
            )
            sent_ok, mail_msg = EmailService.send_email(
                recipient=approved_email,
                subject=subject,
                text_body=text_body,
                html_body=html_body,
                redact_log_body=True,
            )
            if sent_ok:
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='SUPERADMIN_EMAIL_OTP_SENT',
                    activity_type='SECURITY_MFA_OTP_DISPATCH',
                    module='SECURITY',
                    description=(
                        f"Dispatched SuperAdmin Email OTP ({purpose}) for user #{user_id} "
                        f"to authorised mailbox ({masked_dest})."
                    ),
                    ip_address=resolved_ip,
                )
                current_app.logger.info(
                    f"[SUPERADMIN_MFA] Email OTP dispatched for user_id={user_id} to authorised mailbox ({masked_dest})."
                )
                return otp_record, True, "Verification code sent to the authorised Super Admin mailbox."

            safe_err = EmailService._sanitize_error(mail_msg)
            current_app.logger.error(f"[SUPERADMIN_MFA] Email OTP dispatch failed for user_id={user_id}: {safe_err}")
        except Exception as mail_exc:
            safe_err = EmailService._sanitize_error(mail_exc)
            current_app.logger.error(f"[SUPERADMIN_MFA] Email OTP dispatch exception for user_id={user_id}: {safe_err}")

        # Immediately invalidate the generated OTP on delivery failure (fail closed)
        try:
            otp_record.used = True
            db.session.commit()
        except Exception:
            db.session.rollback()

        AuditService.record_durable_audit_event(
            user_id=user_id,
            action='SUPERADMIN_EMAIL_OTP_FAILED',
            activity_type='SECURITY_MFA_DISPATCH_FAILED',
            module='SECURITY',
            description=(
                f"Failed to deliver SuperAdmin Email OTP ({purpose}) for user #{user_id}; "
                f"OTP invalidated (fail-closed)."
            ),
            ip_address=resolved_ip,
        )
        return None, False, "Unable to deliver the Super Admin verification code. Please try again later."

    @staticmethod
    def verify_otp(user_id, input_otp, session_nonce=None, client_ip=None):
        import hmac
        from datetime import datetime, timedelta
        from werkzeug.security import check_password_hash
        from flask import current_app
        from app.models import SuperadminOTP
        from app.extensions import db

        resolved_ip = Superadmin2FAService._resolve_client_ip(client_ip)
        clean_code = str(input_otp or '').strip()

        if not clean_code or len(clean_code) != 6 or not clean_code.isdigit():
            AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_EMAIL_OTP_FAILED',
                activity_type='SECURITY_MFA_VERIFY_FAILED',
                module='SECURITY',
                description=f"SuperAdmin Email OTP verification failed for user #{user_id}: invalid code format.",
                ip_address=resolved_ip,
            )
            return False, "Invalid verification code format. Enter a 6-digit code."

        now = datetime.utcnow()
        window_start = now - timedelta(minutes=15)

        total_failed_attempts = db.session.query(
            db.func.coalesce(db.func.sum(SuperadminOTP.attempts), 0)
        ).filter(
            SuperadminOTP.user_id == user_id,
            SuperadminOTP.created_at >= window_start
        ).scalar()
        if int(total_failed_attempts or 0) >= Superadmin2FAService.MAX_FAILED_ATTEMPTS_15M:
            AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_MFA_LOCKED',
                activity_type='SECURITY_MFA_LOCKOUT',
                module='SECURITY',
                description=f"Blocked SuperAdmin Email OTP verification for user #{user_id}: cumulative 15-minute lockout active.",
                ip_address=resolved_ip,
            )
            return False, "Account temporarily locked due to excessive failed attempts. Please try again in 15 minutes."

        otp_record = (
            SuperadminOTP.query.filter_by(user_id=user_id, used=False)
            .order_by(SuperadminOTP.created_at.desc())
            .with_for_update()
            .first()
        )

        if not otp_record:
            AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_EMAIL_OTP_FAILED',
                activity_type='SECURITY_MFA_VERIFY_FAILED',
                module='SECURITY',
                description=f"SuperAdmin Email OTP verification failed for user #{user_id}: no active code.",
                ip_address=resolved_ip,
            )
            return False, "No active verification code found. Please request a new code."

        # Strict session-nonce binding check whenever nonce is present on record or caller
        if otp_record.session_nonce or session_nonce:
            rec_nonce = str(otp_record.session_nonce or '')
            req_nonce = str(session_nonce or '')
            if not rec_nonce or not req_nonce or not hmac.compare_digest(rec_nonce, req_nonce):
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='SUPERADMIN_EMAIL_OTP_FAILED',
                    activity_type='SECURITY_MFA_NONCE_MISMATCH',
                    module='SECURITY',
                    description=f"SuperAdmin Email OTP verification rejected for user #{user_id}: session nonce mismatch.",
                    ip_address=resolved_ip,
                )
                return False, "Authentication session mismatch. Please log in again."

        if now > otp_record.expires_at:
            otp_record.used = True
            db.session.commit()
            AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_EMAIL_OTP_FAILED',
                activity_type='SECURITY_MFA_VERIFY_FAILED',
                module='SECURITY',
                description=f"SuperAdmin Email OTP verification failed for user #{user_id}: expired code.",
                ip_address=resolved_ip,
            )
            return False, "Verification code has expired. Please request a new code."

        if otp_record.attempts >= Superadmin2FAService.MAX_ATTEMPTS_PER_OTP:
            otp_record.used = True
            db.session.commit()
            AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_EMAIL_OTP_FAILED',
                activity_type='SECURITY_MFA_VERIFY_FAILED',
                module='SECURITY',
                description=f"SuperAdmin Email OTP verification failed for user #{user_id}: max attempts exceeded.",
                ip_address=resolved_ip,
            )
            return False, "Maximum verification attempts exceeded. Code invalidated. Please request a new code."

        otp_record.attempts += 1

        if check_password_hash(otp_record.otp_hash, clean_code):
            otp_record.used = True
            otp_record.used_at = now
            db.session.commit()
            AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_EMAIL_OTP_OK',
                activity_type='SECURITY_MFA_OTP_VERIFIED',
                module='SECURITY',
                description=f"SuperAdmin Email OTP verified for user #{user_id} (stage 2 complete).",
                ip_address=resolved_ip,
            )
            current_app.logger.info(f"[SUPERADMIN_MFA] Email OTP verified for user_id={user_id}.")
            return True, "Email verification successful. Continue to Google Authenticator."
        else:
            if otp_record.attempts >= Superadmin2FAService.MAX_ATTEMPTS_PER_OTP:
                otp_record.used = True
            db.session.commit()
            AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_EMAIL_OTP_FAILED',
                activity_type='SECURITY_MFA_VERIFY_FAILED',
                module='SECURITY',
                description=(
                    f"SuperAdmin Email OTP verification failed for user #{user_id}: "
                    f"incorrect code (attempt #{otp_record.attempts})."
                ),
                ip_address=resolved_ip,
            )
            if otp_record.attempts >= Superadmin2FAService.MAX_ATTEMPTS_PER_OTP:
                return False, "Maximum verification attempts exceeded. Code invalidated. Please request a new code."
            return False, "Invalid verification code."


class SuperadminTOTPService:
    """
    Stage-3 Super Admin Google Authenticator (RFC 6238 TOTP) and single-use
    recovery-code service with Fernet encryption at rest, counter-based replay
    prevention, server-bound MFA challenges, and database-enforced lockout.
    """
    TOTP_DIGITS = 6
    TOTP_INTERVAL = 30
    SECRET_BASE32_LENGTH = 32  # 32 Base32 characters = 160 bits of entropy
    ENROLMENT_TTL_SECONDS = 600
    CHALLENGE_TTL_SECONDS = 600
    MAX_FAILED_ATTEMPTS = 5
    LOCKOUT_MINUTES = 15
    RECOVERY_CODE_COUNT = 8
    RECOVERY_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'

    @staticmethod
    def _get_fernet():
        from cryptography.fernet import Fernet

        raw_key = (current_app.config.get('SUPERADMIN_TOTP_ENCRYPTION_KEY') or '').strip()
        if not raw_key:
            raise ValueError("SUPERADMIN_TOTP_ENCRYPTION_KEY is not configured.")
        try:
            return Fernet(raw_key.encode('utf-8'))
        except Exception as exc:
            raise ValueError("SUPERADMIN_TOTP_ENCRYPTION_KEY is malformed.") from exc

    @staticmethod
    def encrypt_secret(secret):
        if not secret or not str(secret).strip():
            raise ValueError("Cannot encrypt empty TOTP secret.")
        fernet = SuperadminTOTPService._get_fernet()
        return fernet.encrypt(str(secret).strip().encode('utf-8')).decode('utf-8')

    @staticmethod
    def decrypt_secret(encrypted_token):
        if not encrypted_token or not str(encrypted_token).strip():
            raise ValueError("Encrypted TOTP secret is missing.")
        fernet = SuperadminTOTPService._get_fernet()
        try:
            return fernet.decrypt(str(encrypted_token).strip().encode('utf-8')).decode('utf-8')
        except Exception as exc:
            raise ValueError("Failed to decrypt TOTP secret.") from exc

    @staticmethod
    def _valid_window():
        try:
            raw_win = current_app.config.get('SUPERADMIN_TOTP_VALID_WINDOW', 1)
            win = int(str(raw_win).strip()) if raw_win is not None and str(raw_win).strip() != '' else 1
        except (TypeError, ValueError):
            win = 1
        return max(0, min(win, 1))

    @staticmethod
    def _hash_challenge(purpose, raw_challenge):
        payload = f"{str(purpose).strip()}:{str(raw_challenge).strip()}".encode('utf-8')
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def _validate_challenge_on_locked_cred(cred, raw_challenge, purpose, now_utc):
        """
        Atomically validates a server-bound MFA challenge on an already
        row-locked `SuperadminTOTPCredential` inside the active DB transaction.
        """
        import hmac

        if not cred or not raw_challenge:
            return False
        if not cred.mfa_challenge_hash or not cred.mfa_challenge_expires_at:
            return False
        if now_utc > cred.mfa_challenge_expires_at:
            return False
        expected_hash = SuperadminTOTPService._hash_challenge(purpose, raw_challenge)
        return hmac.compare_digest(cred.mfa_challenge_hash, expected_hash)

    @staticmethod
    def _get_or_create_credential_locked(user_id):
        from app.models import SuperadminTOTPCredential
        from app.extensions import db

        cred = (
            db.session.query(SuperadminTOTPCredential)
            .filter_by(user_id=user_id)
            .with_for_update()
            .one_or_none()
        )
        if cred is None:
            now_utc = datetime.utcnow()
            cred = SuperadminTOTPCredential(
                user_id=user_id,
                is_enrolled=False,
                failed_attempts=0,
                created_at=now_utc,
                updated_at=now_utc,
            )
            db.session.add(cred)
            db.session.flush()
        return cred

    @staticmethod
    def is_enrolled(user_id):
        from app.models import SuperadminTOTPCredential

        cred = SuperadminTOTPCredential.query.filter_by(user_id=user_id).first()
        return bool(cred and cred.is_enrolled is True and (cred.encrypted_secret or '').strip())

    @staticmethod
    def get_credential_summary(user_id):
        from app.models import SuperadminTOTPCredential, SuperadminRecoveryCode

        cred = SuperadminTOTPCredential.query.filter_by(user_id=user_id).first()
        remaining = SuperadminRecoveryCode.query.filter_by(user_id=user_id, used=False).count()
        now_utc = datetime.utcnow()
        is_locked = bool(cred and cred.locked_until and cred.locked_until > now_utc)
        return {
            'is_enrolled': bool(cred and cred.is_enrolled is True and (cred.encrypted_secret or '').strip()),
            'enrolled_at': cred.enrolled_at if cred else None,
            'remaining_recovery_codes': remaining,
            'is_locked': is_locked,
            'locked_until': cred.locked_until if is_locked else None,
        }

    @staticmethod
    def issue_mfa_challenge(user_id, purpose='login'):
        """
        Issues a server-bound MFA challenge nonce persisted as a SHA-256 hash
        with a 10-minute expiration window on `SuperadminTOTPCredential`.
        """
        import secrets
        from datetime import datetime, timedelta
        from app.extensions import db

        raw_challenge = secrets.token_urlsafe(32)
        now_utc = datetime.utcnow()
        try:
            cred = SuperadminTOTPService._get_or_create_credential_locked(user_id)
            cred.mfa_challenge_hash = SuperadminTOTPService._hash_challenge(purpose, raw_challenge)
            cred.mfa_challenge_expires_at = now_utc + timedelta(seconds=SuperadminTOTPService.CHALLENGE_TTL_SECONDS)
            cred.updated_at = now_utc
            db.session.commit()
            return raw_challenge
        except Exception as err:
            db.session.rollback()
            current_app.logger.error(f"[SUPERADMIN_TOTP] Failed to issue MFA challenge for user_id={user_id}: {type(err).__name__}")
            return None

    @staticmethod
    def validate_mfa_challenge(user_id, raw_challenge, purpose='login'):
        import hmac
        from datetime import datetime
        from app.models import SuperadminTOTPCredential

        if not user_id or not raw_challenge:
            return False
        cred = SuperadminTOTPCredential.query.filter_by(user_id=user_id).first()
        if not cred or not cred.mfa_challenge_hash or not cred.mfa_challenge_expires_at:
            return False
        if datetime.utcnow() > cred.mfa_challenge_expires_at:
            return False
        expected_hash = SuperadminTOTPService._hash_challenge(purpose, raw_challenge)
        return hmac.compare_digest(cred.mfa_challenge_hash, expected_hash)

    @staticmethod
    def consume_mfa_challenge(user_id):
        from app.models import SuperadminTOTPCredential
        from app.extensions import db

        try:
            cred = (
                db.session.query(SuperadminTOTPCredential)
                .filter_by(user_id=user_id)
                .with_for_update()
                .one_or_none()
            )
            if cred:
                cred.mfa_challenge_hash = None
                cred.mfa_challenge_expires_at = None
                cred.updated_at = datetime.utcnow()
                db.session.commit()
        except Exception:
            db.session.rollback()

    @staticmethod
    def _render_qr_data_uri(provisioning_uri):
        import base64
        import io
        import qrcode

        qr = qrcode.QRCode(
            version=None,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=8,
            border=3,
        )
        qr.add_data(provisioning_uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color='black', back_color='white')
        buf = io.BytesIO()
        img.save(buf, format='PNG')
        b64 = base64.b64encode(buf.getvalue()).decode('ascii')
        return f"data:image/png;base64,{b64}"

    @staticmethod
    def _verify_totp_code_with_counter(secret, code, valid_window=1, for_time=None):
        import hmac
        import time
        import pyotp

        clean_code = str(code or '').strip()
        if not clean_code or len(clean_code) != SuperadminTOTPService.TOTP_DIGITS or not clean_code.isdigit():
            return False, None

        now_ts = int(for_time if for_time is not None else time.time())
        base_counter = now_ts // SuperadminTOTPService.TOTP_INTERVAL
        totp = pyotp.TOTP(
            secret,
            digits=SuperadminTOTPService.TOTP_DIGITS,
            interval=SuperadminTOTPService.TOTP_INTERVAL,
        )
        for offset in range(-valid_window, valid_window + 1):
            candidate_counter = base_counter + offset
            if candidate_counter < 0:
                continue
            expected = totp.generate_otp(candidate_counter)
            if hmac.compare_digest(str(expected), clean_code):
                return True, candidate_counter
        return False, None

    @staticmethod
    def _normalize_recovery_code(raw_code):
        import re
        return re.sub(r'[^A-Za-z0-9]', '', str(raw_code or '')).upper()

    @staticmethod
    def _issue_recovery_codes_in_txn(user_id):
        """
        Atomically invalidates prior unused recovery codes and generates exactly
        8 high-entropy single-use codes stored solely as salted scrypt hashes.
        Caller must hold the DB transaction / row lock and commit.
        """
        import secrets
        from werkzeug.security import generate_password_hash
        from app.models import SuperadminRecoveryCode
        from app.extensions import db

        now_utc = datetime.utcnow()
        SuperadminRecoveryCode.query.filter_by(user_id=user_id, used=False).update(
            {'used': True, 'used_at': now_utc},
            synchronize_session=False,
        )
        db.session.flush()

        alphabet = SuperadminTOTPService.RECOVERY_CODE_ALPHABET
        plaintext_codes = []
        for _ in range(SuperadminTOTPService.RECOVERY_CODE_COUNT):
            raw = ''.join(secrets.choice(alphabet) for _ in range(12))
            formatted = f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"
            plaintext_codes.append(formatted)
            db.session.add(SuperadminRecoveryCode(
                user_id=user_id,
                code_hash=generate_password_hash(raw, method='scrypt'),
                used=False,
                used_at=None,
                created_at=now_utc,
            ))
        return plaintext_codes

    @staticmethod
    def start_enrolment(user_id, account_label, ip_address=None, force_new=False):
        """
        Generates or reuses an unexpired Fernet-encrypted pending TOTP secret
        (160-bit Base32), builds an otpauth:// provisioning URI, and renders an
        in-memory PNG QR data URI. Never writes secrets to static files or logs.
        """
        import pyotp
        from datetime import datetime, timedelta
        from app.extensions import db

        resolved_ip = Superadmin2FAService._resolve_client_ip(ip_address)
        try:
            # Verify encryption configuration before touching credential state (fail closed)
            SuperadminTOTPService._get_fernet()
        except ValueError as cfg_err:
            AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_TOTP_ENROL_FAILED',
                activity_type='SECURITY_MFA_CONFIG_ERROR',
                module='SECURITY',
                description=f"Blocked SuperAdmin TOTP enrolment for user #{user_id}: encryption key unavailable.",
                ip_address=resolved_ip,
            )
            return False, None, "Authenticator security service is not properly configured."

        try:
            cred = SuperadminTOTPService._get_or_create_credential_locked(user_id)
            if cred.is_enrolled and not force_new:
                db.session.rollback()
                return False, None, "Google Authenticator is already enrolled for this account."

            now_utc = datetime.utcnow()
            reused_secret = None
            if (
                not force_new
                and cred.pending_encrypted_secret
                and cred.pending_secret_created_at
                and (now_utc - cred.pending_secret_created_at) <= timedelta(seconds=SuperadminTOTPService.ENROLMENT_TTL_SECONDS)
            ):
                try:
                    reused_secret = SuperadminTOTPService.decrypt_secret(cred.pending_encrypted_secret)
                except ValueError:
                    reused_secret = None

            if reused_secret:
                secret = reused_secret
            else:
                secret = pyotp.random_base32(length=SuperadminTOTPService.SECRET_BASE32_LENGTH)
                cred.pending_encrypted_secret = SuperadminTOTPService.encrypt_secret(secret)
                cred.pending_secret_created_at = now_utc
                cred.updated_at = now_utc

            db.session.commit()

            issuer = (current_app.config.get('SUPERADMIN_TOTP_ISSUER') or 'The Height Apartments').strip() or 'The Height Apartments'
            totp = pyotp.TOTP(
                secret,
                digits=SuperadminTOTPService.TOTP_DIGITS,
                interval=SuperadminTOTPService.TOTP_INTERVAL,
            )
            provisioning_uri = totp.provisioning_uri(name=str(account_label or f'superadmin-{user_id}'), issuer_name=issuer)
            qr_data_uri = SuperadminTOTPService._render_qr_data_uri(provisioning_uri)

            AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_TOTP_ENROL_START',
                activity_type='SECURITY_MFA_TOTP_ENROLMENT',
                module='SECURITY',
                description=(
                    f"Initiated SuperAdmin Google Authenticator {'replacement ' if force_new else ''}enrolment "
                    f"for user #{user_id} (before_enrolled={bool(cred.is_enrolled)})."
                ),
                ip_address=resolved_ip,
            )
            return True, {
                'manual_key': secret,
                'qr_data_uri': qr_data_uri,
                'issuer': issuer,
                'account_name': str(account_label or ''),
            }, "Authenticator setup ready."
        except Exception as err:
            db.session.rollback()
            current_app.logger.error(f"[SUPERADMIN_TOTP] Enrolment start failed for user_id={user_id}: {type(err).__name__}")
            return False, None, "Unable to initialize Google Authenticator enrolment."

    @staticmethod
    def confirm_enrolment(
        user_id,
        totp_code,
        ip_address=None,
        is_replacement=False,
        for_time=None,
        raw_challenge=None,
        challenge_purpose=None,
        require_challenge=False,
    ):
        """
        Confirms a pending Google Authenticator enrolment by verifying the first
        6-digit TOTP code against the encrypted pending secret. When a challenge
        is supplied or required, revalidates and consumes `mfa_challenge_hash`
        atomically inside the row lock before activating TOTP.
        """
        from datetime import datetime, timedelta
        from app.models import SuperadminTOTPCredential
        from app.extensions import db

        resolved_ip = Superadmin2FAService._resolve_client_ip(ip_address)
        effective_purpose = challenge_purpose or ('replace' if is_replacement else 'login')
        try:
            cred = (
                db.session.query(SuperadminTOTPCredential)
                .filter_by(user_id=user_id)
                .with_for_update()
                .one_or_none()
            )
            if not cred:
                return False, "No pending authenticator enrolment found. Please restart setup.", None

            now_utc = datetime.utcnow()
            if require_challenge or raw_challenge is not None:
                if not SuperadminTOTPService._validate_challenge_on_locked_cred(cred, raw_challenge, effective_purpose, now_utc):
                    db.session.rollback()
                    AuditService.record_durable_audit_event(
                        user_id=user_id,
                        action='SUPERADMIN_2FA_DENIED',
                        activity_type='SECURITY_MFA_CHALLENGE_INVALID',
                        module='SECURITY',
                        description=(
                            f"Rejected atomic TOTP enrolment confirmation ({effective_purpose}) for user #{user_id}: "
                            f"invalid, expired, or already-consumed MFA challenge."
                        ),
                        ip_address=resolved_ip,
                    )
                    return False, "Authentication challenge expired or invalid. Please restart authentication.", None

            if cred.locked_until and cred.locked_until > now_utc:
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='SUPERADMIN_MFA_LOCKED',
                    activity_type='SECURITY_MFA_LOCKOUT',
                    module='SECURITY',
                    description=f"Blocked SuperAdmin TOTP enrolment confirmation for user #{user_id}: lockout active.",
                    ip_address=resolved_ip,
                )
                return False, "Authenticator verification is temporarily locked due to repeated failed attempts. Try again in 15 minutes.", None

            if not cred.pending_encrypted_secret or not cred.pending_secret_created_at:
                return False, "No pending authenticator enrolment found. Please restart setup.", None

            if (now_utc - cred.pending_secret_created_at) > timedelta(seconds=SuperadminTOTPService.ENROLMENT_TTL_SECONDS):
                cred.pending_encrypted_secret = None
                cred.pending_secret_created_at = None
                cred.updated_at = now_utc
                db.session.commit()
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='SUPERADMIN_TOTP_ENROL_EXPIRED',
                    activity_type='SECURITY_MFA_TOTP_ENROLMENT',
                    module='SECURITY',
                    description=f"Expired pending SuperAdmin TOTP enrolment for user #{user_id} (>10 minutes).",
                    ip_address=resolved_ip,
                )
                return False, "Pending authenticator enrolment expired after 10 minutes. Please scan a fresh QR code.", None

            try:
                pending_secret = SuperadminTOTPService.decrypt_secret(cred.pending_encrypted_secret)
            except ValueError:
                db.session.rollback()
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='SUPERADMIN_TOTP_ENROL_FAILED',
                    activity_type='SECURITY_MFA_CRYPTO_ERROR',
                    module='SECURITY',
                    description=f"Failed to decrypt pending TOTP secret during confirmation for user #{user_id}.",
                    ip_address=resolved_ip,
                )
                return False, "Authenticator security service error. Unable to confirm enrolment.", None

            valid, matched_counter = SuperadminTOTPService._verify_totp_code_with_counter(
                pending_secret,
                totp_code,
                valid_window=SuperadminTOTPService._valid_window(),
                for_time=for_time,
            )

            if not valid:
                cred.failed_attempts = int(cred.failed_attempts or 0) + 1
                locked_now = False
                if cred.failed_attempts >= SuperadminTOTPService.MAX_FAILED_ATTEMPTS:
                    cred.locked_until = now_utc + timedelta(minutes=SuperadminTOTPService.LOCKOUT_MINUTES)
                    locked_now = True
                cred.updated_at = now_utc
                db.session.commit()

                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='SUPERADMIN_MFA_LOCKED' if locked_now else 'SUPERADMIN_TOTP_FAILED',
                    activity_type='SECURITY_MFA_TOTP_ENROLMENT',
                    module='SECURITY',
                    description=(
                        f"Failed SuperAdmin TOTP enrolment confirmation for user #{user_id} "
                        f"(attempt #{cred.failed_attempts}; locked={locked_now})."
                    ),
                    ip_address=resolved_ip,
                )
                if locked_now:
                    return False, "Too many failed verification attempts. Authenticator verification locked for 15 minutes.", None
                return False, "Invalid 6-digit authenticator code. Please check your Google Authenticator app and try again.", None

            prev_enrolled_at = cred.enrolled_at.isoformat() if cred.enrolled_at else 'none'
            was_enrolled = bool(cred.is_enrolled)
            cred.encrypted_secret = cred.pending_encrypted_secret
            cred.pending_encrypted_secret = None
            cred.pending_secret_created_at = None
            cred.is_enrolled = True
            cred.enrolled_at = now_utc
            cred.last_accepted_counter = matched_counter
            cred.failed_attempts = 0
            cred.locked_until = None
            cred.mfa_challenge_hash = None
            cred.mfa_challenge_expires_at = None
            cred.updated_at = now_utc

            recovery_codes = SuperadminTOTPService._issue_recovery_codes_in_txn(user_id)
            db.session.commit()

            action_name = 'SUPERADMIN_TOTP_REPLACED' if (is_replacement or was_enrolled) else 'SUPERADMIN_TOTP_ENROL_OK'
            desc = (
                f"Confirmed SuperAdmin Google Authenticator {'replacement' if (is_replacement or was_enrolled) else 'enrolment'} "
                f"for user #{user_id} (before_enrolled={was_enrolled}, prev_enrolled_at={prev_enrolled_at}, "
                f"after_enrolled=True, recovery_codes_issued={len(recovery_codes)})."
            )
            audit_ok = AuditService.record_durable_audit_event(
                user_id=user_id,
                action=action_name,
                activity_type='SECURITY_MFA_LIFECYCLE',
                module='SECURITY',
                description=desc,
                ip_address=resolved_ip,
            )
            sa_log_ok = AuditService.record_superadmin_action_log(
                superadmin_id=user_id,
                target_admin_id=user_id,
                action_type=action_name,
                reason=desc,
                ip_address=resolved_ip,
            )
            if not audit_ok or not sa_log_ok:
                current_app.logger.critical(
                    f"[AUDIT][CRITICAL] Durable audit persistence failed for {action_name} "
                    f"(user_id={user_id}, audit_log_ok={audit_ok}, superadmin_log_ok={sa_log_ok})."
                )
                return False, "Required security audit logging could not be completed. Operation halted.", None
            return True, "Google Authenticator enrolled successfully.", recovery_codes
        except Exception as err:
            db.session.rollback()
            current_app.logger.error(f"[SUPERADMIN_TOTP] Enrolment confirm error for user_id={user_id}: {type(err).__name__}")
            return False, "Unable to complete authenticator enrolment.", None

    @staticmethod
    def verify_totp(
        user_id,
        totp_code,
        ip_address=None,
        consume_challenge=True,
        for_time=None,
        raw_challenge=None,
        challenge_purpose='login',
        require_challenge=False,
    ):
        """
        Verifies a 6-digit RFC 6238 TOTP code under a DB row lock with atomic
        MFA challenge validation/consumption, strict replay prevention
        (`matched_counter > last_accepted_counter`), and 5-failure / 15-minute
        lockout enforcement.
        """
        from datetime import datetime, timedelta
        from app.models import SuperadminTOTPCredential
        from app.extensions import db

        resolved_ip = Superadmin2FAService._resolve_client_ip(ip_address)
        try:
            cred = (
                db.session.query(SuperadminTOTPCredential)
                .filter_by(user_id=user_id)
                .with_for_update()
                .one_or_none()
            )
            if not cred or not cred.is_enrolled or not cred.encrypted_secret:
                return False, "Google Authenticator is not enrolled for this account."

            now_utc = datetime.utcnow()
            if require_challenge or raw_challenge is not None:
                if not SuperadminTOTPService._validate_challenge_on_locked_cred(cred, raw_challenge, challenge_purpose, now_utc):
                    db.session.rollback()
                    AuditService.record_durable_audit_event(
                        user_id=user_id,
                        action='SUPERADMIN_2FA_DENIED',
                        activity_type='SECURITY_MFA_CHALLENGE_INVALID',
                        module='SECURITY',
                        description=(
                            f"Rejected atomic TOTP verification ({challenge_purpose}) for user #{user_id}: "
                            f"invalid, expired, or already-consumed MFA challenge."
                        ),
                        ip_address=resolved_ip,
                    )
                    return False, "Authentication challenge expired or invalid. Please log in again."

            if cred.locked_until and cred.locked_until > now_utc:
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='SUPERADMIN_MFA_LOCKED',
                    activity_type='SECURITY_MFA_LOCKOUT',
                    module='SECURITY',
                    description=f"Blocked SuperAdmin TOTP verification for user #{user_id}: lockout active.",
                    ip_address=resolved_ip,
                )
                return False, "Authenticator verification is temporarily locked due to repeated failed attempts. Try again in 15 minutes."

            try:
                active_secret = SuperadminTOTPService.decrypt_secret(cred.encrypted_secret)
            except ValueError:
                db.session.rollback()
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='SUPERADMIN_TOTP_FAILED',
                    activity_type='SECURITY_MFA_CRYPTO_ERROR',
                    module='SECURITY',
                    description=f"Blocked SuperAdmin TOTP verification for user #{user_id}: secret decryption failed (fail-closed).",
                    ip_address=resolved_ip,
                )
                return False, "Authenticator security service is unavailable. Please contact system administration."

            valid, matched_counter = SuperadminTOTPService._verify_totp_code_with_counter(
                active_secret,
                totp_code,
                valid_window=SuperadminTOTPService._valid_window(),
                for_time=for_time,
            )

            # Strict anti-replay enforcement: reject already-used or older time counter
            is_replay = bool(
                valid
                and cred.last_accepted_counter is not None
                and matched_counter <= int(cred.last_accepted_counter)
            )

            if not valid or is_replay:
                cred.failed_attempts = int(cred.failed_attempts or 0) + 1
                locked_now = False
                if cred.failed_attempts >= SuperadminTOTPService.MAX_FAILED_ATTEMPTS:
                    cred.locked_until = now_utc + timedelta(minutes=SuperadminTOTPService.LOCKOUT_MINUTES)
                    locked_now = True
                cred.updated_at = now_utc
                db.session.commit()

                reason_label = 'replay_rejected' if is_replay else 'invalid_code'
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='SUPERADMIN_MFA_LOCKED' if locked_now else 'SUPERADMIN_TOTP_FAILED',
                    activity_type='SECURITY_MFA_TOTP_VERIFY',
                    module='SECURITY',
                    description=(
                        f"SuperAdmin TOTP verification failed for user #{user_id}: "
                        f"reason={reason_label}, attempt=#{cred.failed_attempts}, locked={locked_now}."
                    ),
                    ip_address=resolved_ip,
                )
                if locked_now:
                    return False, "Too many failed authenticator attempts. Account MFA locked for 15 minutes."
                if is_replay:
                    return False, "This authenticator code has already been used. Please wait for the next 30-second code."
                return False, "Invalid Google Authenticator code."

            cred.last_accepted_counter = matched_counter
            cred.failed_attempts = 0
            cred.locked_until = None
            if consume_challenge:
                cred.mfa_challenge_hash = None
                cred.mfa_challenge_expires_at = None
            cred.updated_at = now_utc
            db.session.commit()

            AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_TOTP_VERIFIED',
                activity_type='SECURITY_MFA_TOTP_VERIFY',
                module='SECURITY',
                description=f"SuperAdmin Google Authenticator verified successfully for user #{user_id}.",
                ip_address=resolved_ip,
            )
            return True, "Google Authenticator verified."
        except Exception as err:
            db.session.rollback()
            current_app.logger.error(f"[SUPERADMIN_TOTP] Verification error for user_id={user_id}: {type(err).__name__}")
            return False, "Unable to verify authenticator code."

    @staticmethod
    def verify_recovery_code(
        user_id,
        raw_code,
        ip_address=None,
        consume_challenge=True,
        raw_challenge=None,
        challenge_purpose='login',
        require_challenge=False,
    ):
        """
        Verifies a single-use Super Admin recovery code under DB row locks with
        atomic MFA challenge validation/consumption and shared 5-failure /
        15-minute lockout protection.
        """
        from datetime import datetime, timedelta
        from werkzeug.security import check_password_hash
        from app.models import SuperadminTOTPCredential, SuperadminRecoveryCode
        from app.extensions import db

        resolved_ip = Superadmin2FAService._resolve_client_ip(ip_address)
        normalized = SuperadminTOTPService._normalize_recovery_code(raw_code)

        try:
            cred = (
                db.session.query(SuperadminTOTPCredential)
                .filter_by(user_id=user_id)
                .with_for_update()
                .one_or_none()
            )
            if not cred or not cred.is_enrolled:
                return False, "Google Authenticator is not enrolled for this account."

            now_utc = datetime.utcnow()
            if require_challenge or raw_challenge is not None:
                if not SuperadminTOTPService._validate_challenge_on_locked_cred(cred, raw_challenge, challenge_purpose, now_utc):
                    db.session.rollback()
                    AuditService.record_durable_audit_event(
                        user_id=user_id,
                        action='SUPERADMIN_2FA_DENIED',
                        activity_type='SECURITY_MFA_CHALLENGE_INVALID',
                        module='SECURITY',
                        description=(
                            f"Rejected atomic recovery-code verification ({challenge_purpose}) for user #{user_id}: "
                            f"invalid, expired, or already-consumed MFA challenge."
                        ),
                        ip_address=resolved_ip,
                    )
                    return False, "Authentication challenge expired or invalid. Please log in again."

            if cred.locked_until and cred.locked_until > now_utc:
                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='SUPERADMIN_MFA_LOCKED',
                    activity_type='SECURITY_MFA_LOCKOUT',
                    module='SECURITY',
                    description=f"Blocked SuperAdmin recovery-code verification for user #{user_id}: lockout active.",
                    ip_address=resolved_ip,
                )
                return False, "Authenticator verification is temporarily locked due to repeated failed attempts. Try again in 15 minutes."

            matched_record = None
            if len(normalized) == 12:
                unused_codes = (
                    db.session.query(SuperadminRecoveryCode)
                    .filter_by(user_id=user_id, used=False)
                    .with_for_update()
                    .all()
                )
                for rec in unused_codes:
                    if check_password_hash(rec.code_hash, normalized):
                        matched_record = rec
                        break

            if matched_record is None:
                cred.failed_attempts = int(cred.failed_attempts or 0) + 1
                locked_now = False
                if cred.failed_attempts >= SuperadminTOTPService.MAX_FAILED_ATTEMPTS:
                    cred.locked_until = now_utc + timedelta(minutes=SuperadminTOTPService.LOCKOUT_MINUTES)
                    locked_now = True
                cred.updated_at = now_utc
                db.session.commit()

                AuditService.record_durable_audit_event(
                    user_id=user_id,
                    action='SUPERADMIN_MFA_LOCKED' if locked_now else 'SUPERADMIN_RECOVERY_CODE_FAILED',
                    activity_type='SECURITY_MFA_RECOVERY',
                    module='SECURITY',
                    description=(
                        f"SuperAdmin recovery-code verification failed for user #{user_id} "
                        f"(attempt #{cred.failed_attempts}; locked={locked_now})."
                    ),
                    ip_address=resolved_ip,
                )
                if locked_now:
                    return False, "Too many failed verification attempts. Account MFA locked for 15 minutes."
                return False, "Invalid or already used recovery code."

            matched_record.used = True
            matched_record.used_at = now_utc
            cred.failed_attempts = 0
            cred.locked_until = None
            if consume_challenge:
                cred.mfa_challenge_hash = None
                cred.mfa_challenge_expires_at = None
            cred.updated_at = now_utc
            db.session.commit()

            remaining = SuperadminRecoveryCode.query.filter_by(user_id=user_id, used=False).count()
            desc = (
                f"SuperAdmin single-use recovery code #{matched_record.code_id} consumed by user #{user_id} "
                f"(remaining_unused_codes={remaining})."
            )
            audit_ok = AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_RECOVERY_CODE_USED',
                activity_type='SECURITY_MFA_RECOVERY',
                module='SECURITY',
                description=desc,
                ip_address=resolved_ip,
            )
            sa_log_ok = AuditService.record_superadmin_action_log(
                superadmin_id=user_id,
                target_admin_id=user_id,
                action_type='SUPERADMIN_RECOVERY_CODE_USED',
                reason=desc,
                ip_address=resolved_ip,
            )
            if not audit_ok or not sa_log_ok:
                current_app.logger.critical(
                    f"[AUDIT][CRITICAL] Durable audit persistence failed for SUPERADMIN_RECOVERY_CODE_USED "
                    f"(user_id={user_id}, audit_log_ok={audit_ok}, superadmin_log_ok={sa_log_ok})."
                )
                return False, "Required security audit logging could not be completed. Authentication halted."
            return True, "Recovery code accepted."
        except Exception as err:
            db.session.rollback()
            current_app.logger.error(f"[SUPERADMIN_TOTP] Recovery code error for user_id={user_id}: {type(err).__name__}")
            return False, "Unable to verify recovery code."

    @staticmethod
    def regenerate_recovery_codes(user_id, ip_address=None):
        """
        Atomically invalidates all existing recovery codes and issues 8 fresh
        salted-scrypt hashed recovery codes. Caller must enforce fresh 3-factor
        reauthentication prior to invoking this method.
        """
        from app.models import SuperadminTOTPCredential
        from app.extensions import db

        resolved_ip = Superadmin2FAService._resolve_client_ip(ip_address)
        try:
            cred = (
                db.session.query(SuperadminTOTPCredential)
                .filter_by(user_id=user_id)
                .with_for_update()
                .one_or_none()
            )
            if not cred or not cred.is_enrolled:
                return False, "Google Authenticator must be enrolled before regenerating recovery codes.", None

            codes = SuperadminTOTPService._issue_recovery_codes_in_txn(user_id)
            cred.updated_at = datetime.utcnow()
            db.session.commit()

            desc = (
                f"SuperAdmin user #{user_id} regenerated {len(codes)} single-use MFA recovery codes "
                f"(previous unused codes invalidated)."
            )
            audit_ok = AuditService.record_durable_audit_event(
                user_id=user_id,
                action='SUPERADMIN_RECOVERY_REGENERATED',
                activity_type='SECURITY_MFA_LIFECYCLE',
                module='SECURITY',
                description=desc,
                ip_address=resolved_ip,
            )
            sa_log_ok = AuditService.record_superadmin_action_log(
                superadmin_id=user_id,
                target_admin_id=user_id,
                action_type='SUPERADMIN_RECOVERY_REGENERATED',
                reason=desc,
                ip_address=resolved_ip,
            )
            if not audit_ok or not sa_log_ok:
                current_app.logger.critical(
                    f"[AUDIT][CRITICAL] Durable audit persistence failed for SUPERADMIN_RECOVERY_REGENERATED "
                    f"(user_id={user_id}, audit_log_ok={audit_ok}, superadmin_log_ok={sa_log_ok})."
                )
                return False, "Required security audit logging could not be completed. Operation halted.", None
            return True, "New recovery codes generated successfully.", codes
        except Exception as err:
            db.session.rollback()
            current_app.logger.error(f"[SUPERADMIN_TOTP] Recovery regeneration error for user_id={user_id}: {type(err).__name__}")
            return False, "Unable to regenerate recovery codes.", None


class EmailOTPService:
    @staticmethod
    def get_trusted_client_ip(req=None):
        """
        Extracts verified client IP using ProxyFix configuration.
        Validates syntax against ipaddress parser (IPv4 or IPv6) and never trusts
        arbitrary unverified client headers directly.
        """
        import ipaddress
        from flask import request
        target_req = req or request
        if not target_req:
            return '127.0.0.1'

        raw_ip = getattr(target_req, 'remote_addr', None)
        if not raw_ip:
            return '127.0.0.1'

        try:
            return str(ipaddress.ip_address(str(raw_ip).strip()))
        except (ValueError, AttributeError):
            return '127.0.0.1'

    @staticmethod
    def check_rate_limits(user_id, client_ip=None):
        """
        Enforces persistent multi-tier rate limiting:
        1. 60-second cooldown between resends per user.
        2. Max 5 OTP requests per user per 15-minute sliding window.
        3. Max 10 OTP requests per client IP per 15-minute sliding window.
        4. Max 10 cumulative failed verification attempts per account per 15-minute window.
        """
        from datetime import datetime, timedelta
        from app.models import UserEmailOTP
        from app.extensions import db

        now = datetime.utcnow()
        window_start = now - timedelta(minutes=15)

        # 1. 60-second cooldown per user
        last_otp = UserEmailOTP.query.filter_by(user_id=user_id).order_by(UserEmailOTP.created_at.desc()).first()
        if last_otp:
            elapsed = (now - last_otp.created_at).total_seconds()
            if elapsed < 60:
                cooldown_rem = int(60 - elapsed)
                return False, f"Please wait {cooldown_rem} seconds before requesting a new verification code."

        # 2. Account generation limit: max 5 requests per 15 minutes
        user_gen_count = UserEmailOTP.query.filter(
            UserEmailOTP.user_id == user_id,
            UserEmailOTP.created_at >= window_start
        ).count()
        if user_gen_count >= 5:
            return False, "Too many verification code requests for this account. Please wait 15 minutes before trying again."

        # 3. IP generation limit: max 10 requests per IP per 15 minutes
        if client_ip and client_ip != '127.0.0.1':
            ip_gen_count = UserEmailOTP.query.filter(
                UserEmailOTP.ip_address == client_ip,
                UserEmailOTP.created_at >= window_start
            ).count()
            if ip_gen_count >= 10:
                return False, "Too many verification code requests from your network. Please try again later."

        # 4. Cumulative account failed attempts limit: max 10 failed attempts across all OTPs per 15 minutes
        total_failed_attempts = db.session.query(
            db.func.coalesce(db.func.sum(UserEmailOTP.attempts), 0)
        ).filter(
            UserEmailOTP.user_id == user_id,
            UserEmailOTP.created_at >= window_start
        ).scalar()
        if total_failed_attempts >= 10:
            return False, "Account temporarily locked due to excessive failed attempts. Please try again in 15 minutes."

        return True, "Rate limits satisfied."

    @staticmethod
    def generate_otp(user_id, client_ip=None, session_nonce=None):
        """
        Generates and dispatches a cryptographically secure 6-digit email OTP.
        Uses transactional locking on the User row to guarantee that previous OTPs
        are invalidated and the new OTP created atomically, without race conditions.
        """
        import secrets
        from datetime import datetime, timedelta
        from werkzeug.security import generate_password_hash
        from flask import current_app, render_template
        from app.models import User, UserEmailOTP
        from app.extensions import db

        client_ip = client_ip or EmailOTPService.get_trusted_client_ip()

        try:
            # Row-level lock on the User record to serialize concurrent generation requests
            user = db.session.query(User).filter_by(user_id=user_id).with_for_update().one_or_none()
            if not user:
                return None, False, "User not found."

            # Rate limit and cooldown verification
            ok, limit_msg = EmailOTPService.check_rate_limits(user_id, client_ip)
            if not ok:
                db.session.rollback()
                return None, False, limit_msg

            # Atomically invalidate any active unused OTP for this user
            UserEmailOTP.query.filter_by(user_id=user_id, used=False).update({'used': True})
            db.session.flush()

            # Cryptographically secure 6-digit random code
            digits = '0123456789'
            otp_code = ''.join(secrets.choice(digits) for _ in range(6))
            otp_hash = generate_password_hash(otp_code)
            expires_at = datetime.utcnow() + timedelta(minutes=5)
            nonce = session_nonce or secrets.token_urlsafe(32)

            otp_record = UserEmailOTP(
                user_id=user_id,
                session_nonce=nonce,
                otp_hash=otp_hash,
                ip_address=client_ip,
                expires_at=expires_at,
                attempts=0,
                used=False,
                created_at=datetime.utcnow()
            )
            db.session.add(otp_record)
            db.session.commit()
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"[AUTH_OTP] Database error generating OTP for user_id={user_id}: {str(e)}")
            return None, False, "An internal error occurred while generating your verification code. Please try again."

        # Dispatch OTP via centralised EmailService (Zoho Mail SMTP, redacted EmailLog body)
        try:
            html_body = render_template('emails/login_otp.html', user=user, otp_code=otp_code)
            text_body = (
                f"Hello {user.full_name},\n\n"
                f"Your six-digit verification code is: {otp_code}\n\n"
                f"This code will expire in 5 minutes and can only be used once.\n"
                f"Never share this verification code with anyone.\n\n"
                f"The Height Apartments\n"
                f"info@theheightapartments.com"
            )
            sent_ok, mail_err = EmailService.send_email(
                recipient=user.email,
                subject='Your Verification Code — The Height Apartments',
                text_body=text_body,
                html_body=html_body,
                redact_log_body=True
            )
            if sent_ok:
                current_app.logger.info(f"[AUTH_OTP] Email OTP successfully dispatched for user_id={user_id}.")
                return otp_record, True, "Verification code sent successfully."

            current_app.logger.error(f"[AUTH_OTP] Mail delivery failed for user_id={user_id}: {mail_err}")
        except Exception as mail_exc:
            current_app.logger.error(
                f"[AUTH_OTP] Mail delivery exception for user_id={user_id}: {EmailService._sanitize_error(mail_exc)}"
            )

        # Immediately invalidate the generated OTP on delivery failure so no active unused OTP lingers
        try:
            otp_record.used = True
            db.session.commit()
        except Exception:
            db.session.rollback()

        return None, False, "We were unable to deliver your verification code. Please check your network and try again."

    @staticmethod
    def verify_otp(user_id, input_otp, session_nonce=None):
        """
        Verifies a user-submitted 6-digit OTP against active database records.
        Validates format, expiry, max attempts (5 per OTP), cumulative lockout (10 per account),
        and session nonce binding.
        """
        from datetime import datetime, timedelta
        from werkzeug.security import check_password_hash
        from flask import current_app
        from app.models import UserEmailOTP
        from app.extensions import db

        if not input_otp or len(str(input_otp).strip()) != 6 or not str(input_otp).strip().isdigit():
            return False, "Invalid verification code format. Enter a 6-digit numeric code."

        input_otp = str(input_otp).strip()
        now = datetime.utcnow()
        window_start = now - timedelta(minutes=15)

        # Cumulative account-wide lockout check across all OTPs in the last 15 minutes
        total_failed_attempts = db.session.query(
            db.func.coalesce(db.func.sum(UserEmailOTP.attempts), 0)
        ).filter(
            UserEmailOTP.user_id == user_id,
            UserEmailOTP.created_at >= window_start
        ).scalar()

        if total_failed_attempts >= 10:
            current_app.logger.warning(f"[AUTH_OTP] Verification blocked: Account-wide lockout active for user_id={user_id}.")
            return False, "Account temporarily locked due to excessive failed attempts. Please try again in 15 minutes."

        # Fetch latest active OTP for this user
        query = UserEmailOTP.query.filter_by(user_id=user_id, used=False)
        if session_nonce:
            query = query.filter_by(session_nonce=session_nonce)

        otp_record = query.order_by(UserEmailOTP.created_at.desc()).with_for_update().first()

        if not otp_record:
            current_app.logger.warning(f"[AUTH_OTP] Verification failed: No active code for user_id={user_id}.")
            return False, "No active verification code found. Please request a new code."

        # Check expiration
        if now > otp_record.expires_at:
            otp_record.used = True
            db.session.commit()
            current_app.logger.warning(f"[AUTH_OTP] Verification failed: Expired code for user_id={user_id}.")
            return False, "Verification code has expired. Please request a new code."

        # Check per-OTP attempt limit (5 attempts)
        if otp_record.attempts >= 5:
            otp_record.used = True
            db.session.commit()
            current_app.logger.warning(f"[AUTH_OTP] Verification failed: Max attempts exceeded for OTP id={otp_record.otp_id}.")
            return False, "Maximum verification attempts exceeded. Code invalidated. Please request a new code."

        # Increment attempt counter
        otp_record.attempts += 1

        if check_password_hash(otp_record.otp_hash, input_otp):
            otp_record.used = True
            otp_record.used_at = datetime.utcnow()
            db.session.commit()
            current_app.logger.info(f"[AUTH_OTP] Verification SUCCESS for user_id={user_id}.")
            return True, "Verification successful."
        else:
            if otp_record.attempts >= 5:
                otp_record.used = True
                db.session.commit()
                current_app.logger.warning(f"[AUTH_OTP] Incorrect OTP attempt #{otp_record.attempts}.Invalidation triggered for OTP id={otp_record.otp_id}.")
                return False, "Maximum verification attempts exceeded. Code invalidated. Please request a new code."

            db.session.commit()
            remaining = 5 - otp_record.attempts
            current_app.logger.warning(f"[AUTH_OTP] Incorrect OTP attempt #{otp_record.attempts}for user_id={user_id}.{remaining} remaining.")
            return False, f"Invalid verification code. {remaining} attempt(s) remaining."


class EmailService:
    """
    Centralised Zoho Mail SMTP email delivery service built on the existing Flask-Mail extension.
    Enforces official sender identity, validates SMTP settings, redacts sensitive OTP/credential
    content from logs and EmailLog records, and isolates email failures from booking/payment state.
    """
    OFFICIAL_SENDER_NAME = 'The Height Apartments'
    OFFICIAL_SENDER_EMAIL = 'info@theheightapartments.com'
    REDACTED_LOG_PLACEHOLDER = '[REDACTED SENSITIVE EMAIL BODY]'
    PASSWORD_RESET_SUBJECT = 'Reset Your Password — The Height Apartments'

    @staticmethod
    def get_sender():
        """
        Returns a normalised (display_name, email_address) sender tuple for Flask-Mail.
        Supports both bare emails ('info@theheightapartments.com') and RFC 5322 formatted
        strings ('The Height Apartments <info@theheightapartments.com>') without double-wrapping.
        """
        from email.utils import parseaddr

        configured_name = (current_app.config.get('MAIL_SENDER_NAME') or EmailService.OFFICIAL_SENDER_NAME).strip() or EmailService.OFFICIAL_SENDER_NAME
        raw_sender = current_app.config.get('MAIL_DEFAULT_SENDER')

        if isinstance(raw_sender, (tuple, list)) and len(raw_sender) >= 2:
            raw_name = str(raw_sender[0] or '').strip()
            parsed_name, parsed_email = parseaddr(str(raw_sender[1] or '').strip())
            final_email = (parsed_email or '').strip()
            if not final_email or '@' not in final_email:
                final_email = EmailService.OFFICIAL_SENDER_EMAIL
            final_name = raw_name or parsed_name.strip() or configured_name
            return (final_name, final_email)

        if isinstance(raw_sender, str) and raw_sender.strip():
            parsed_name, parsed_email = parseaddr(raw_sender.strip())
            final_email = (parsed_email or '').strip()
            if not final_email or '@' not in final_email:
                final_email = EmailService.OFFICIAL_SENDER_EMAIL
            final_name = parsed_name.strip() or configured_name
            return (final_name, final_email)

        return (configured_name, EmailService.OFFICIAL_SENDER_EMAIL)

    @staticmethod
    def validate_smtp_config():
        """Validates required Zoho SMTP configuration safely without exposing secrets."""
        cfg = current_app.config
        server = (cfg.get('MAIL_SERVER') or '').strip()
        port = cfg.get('MAIL_PORT')
        username = (cfg.get('MAIL_USERNAME') or '').strip()
        password = cfg.get('MAIL_PASSWORD') or ''
        use_ssl = bool(cfg.get('MAIL_USE_SSL', False))
        use_tls = bool(cfg.get('MAIL_USE_TLS', False))

        if not server:
            return False, "SMTP configuration error: MAIL_SERVER is missing."
        try:
            port_int = int(port)
            if port_int <= 0 or port_int > 65535:
                return False, "SMTP configuration error: MAIL_PORT is out of range."
        except (TypeError, ValueError):
            return False, "SMTP configuration error: MAIL_PORT is invalid."
        if use_ssl and use_tls:
            return False, "SMTP configuration error: MAIL_USE_SSL and MAIL_USE_TLS cannot both be enabled."
        if not username:
            return False, "SMTP configuration error: MAIL_USERNAME is missing."
        if not password:
            return False, "SMTP configuration error: MAIL_PASSWORD is missing."
        return True, "SMTP configuration valid."

    @staticmethod
    def _sanitize_error(err):
        """Sanitises SMTP/network exception text so credentials or secrets never leak into logs."""
        raw = str(err or 'Unknown email delivery error').strip()
        secret_pwd = current_app.config.get('MAIL_PASSWORD') or ''
        if secret_pwd and secret_pwd in raw:
            raw = raw.replace(secret_pwd, '[REDACTED]')
        # Mask base64/auth challenge strings if any appear in raw SMTP exceptions
        if len(raw) > 300:
            raw = raw[:297] + '...'
        return raw

    @staticmethod
    def _record_email_log(recipient, subject, body_for_log, status, error_message=None):
        """
        Persists an EmailLog audit row in a short-lived independent SQLAlchemy Session
        bound to db.engine so logging commits/rollbacks can never prematurely commit or
        roll back unrelated pending changes on the shared request-scoped db.session.
        """
        from sqlalchemy.orm import Session
        from app.models import EmailLog

        log_session = Session(bind=db.engine)
        try:
            log_entry = EmailLog(
                recipient=(recipient or '')[:120],
                subject=(subject or '')[:200],
                body=body_for_log or '',
                status=status,
                error_message=error_message,
                sent_at=datetime.utcnow()
            )
            log_session.add(log_entry)
            log_session.commit()
        except Exception as log_err:
            try:
                log_session.rollback()
            except Exception:
                pass
            current_app.logger.warning(f"[EMAIL] Failed to persist EmailLog entry: {EmailService._sanitize_error(log_err)}")
        finally:
            log_session.close()

    @staticmethod
    def send_email(recipient, subject, text_body, html_body=None, redact_log_body=False):
        """
        Core Zoho Mail SMTP delivery method via Flask-Mail.
        Returns (success: bool, message: str).
        """
        from flask_mail import Message
        from app.extensions import mail

        recipient_clean = (recipient or '').strip()
        if not recipient_clean or '@' not in recipient_clean:
            err = "Invalid recipient email address."
            return False, err

        log_body = EmailService.REDACTED_LOG_PLACEHOLDER if redact_log_body else (text_body or '')

        cfg_ok, cfg_err = EmailService.validate_smtp_config()
        if not cfg_ok:
            current_app.logger.error(f"[EMAIL] Delivery aborted due to configuration issue: {cfg_err}")
            EmailService._record_email_log(recipient_clean, subject, log_body, status='failed', error_message=cfg_err)
            return False, cfg_err

        sender = EmailService.get_sender()
        try:
            msg = Message(
                subject=subject,
                recipients=[recipient_clean],
                sender=sender,
                body=text_body or ''
            )
            if html_body:
                msg.html = html_body

            mail.send(msg)
            current_app.logger.info(f"[EMAIL] Dispatched subject='{subject}' via {current_app.config.get('MAIL_SERVER')}.")
            EmailService._record_email_log(recipient_clean, subject, log_body, status='sent', error_message=None)
            return True, "Email sent successfully."
        except Exception as send_err:
            safe_err = EmailService._sanitize_error(send_err)
            current_app.logger.error(f"[EMAIL] Delivery failed for subject='{subject}': {safe_err}")
            EmailService._record_email_log(recipient_clean, subject, log_body, status='failed', error_message=safe_err)
            return False, safe_err

    @staticmethod
    def send_registration_email(user):
        """Sends customer account registration welcome & OTP sign-in instructions."""
        from flask import render_template
        if not user or not getattr(user, 'email', None):
            return False, "Missing user email."
        subject = "Welcome to The Height Apartments"
        html_body = render_template('emails/registration_welcome.html', user=user)
        text_body = (
            f"Hello {user.full_name},\n\n"
            f"Your account with The Height Apartments has been successfully created ({user.email}).\n\n"
            f"For your security, each sign-in is verified with a one-time 6-digit code sent to this email address. "
            f"Codes expire in 5 minutes and can only be used once.\n\n"
            f"If you did not create this account, please contact info@theheightapartments.com.\n\n"
            f"The Height Apartments\n"
            f"info@theheightapartments.com"
        )
        return EmailService.send_email(user.email, subject, text_body, html_body=html_body)

    @staticmethod
    def send_agent_welcome_email(user, agent, referral_link, qr_url=None):
        """Sends standardised HTML + plain-text welcome email for newly registered Referral Agents."""
        from flask import render_template
        if not user or not getattr(user, 'email', None) or not agent:
            return False, "Missing agent or user details."
        subject = "Welcome to The Height Apartments Agent Partnership"
        html_body = render_template(
            'emails/agent_welcome.html',
            user=user,
            agent=agent,
            referral_link=referral_link,
            qr_url=qr_url
        )
        text_body = (
            f"Dear {user.full_name},\n\n"
            f"Thank you for registering as an official Referral Agent with The Height Apartments.\n"
            f"Please log in to complete your email OTP verification.\n\n"
            f"Your Referral Code: {agent.agent_code}\n"
            f"Your Referral Link: {referral_link}\n"
            f"{('Your QR Code Asset: ' + qr_url + chr(10)) if qr_url else ''}\n"
            f"Referral Summary: Guests receive a 3% discount on accommodation fees, and you earn a 7% commission "
            f"on accommodation fees (excluding the refundable caution fee) after the guest completes a successful stay.\n\n"
            f"Kind regards,\n"
            f"The Height Apartments\n"
            f"info@theheightapartments.com"
        )
        return EmailService.send_email(user.email, subject, text_body, html_body=html_body)

    @staticmethod
    def send_reservation_notification_email(booking):
        """
        Sends a Reservation Received (Payment Pending) notification strictly for newly created
        pending bookings. Explicitly distinguishes pending reservation from confirmed booking.
        """
        from flask import render_template
        if not booking or not getattr(booking, 'guest_email', None):
            return False, "Missing booking or guest email."
        if (booking.status or '').strip().lower() != 'pending':
            return False, "Reservation notification only applies to pending reservations."

        apt_fee = float(booking.final_amount or booking.total_price or 0.0)
        caution_fee = float(booking.caution_fee or 50000.00)
        total_payable = round(float(booking.total_amount or (apt_fee + caution_fee)), 2)

        subject = f"Reservation Received (Payment Pending) — {booking.booking_ref} | The Height Apartments"
        html_body = render_template(
            'emails/reservation_received.html',
            booking=booking,
            total_payable=total_payable
        )
        suite_title = booking.apartment.title if booking.apartment else 'Selected Suite'
        cin_str = booking.check_in.strftime('%d %b %Y') if booking.check_in else ''
        cout_str = booking.check_out.strftime('%d %b %Y') if booking.check_out else ''
        text_body = (
            f"Hello {booking.guest_name or 'Valued Guest'},\n\n"
            f"We have received your reservation request (Ref: {booking.booking_ref}).\n"
            f"STATUS: PAYMENT PENDING — NOT YET CONFIRMED.\n\n"
            f"Suite: {suite_title}\n"
            f"Check-in: {cin_str}\n"
            f"Check-out: {cout_str}\n"
            f"Accommodation Fee: NGN {apt_fee:,.2f}\n"
            f"Refundable Caution Fee: NGN {caution_fee:,.2f}\n"
            f"Total Payable: NGN {total_payable:,.2f}\n\n"
            f"Your reservation is NOT confirmed until payment is verified. A separate confirmation email "
            f"with your receipt will be sent once payment is verified.\n\n"
            f"The Height Apartments\n"
            f"info@theheightapartments.com"
        )
        return EmailService.send_email(booking.guest_email, subject, text_body, html_body=html_body)

    @staticmethod
    def send_booking_confirmation_email(booking, receipt=None):
        """
        Sends a Booking Confirmation email strictly AFTER payment verification and booking
        confirmation have committed. Enforces verified-payment + receipt relationship checks
        for payment-backed bookings, preserves corporate confirmation flows, checks fresh
        Receipt.email_sent state prior to dispatch, and updates Receipt.email_sent in an
        isolated short-lived session after delivery so email failures or logging/flag errors
        never alter confirmed booking or payment state.
        """
        from flask import render_template
        from sqlalchemy.orm import Session

        if not booking or not getattr(booking, 'guest_email', None):
            return False, "Missing booking or guest email."

        pay_status_u = (booking.payment_status or '').strip().upper()
        book_status_u = (booking.status or '').strip().upper()
        if pay_status_u not in ('VERIFIED', 'PAID', 'SUCCESS') or book_status_u not in (
            'CONFIRMED', 'ACTIVE', 'CHECKED_IN', 'CHECKED_OUT', 'COMPLETED'
        ):
            return False, "Booking is not payment-verified and confirmed; confirmation email refused."

        is_corporate = (booking.source or '').strip().lower() in ('corporate', 'management_corporate')
        is_mgmt_corporate = (booking.source or '').strip().lower() == 'management_corporate'

        # Resolve and validate Payment <-> Receipt <-> Booking relationship
        target_receipt = receipt
        verified_payment = None
        if target_receipt is not None:
            receipt_payment = Payment.query.get(target_receipt.payment_id)
            if (
                not receipt_payment
                or receipt_payment.booking_id != booking.booking_id
                or (receipt_payment.status or '').strip().lower() not in ('verified', 'success')
                or (receipt_payment.verification_status or '').strip().lower() not in ('verified', 'success')
            ):
                return False, "Receipt does not belong to a verified payment for this booking; confirmation email refused."
            verified_payment = receipt_payment
        else:
            verified_payment = (
                Payment.query.filter(
                    Payment.booking_id == booking.booking_id,
                    Payment.status.in_(['verified', 'SUCCESS']),
                    Payment.verification_status.in_(['verified', 'SUCCESS'])
                )
                .order_by(Payment.created_at.desc())
                .first()
            )
            if verified_payment:
                target_receipt = Receipt.query.filter_by(payment_id=verified_payment.payment_id).first()

        # Payment-backed customer and corporate bank-transfer bookings require a verified Payment and Receipt record;
        # management corporate walk-in bookings remain preserved without a customer Payment row.
        if not is_mgmt_corporate and (verified_payment is None or target_receipt is None):
            return False, "Booking lacks a verified payment and receipt; confirmation email refused."

        # Check fresh persisted Receipt.email_sent state via an independent read session
        target_receipt_id = target_receipt.receipt_id if target_receipt is not None else None
        if target_receipt_id is not None:
            check_session = Session(bind=db.engine)
            try:
                fresh_receipt = check_session.get(Receipt, target_receipt_id)
                if fresh_receipt is not None and bool(fresh_receipt.email_sent):
                    return True, "Booking confirmation email already sent (idempotent)."
            finally:
                check_session.close()
        elif target_receipt is not None and bool(target_receipt.email_sent):
            return True, "Booking confirmation email already sent (idempotent)."

        apt_fee = float(booking.final_amount if booking.final_amount is not None else (booking.total_price or 0.0))
        gross_fee = float(booking.total_price or apt_fee)
        discount_val = float(booking.discount_amount or 0.0)
        caution_fee = float(booking.caution_fee or 50000.00)
        total_paid = round(float(booking.total_amount or (apt_fee + caution_fee)), 2)
        receipt_number = target_receipt.receipt_number if target_receipt else None

        subject = f"Booking Confirmed — {booking.booking_ref} | The Height Apartments"
        html_body = render_template(
            'emails/booking_confirmation.html',
            booking=booking,
            receipt_number=receipt_number,
            total_paid=total_paid
        )
        suite_title = booking.apartment.title if booking.apartment else 'Reserved Suite'
        cin_str = booking.check_in.strftime('%d %b %Y') if booking.check_in else ''
        cout_str = booking.check_out.strftime('%d %b %Y') if booking.check_out else ''
        discount_label = "Negotiated Corporate Discount" if is_corporate else "Referral Discount"
        discount_line = (
            f"Gross Accommodation Fee: NGN {gross_fee:,.2f}\n"
            f"{discount_label}: -NGN {discount_val:,.2f}\n"
            f"Net Accommodation Fee: NGN {apt_fee:,.2f}\n"
            if discount_val > 0
            else f"Accommodation Fee: NGN {apt_fee:,.2f}\n"
        )
        text_body = (
            f"Hello {booking.guest_name or 'Valued Guest'},\n\n"
            f"Your payment has been verified and your booking is officially CONFIRMED.\n\n"
            f"Booking Reference: {booking.booking_ref}\n"
            f"{('Receipt Number: ' + receipt_number + chr(10)) if receipt_number else ''}"
            f"{('Payment Reference: ' + booking.payment_reference + chr(10)) if booking.payment_reference else ''}"
            f"Suite: {suite_title}\n"
            f"Check-in: {cin_str}\n"
            f"Check-out: {cout_str}\n"
            f"{discount_line}"
            f"Refundable Caution Fee: NGN {caution_fee:,.2f}\n"
            f"Total Paid: NGN {total_paid:,.2f}\n\n"
            f"Your refundable caution fee is refunded after checkout subject to inspection and terms.\n\n"
            f"The Height Apartments\n"
            f"info@theheightapartments.com"
        )

        sent_ok, send_msg = EmailService.send_email(booking.guest_email, subject, text_body, html_body=html_body)
        if sent_ok and target_receipt_id is not None:
            flag_session = Session(bind=db.engine)
            try:
                flag_session.query(Receipt).filter(
                    Receipt.receipt_id == target_receipt_id,
                    (Receipt.email_sent == False) | (Receipt.email_sent.is_(None))
                ).update(
                    {'email_sent': True, 'sent_at': datetime.utcnow()},
                    synchronize_session=False
                )
                flag_session.commit()
                if target_receipt is not None and target_receipt in db.session:
                    try:
                        db.session.expire(target_receipt)
                    except Exception:
                        pass
            except Exception as flag_err:
                try:
                    flag_session.rollback()
                except Exception:
                    pass
                current_app.logger.warning(
                    f"[EMAIL] Confirmation email delivered for Booking #{booking.booking_ref} "
                    f"but failed to update Receipt.email_sent flag: {EmailService._sanitize_error(flag_err)}"
                )
            finally:
                flag_session.close()

        return sent_ok, send_msg

    @staticmethod
    def send_password_reset_email(user, reset_url, expires_minutes=30):
        """
        Sends a password-reset email through the centralised Zoho SMTP EmailService.
        Always sets redact_log_body=True so reset links and signed tokens are never
        written to EmailLog records.
        """
        from flask import render_template
        if not user or not getattr(user, 'email', None) or not reset_url:
            return False, "Missing user email or password reset link."

        subject = EmailService.PASSWORD_RESET_SUBJECT
        html_body = render_template(
            'emails/password_reset.html',
            user=user,
            reset_url=reset_url,
            expires_minutes=expires_minutes
        )
        text_body = (
            f"Hello {user.full_name},\n\n"
            f"We received a request to reset the password for your account at The Height Apartments.\n\n"
            f"Use the secure link below to choose a new password:\n"
            f"{reset_url}\n\n"
            f"This link expires in {expires_minutes} minutes and can only be used once.\n\n"
            f"If you did not request a password reset, you can safely ignore this email — your password "
            f"will remain unchanged.\n\n"
            f"The Height Apartments\n"
            f"info@theheightapartments.com"
        )
        return EmailService.send_email(
            recipient=user.email,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            redact_log_body=True
        )

    @staticmethod
    def send_corporate_enquiry_acknowledgement_email(enquiry):
        """
        Sends an automated non-confirming acknowledgement email after a corporate
        enquiry is submitted. Explicitly clarifies that submission does NOT confirm
        suite availability or create a reservation.
        """
        from flask import render_template

        if not enquiry or not getattr(enquiry, 'email', None):
            return False, "Missing corporate enquiry or email address."

        cin_str = enquiry.check_in.strftime('%d %b %Y') if enquiry.check_in else ''
        cout_str = enquiry.check_out.strftime('%d %b %Y') if enquiry.check_out else ''
        subject = f"Corporate Enquiry Received (CORP-{enquiry.enquiry_id}) — The Height Apartments"
        html_body = render_template(
            'emails/corporate_enquiry_received.html',
            enquiry=enquiry
        )
        text_body = (
            f"Hello {enquiry.contact_person or 'Corporate Representative'},\n\n"
            f"Thank you for contacting The Height Apartments on behalf of {enquiry.company_name}.\n\n"
            f"We have received your corporate stay enquiry (Reference: CORP-{enquiry.enquiry_id}).\n"
            f"Check-in: {cin_str}\n"
            f"Check-out: {cout_str}\n"
            f"Guests: {enquiry.guest_count or 1} | Suites: {enquiry.suite_count or 1}\n\n"
            f"IMPORTANT NOTICE: This message acknowledges receipt of your enquiry only. "
            f"It does NOT confirm suite availability or constitute a confirmed reservation.\n"
            f"Our Corporate Desk will review availability and contact you directly to discuss "
            f"tailored corporate rates, terms, and bank-transfer settlement.\n\n"
            f"The Height Apartments Corporate Desk\n"
            f"Phone / WhatsApp: 0904 513 5890\n"
            f"Email: info@theheightapartments.com"
        )
        return EmailService.send_email(
            recipient=enquiry.email,
            subject=subject,
            text_body=text_body,
            html_body=html_body
        )

    @staticmethod
    def send_corporate_quotation_email(enquiry, quote):
        """
        Sends a formal corporate quotation email through Zoho SMTP detailing gross
        accommodation rate, negotiated discount, net accommodation amount, mandatory
        refundable caution fee, total payable, and bank-transfer terms.
        """
        from flask import render_template
        from app.models import PropertySettings

        if not enquiry or not getattr(enquiry, 'email', None) or not quote:
            return False, "Missing corporate enquiry, email, or quotation."

        gross_amount = round(float(quote.amount or 0.0), 2)
        discount_amount = round(float(quote.discount or 0.0), 2)
        net_amount = round(float(quote.final_amount or 0.0), 2)
        caution_fee = round(float(enquiry.caution_fee or BookingService.resolve_mandatory_caution_fee()), 2)
        total_payable = round(net_amount + caution_fee, 2)
        prop_settings = PropertySettings.query.order_by(PropertySettings.settings_id.asc()).first()

        subject = f"Corporate Quotation {quote.quote_number} — {enquiry.company_name} | The Height Apartments"
        html_body = render_template(
            'emails/corporate_quotation.html',
            enquiry=enquiry,
            quote=quote,
            gross_amount=gross_amount,
            discount_amount=discount_amount,
            net_amount=net_amount,
            caution_fee=caution_fee,
            total_payable=total_payable,
            prop_settings=prop_settings
        )
        cin_str = enquiry.check_in.strftime('%d %b %Y') if enquiry.check_in else ''
        cout_str = enquiry.check_out.strftime('%d %b %Y') if enquiry.check_out else ''
        valid_str = quote.valid_until.strftime('%d %b %Y') if quote.valid_until else ''
        text_body = (
            f"Hello {enquiry.contact_person or 'Corporate Representative'},\n\n"
            f"Please find below our corporate accommodation quotation for {enquiry.company_name}.\n\n"
            f"Quotation Number: {quote.quote_number}\n"
            f"Enquiry Reference: CORP-{enquiry.enquiry_id}\n"
            f"Suite Category: {quote.room_type}\n"
            f"Stay Dates: {cin_str} to {cout_str}\n"
            f"Valid Until: {valid_str}\n\n"
            f"Gross Accommodation Amount: NGN {gross_amount:,.2f}\n"
            f"Negotiated Accommodation Discount: -NGN {discount_amount:,.2f}\n"
            f"Net Accommodation Amount: NGN {net_amount:,.2f}\n"
            f"Mandatory Refundable Caution Fee: NGN {caution_fee:,.2f}\n"
            f"Total Payable (Bank Transfer): NGN {total_payable:,.2f}\n\n"
            f"Agreed Terms & Notes:\n{quote.terms or 'Payment by bank transfer prior to check-in.'}\n\n"
            f"Please note that corporate bookings are settled exclusively via bank transfer and confirmed "
            f"as paid once our finance desk verifies actual receipt of funds.\n\n"
            f"The Height Apartments Corporate Desk\n"
            f"Phone / WhatsApp: 0904 513 5890\n"
            f"Email: info@theheightapartments.com"
        )
        return EmailService.send_email(
            recipient=enquiry.email,
            subject=subject,
            text_body=text_body,
            html_body=html_body
        )


class PasswordResetService:
    """
    Stateless, cryptographically signed, time-limited, single-use password reset service
    for Customer and Agent portal accounts. Uses ItsDangerous URLSafeTimedSerializer bound
    to a SHA-256 fingerprint of User.password_hash so changing a password automatically
    invalidates all prior reset tokens without requiring database schema changes.
    """
    TOKEN_SALT = 'password-reset-v1'
    DEFAULT_MAX_AGE_SECONDS = 1800  # 30 minutes
    RESEND_COOLDOWN_SECONDS = 60
    RATE_LIMIT_WINDOW_MINUTES = 15
    MAX_REQUESTS_PER_WINDOW = 5
    ELIGIBLE_ROLES = ('Customer', 'Agent')

    @staticmethod
    def get_max_age_seconds():
        raw = current_app.config.get('PASSWORD_RESET_TOKEN_MAX_AGE', PasswordResetService.DEFAULT_MAX_AGE_SECONDS)
        try:
            val = int(raw)
            return val if val > 0 else PasswordResetService.DEFAULT_MAX_AGE_SECONDS
        except (TypeError, ValueError):
            return PasswordResetService.DEFAULT_MAX_AGE_SECONDS

    @staticmethod
    def _get_serializer():
        from itsdangerous import URLSafeTimedSerializer
        secret_key = current_app.config.get('SECRET_KEY')
        if not secret_key:
            raise RuntimeError("SECRET_KEY is required for password reset token signing.")
        return URLSafeTimedSerializer(secret_key)

    @staticmethod
    def _password_fingerprint(password_hash):
        return hashlib.sha256((password_hash or '').encode('utf-8')).hexdigest()

    @staticmethod
    def is_user_eligible(user):
        """Preserves existing /auth/login portal boundaries: active Customer or Agent accounts only."""
        if not user:
            return False
        if (getattr(user, 'status', None) or '').strip().lower() != 'active':
            return False
        if getattr(user, 'is_superadmin', False) or getattr(user, 'is_admin', False):
            return False
        role_name = user.role.role_name if getattr(user, 'role', None) else ''
        return role_name in PasswordResetService.ELIGIBLE_ROLES

    @staticmethod
    def find_eligible_user_by_email(raw_email):
        """Case-insensitive, whitespace-normalised lookup restricted to eligible active accounts."""
        normalized = (raw_email or '').strip().lower()
        if not normalized or '@' not in normalized:
            return None
        user = User.query.filter(db.func.lower(User.email) == normalized).first()
        if not PasswordResetService.is_user_eligible(user):
            return None
        return user

    @staticmethod
    def check_request_rate_limit(recipient_email):
        """
        Reuses the existing EmailLog table (no new dependencies or schema changes) to enforce
        a 60-second resend cooldown and max 5 reset emails per 15-minute window per recipient.
        """
        from app.models import EmailLog
        recipient_norm = (recipient_email or '').strip().lower()
        if not recipient_norm:
            return False, "Missing recipient."
        try:
            now = datetime.utcnow()
            cooldown_cutoff = now - timedelta(seconds=PasswordResetService.RESEND_COOLDOWN_SECONDS)
            window_cutoff = now - timedelta(minutes=PasswordResetService.RATE_LIMIT_WINDOW_MINUTES)

            recent_sent = EmailLog.query.filter(
                db.func.lower(EmailLog.recipient) == recipient_norm,
                EmailLog.subject == EmailService.PASSWORD_RESET_SUBJECT,
                EmailLog.status == 'sent',
                EmailLog.sent_at >= cooldown_cutoff
            ).first()
            if recent_sent is not None:
                return False, "Password reset cooldown active."

            window_count = EmailLog.query.filter(
                db.func.lower(EmailLog.recipient) == recipient_norm,
                EmailLog.subject == EmailService.PASSWORD_RESET_SUBJECT,
                EmailLog.status == 'sent',
                EmailLog.sent_at >= window_cutoff
            ).count()
            if window_count >= PasswordResetService.MAX_REQUESTS_PER_WINDOW:
                return False, "Password reset request window limit reached."
        except Exception as rate_err:
            current_app.logger.warning(
                f"[PASSWORD_RESET] Rate-limit check skipped due to DB read error: "
                f"{EmailService._sanitize_error(rate_err)}"
            )
        return True, "Rate limit satisfied."

    @staticmethod
    def generate_token(user):
        """Generates a signed, expiring token bound to user_id and current password_hash fingerprint."""
        if not PasswordResetService.is_user_eligible(user):
            raise ValueError("User is not eligible for self-service password reset.")
        serializer = PasswordResetService._get_serializer()
        payload = {
            'uid': int(user.user_id),
            'ph': PasswordResetService._password_fingerprint(user.password_hash)
        }
        return serializer.dumps(payload, salt=PasswordResetService.TOKEN_SALT)

    @staticmethod
    def verify_token(token, max_age=None):
        """
        Verifies token signature, expiry, account eligibility, and password-hash fingerprint.
        Returns (user_or_None, status_code, message) where status_code is 'valid', 'expired', or 'invalid'.
        """
        import hmac
        from itsdangerous import BadSignature, SignatureExpired

        if not token or not isinstance(token, str) or len(token) > 512:
            return None, 'invalid', "This password reset link is invalid or has already been used."

        effective_max_age = PasswordResetService.get_max_age_seconds() if max_age is None else max_age
        try:
            serializer = PasswordResetService._get_serializer()
            payload = serializer.loads(
                token,
                salt=PasswordResetService.TOKEN_SALT,
                max_age=effective_max_age
            )
        except SignatureExpired:
            return None, 'expired', "This password reset link has expired. Please request a new one."
        except (BadSignature, Exception):
            return None, 'invalid', "This password reset link is invalid or has already been used."

        if not isinstance(payload, dict):
            return None, 'invalid', "This password reset link is invalid or has already been used."

        uid = payload.get('uid')
        token_ph = payload.get('ph')
        if not isinstance(uid, int) or not isinstance(token_ph, str) or not token_ph:
            return None, 'invalid', "This password reset link is invalid or has already been used."

        user = User.query.get(uid)
        if not PasswordResetService.is_user_eligible(user):
            return None, 'invalid', "This password reset link is invalid or has already been used."

        current_ph = PasswordResetService._password_fingerprint(user.password_hash)
        if not hmac.compare_digest(token_ph, current_ph):
            return None, 'invalid', "This password reset link is invalid or has already been used."

        return user, 'valid', "Token verified."

    @staticmethod
    def reset_password(user, new_password):
        """
        Replaces user's password via existing User.set_password() hashing.
        Changing password_hash atomically invalidates the reset token and any prior
        reset tokens via the SHA-256 password-hash fingerprint, without touching
        unrelated UserEmailOTP records.
        """
        if not PasswordResetService.is_user_eligible(user):
            return False, "Account is not eligible for password reset."
        if not new_password or len(new_password) < 6:
            return False, "Password must be at least 6 characters long."

        try:
            user.set_password(new_password)
            db.session.commit()
            current_app.logger.info(f"[PASSWORD_RESET] Password updated successfully for user_id={user.user_id}.")
            return True, "Your password has been updated successfully. Please log in with your new password."
        except Exception as db_err:
            db.session.rollback()
            current_app.logger.error(
                f"[PASSWORD_RESET] Failed to update password for user_id={getattr(user, 'user_id', None)}: "
                f"{EmailService._sanitize_error(db_err)}"
            )
            return False, "Unable to update your password right now. Please try again."


class AdminPermissionService:
    """
    Controlled Admin profile provisioning and SuperAdmin-delegated operational permission
    management built strictly on existing schema structures (`admins`, `audit_logs`,
    `superadmin_action_logs`) without adding new tables, columns, or migrations.

    Accountability model:
      - Authorising officer: The active SuperAdmin who provisions, grants, modifies,
        suspends, or revokes operational permissions (logged under SuperAdmin's user_id).
      - Acting officer: The Admin who subsequently performs a protected operational action
        using an active granted permission (logged under the acting Admin's user_id).
    """

    PERMISSION_FIELDS = (
        'can_manage_bookings',
        'can_manage_payments',
        'can_manage_apartments',
        'can_manage_agents',
    )

    PERMISSION_LABELS = {
        'can_manage_bookings': 'Booking & Corporate Enquiry Management',
        'can_manage_payments': 'Payment Management & Payment-Proof Access',
        'can_manage_apartments': 'Room Photograph / Gallery & Apartment Management',
        'can_manage_agents': 'Agent & Commission Management',
    }

    @classmethod
    def snapshot_permissions(cls, admin_profile):
        if admin_profile is None:
            return {
                'profile_exists': False,
                'is_active': False,
                **{field: False for field in cls.PERMISSION_FIELDS},
            }
        return {
            'profile_exists': True,
            'is_active': bool(admin_profile.is_active),
            **{field: bool(getattr(admin_profile, field, False)) for field in cls.PERMISSION_FIELDS},
        }

    @classmethod
    def _format_snapshot(cls, snap):
        if not snap.get('profile_exists'):
            return 'profile=MISSING'
        parts = [f"active={int(bool(snap.get('is_active')))}"]
        for field in cls.PERMISSION_FIELDS:
            parts.append(f"{field}={int(bool(snap.get(field)))}")
        return ','.join(parts)

    @classmethod
    def _compact_snapshot(cls, snap):
        if not snap.get('profile_exists'):
            return 'MISSING'
        return (
            f"A{int(bool(snap.get('is_active')))}:"
            f"B{int(bool(snap.get('can_manage_bookings')))},"
            f"P{int(bool(snap.get('can_manage_payments')))},"
            f"R{int(bool(snap.get('can_manage_apartments')))},"
            f"G{int(bool(snap.get('can_manage_agents')))}"
        )

    @staticmethod
    def _is_active_superadmin(user):
        from app.decorators import is_active_superadmin
        return is_active_superadmin(user)

    @staticmethod
    def _is_ordinary_admin_account(user):
        if not user:
            return False
        role = getattr(user, 'role', None)
        if not role:
            return False
        level = getattr(role, 'hierarchy_level', 1) or 1
        return level == 3 and not getattr(user, 'is_superadmin', False)

    @classmethod
    def provision_admin_profile(cls, target_user_id, authorising_user, reason=None, ip_address=None):
        """
        Idempotently provisions a missing `Admin` profile for an ordinary Admin user with
        ZERO operational permissions enabled by default (fail-closed least privilege).
        Only an active SuperAdmin may invoke this workflow; Admins cannot self-provision.
        Returns (admin_profile_or_None, created_bool, message).
        """
        from app.models import Admin, SuperAdminActionLog, User

        if not cls._is_active_superadmin(authorising_user):
            actor_id = getattr(authorising_user, 'user_id', None)
            AuditService.record_durable_audit_event(
                user_id=actor_id,
                action='ADMIN_PERMISSION_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied unauthorised Admin profile provisioning attempt for target user #{target_user_id} "
                    f"by non-SuperAdmin user #{actor_id}."
                ),
                ip_address=ip_address
            )
            return None, False, "Only an active SuperAdmin may provision an Admin profile."

        target_user = User.query.get(target_user_id)
        if not target_user:
            return None, False, "Target administrator account not found."

        if authorising_user.user_id == target_user.user_id:
            AuditService.record_durable_audit_event(
                user_id=authorising_user.user_id,
                action='ADMIN_PERMISSION_DENIED',
                activity_type='SECURITY_SELF_APPROVAL_DENIED',
                module='SECURITY',
                description=(
                    f"Rejected self-provisioning attempt by user #{authorising_user.user_id}."
                ),
                ip_address=ip_address
            )
            return None, False, "Administrators cannot provision or modify their own profile."

        if not cls._is_ordinary_admin_account(target_user):
            return None, False, "Admin profile provisioning applies only to ordinary Admin role accounts."

        existing = Admin.query.filter_by(user_id=target_user.user_id).first()
        if existing is not None:
            return existing, False, f"Admin profile for '{target_user.full_name}' is already provisioned."

        before_snap = cls.snapshot_permissions(None)
        new_profile = Admin(
            user_id=target_user.user_id,
            can_manage_agents=False,
            can_manage_apartments=False,
            can_manage_bookings=False,
            can_manage_payments=False,
            is_active=True
        )

        clean_reason = (reason or 'Initial safe zero-permission Admin profile provisioning').strip()[:500]
        after_snap = cls.snapshot_permissions(new_profile)
        now_utc = datetime.utcnow()

        audit_desc = (
            f"Authorising SuperAdmin #{authorising_user.user_id} ({authorising_user.full_name}) "
            f"provisioned Admin profile for Target Admin #{target_user.user_id} ({target_user.full_name}) "
            f"with zero operational permissions enabled by default. "
            f"Before=({cls._format_snapshot(before_snap)}); After=({cls._format_snapshot(after_snap)}). "
            f"Reason: {clean_reason}"
        )

        try:
            db.session.add(new_profile)
            db.session.flush()
            db.session.add(SuperAdminActionLog(
                superadmin_id=authorising_user.user_id,
                target_admin_id=target_user.user_id,
                action_type='ADMIN_PROFILE_PROVISIONED',
                previous_role=cls._compact_snapshot(before_snap)[:50],
                new_role=cls._compact_snapshot(after_snap)[:50],
                reason=clean_reason,
                ip_address=(str(ip_address)[:45] if ip_address else None),
                created_at=now_utc
            ))
            AuditService.add_audit_log(
                user_id=authorising_user.user_id,
                action='ADMIN_PROFILE_PROVISIONED',
                activity_type='ADMIN_PERMISSION_CHANGE',
                module='SECURITY',
                description=audit_desc,
                ip_address=ip_address
            )
            db.session.commit()
        except Exception:
            db.session.rollback()
            # Handle race condition idempotently if another request provisioned simultaneously
            existing_after = Admin.query.filter_by(user_id=target_user.user_id).first()
            if existing_after is not None:
                return existing_after, False, f"Admin profile for '{target_user.full_name}' is already provisioned."
            return None, False, "Unable to provision Admin profile right now."

        return new_profile, True, (
            f"Admin profile provisioned for '{target_user.full_name}' with zero operational permissions enabled by default."
        )

    @classmethod
    def update_admin_permissions(
        cls,
        target_user_id,
        authorising_user,
        permissions_map=None,
        is_active=None,
        reason=None,
        ip_address=None
    ):
        """
        SuperAdmin-only controlled grant, modification, suspension, or revocation of
        explicit operational permissions for a target ordinary Admin account.
        If the target Admin lacks a profile, safely provisions a zero-permission profile
        first before applying the explicitly authorised changes.
        Returns (admin_profile_or_None, ok_bool, message).
        """
        from app.models import Admin, SuperAdminActionLog, User

        if not cls._is_active_superadmin(authorising_user):
            actor_id = getattr(authorising_user, 'user_id', None)
            AuditService.record_durable_audit_event(
                user_id=actor_id,
                action='ADMIN_PERMISSION_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied unauthorised permission modification attempt for target user #{target_user_id} "
                    f"by non-SuperAdmin user #{actor_id}."
                ),
                ip_address=ip_address
            )
            return None, False, "Only an active SuperAdmin may grant, modify, suspend, or revoke Admin permissions."

        target_user = User.query.get(target_user_id)
        if not target_user:
            return None, False, "Target administrator account not found."

        if authorising_user.user_id == target_user.user_id:
            AuditService.record_durable_audit_event(
                user_id=authorising_user.user_id,
                action='ADMIN_PERMISSION_DENIED',
                activity_type='SECURITY_SELF_APPROVAL_DENIED',
                module='SECURITY',
                description=(
                    f"Rejected self-permission modification attempt by user #{authorising_user.user_id}."
                ),
                ip_address=ip_address
            )
            return None, False, "Self-approval or self-modification of administrative permissions is prohibited."

        if not cls._is_ordinary_admin_account(target_user):
            return None, False, "Operational permission delegation applies only to ordinary Admin accounts; SuperAdmin privileges remain separate."

        if permissions_map is not None:
            if not isinstance(permissions_map, dict):
                return None, False, "Invalid permissions payload."
            unknown_keys = set(permissions_map.keys()) - set(cls.PERMISSION_FIELDS)
            if unknown_keys:
                return None, False, f"Unsupported permission key(s): {', '.join(sorted(unknown_keys))}."

        profile = Admin.query.filter_by(user_id=target_user.user_id).first()
        if profile is None:
            profile, _, prov_msg = cls.provision_admin_profile(
                target_user_id=target_user.user_id,
                authorising_user=authorising_user,
                reason=reason or 'Auto-provisioned zero-permission Admin profile prior to explicit SuperAdmin permission grant',
                ip_address=ip_address
            )
            if profile is None:
                return None, False, prov_msg

        before_snap = cls.snapshot_permissions(profile)
        changes = []
        granted_list = []
        revoked_list = []

        if permissions_map:
            for field, raw_val in permissions_map.items():
                new_bool = bool(raw_val)
                old_bool = bool(getattr(profile, field, False))
                if new_bool != old_bool:
                    setattr(profile, field, new_bool)
                    changes.append(f"{field}: {old_bool}->{new_bool}")
                    if new_bool:
                        granted_list.append(field)
                    else:
                        revoked_list.append(field)

        status_action = None
        if is_active is not None:
            new_active = bool(is_active)
            old_active = bool(profile.is_active)
            if new_active != old_active:
                profile.is_active = new_active
                if not new_active:
                    profile.deactivated_by = authorising_user.user_id
                    profile.deactivated_at = datetime.utcnow()
                    status_action = 'SUSPEND_ADMIN_PROFILE'
                else:
                    profile.deactivated_by = None
                    profile.deactivated_at = None
                    status_action = 'REACTIVATE_ADMIN_PROFILE'
                changes.append(f"is_active: {old_active}->{new_active}")

        if not changes:
            return profile, True, f"No permission changes detected for '{target_user.full_name}'."

        if status_action and not granted_list and not revoked_list:
            action_name = status_action
        elif granted_list and not revoked_list and status_action is None:
            action_name = 'GRANT_ADMIN_PERMISSION'
        elif revoked_list and not granted_list and status_action is None:
            action_name = 'REVOKE_ADMIN_PERMISSION'
        else:
            action_name = 'MODIFY_ADMIN_PERMISSIONS'

        after_snap = cls.snapshot_permissions(profile)
        clean_reason = (reason or 'SuperAdmin delegated operational permission update').strip()[:500]
        now_utc = datetime.utcnow()
        diff_summary = '; '.join(changes)

        audit_desc = (
            f"Authorising SuperAdmin #{authorising_user.user_id} ({authorising_user.full_name}) "
            f"performed {action_name} for Target Admin #{target_user.user_id} ({target_user.full_name}). "
            f"Changes=[{diff_summary}]. "
            f"Before=({cls._format_snapshot(before_snap)}); After=({cls._format_snapshot(after_snap)}). "
            f"Reason: {clean_reason}"
        )

        try:
            db.session.add(SuperAdminActionLog(
                superadmin_id=authorising_user.user_id,
                target_admin_id=target_user.user_id,
                action_type=action_name,
                previous_role=cls._compact_snapshot(before_snap)[:50],
                new_role=cls._compact_snapshot(after_snap)[:50],
                reason=f"{diff_summary} | Reason: {clean_reason}",
                ip_address=(str(ip_address)[:45] if ip_address else None),
                created_at=now_utc
            ))
            AuditService.add_audit_log(
                user_id=authorising_user.user_id,
                action=action_name,
                activity_type='ADMIN_PERMISSION_CHANGE',
                module='SECURITY',
                description=audit_desc,
                ip_address=ip_address
            )
            db.session.commit()
        except Exception:
            db.session.rollback()
            return None, False, "Unable to save permission changes right now."

        return profile, True, f"Permissions updated for '{target_user.full_name}' ({diff_summary})."
