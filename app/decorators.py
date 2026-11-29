from functools import wraps
from flask import flash, redirect, url_for, request, jsonify, Response, current_app
from flask_login import current_user


# Canonical operational permission column names on `Admin`
ADMIN_PERM_BOOKINGS = 'can_manage_bookings'
ADMIN_PERM_PAYMENTS = 'can_manage_payments'
ADMIN_PERM_APARTMENTS = 'can_manage_apartments'
ADMIN_PERM_AGENTS = 'can_manage_agents'

ADMIN_PERMISSION_FIELDS = (
    ADMIN_PERM_BOOKINGS,
    ADMIN_PERM_PAYMENTS,
    ADMIN_PERM_APARTMENTS,
    ADMIN_PERM_AGENTS,
)

_NO_STORE_HEADERS = {
    'Cache-Control': 'private, no-store, no-cache, must-revalidate',
    'Pragma': 'no-cache',
    'Expires': '0',
    'X-Content-Type-Options': 'nosniff',
}


def is_ajax_request():
    return (
        request.is_json
        or request.headers.get('Accept') == 'application/json'
        or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
    )


def is_active_superadmin(user):
    """
    Single authoritative check for an active SuperAdmin (strictly hierarchy_level == 4).
    `Role.can_override` must never independently elevate a hierarchy_level < 4 account
    into SuperAdmin privileges.
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return False
    if (getattr(user, 'status', None) or '').strip().lower() != 'active':
        return False
    user_role = getattr(user, 'role', None)
    if not user_role:
        return False
    return bool(getattr(user, 'is_superadmin', False) and getattr(user_role, 'hierarchy_level', 0) == 4)


def has_admin_permissions(user, *permissions):
    """
    Central fail-closed check for administrative access and granular permissions.
    - Active SuperAdmins retain full oversight separately from ordinary Admin delegation.
    - Ordinary Admins MUST have an active account, an existing active `Admin` profile,
      and EVERY requested operational permission explicitly enabled (`is True`).
    - Missing profiles, inactive profiles, unknown permission names, or empty permission
      lists fail closed.
    Returns (allowed: bool, reason: str).
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return False, 'unauthenticated'

    if (getattr(user, 'status', None) or '').strip().lower() != 'active':
        return False, 'account_inactive'

    if is_active_superadmin(user):
        return True, 'superadmin'

    user_role = getattr(user, 'role', None)
    user_level = getattr(user_role, 'hierarchy_level', 1) if user_role else 1
    if user_level < 3:
        return False, 'insufficient_role'

    admin_profile = getattr(user, 'admin_profile', None)
    if admin_profile is None:
        return False, 'missing_admin_profile'
    if admin_profile.is_active is not True:
        return False, 'inactive_admin_profile'

    if not permissions:
        return False, 'no_permission_specified'

    missing = []
    for perm in permissions:
        if perm not in ADMIN_PERMISSION_FIELDS or getattr(admin_profile, perm, False) is not True:
            missing.append(str(perm))
    if missing:
        return False, f"missing_permissions:{','.join(missing)}"

    return True, 'authorized'


def is_authorized_admin_for_records(
    user,
    require_manage_bookings=False,
    require_manage_payments=False,
    require_manage_apartments=False,
    require_manage_agents=False
):
    """
    Fail-closed server-side check for administrative access to protected operational
    records (bookings, receipts, payment proofs, corporate enquiries, apartments, agents).
    Delegates directly to `has_admin_permissions()` for a single source of truth.
    """
    required = []
    if require_manage_bookings:
        required.append(ADMIN_PERM_BOOKINGS)
    if require_manage_payments:
        required.append(ADMIN_PERM_PAYMENTS)
    if require_manage_apartments:
        required.append(ADMIN_PERM_APARTMENTS)
    if require_manage_agents:
        required.append(ADMIN_PERM_AGENTS)

    allowed, _ = has_admin_permissions(user, *required)
    return allowed


def check_corporate_assignment_access(user, booking):
    """
    Server-side corporate booking assignment isolation guard (never trusts browser-supplied
    IDs or assignment claims; always resolves CorporateEnquiry directly from the database).
    - Active SuperAdmins retain unrestricted oversight.
    - Unassigned regular Admins cannot access corporate bookings/receipts/proofs assigned
      to a different administrator.
    Returns (allowed: bool, linked_enquiry_or_None).
    """
    if booking is None or not user or not getattr(user, 'is_authenticated', False):
        return True, None

    if is_active_superadmin(user):
        return True, None

    from app.models import CorporateEnquiry
    linked_enq = CorporateEnquiry.query.filter_by(booking_id=booking.booking_id).first()
    if linked_enq and linked_enq.assigned_to is not None and linked_enq.assigned_to != user.user_id:
        return False, linked_enq

    return True, linked_enq


def filter_bookings_for_corporate_isolation(query, user):
    """
    Applies consistent corporate assignment isolation to a SQLAlchemy `Booking` query.
    - Active SuperAdmins see all bookings.
    - Ordinary Admins cannot view or export corporate bookings assigned to another Admin.
    """
    if is_active_superadmin(user):
        return query

    from app.extensions import db
    from app.models import Booking, CorporateEnquiry

    other_assigned_booking_ids = db.session.query(CorporateEnquiry.booking_id).filter(
        CorporateEnquiry.booking_id.isnot(None),
        CorporateEnquiry.assigned_to.isnot(None),
        CorporateEnquiry.assigned_to != user.user_id,
    )
    return query.filter(~Booking.booking_id.in_(other_assigned_booking_ids))


def user_owns_booking(user, booking):
    """
    Strict server-side customer ownership check for a Booking record.
    - Requires an active authenticated user.
    - When booking.user_id is set, strictly requires booking.user_id == user.user_id.
    - Only when booking.user_id is None (legacy/unlinked booking) matches normalized email.
    """
    if not user or not getattr(user, 'is_authenticated', False) or booking is None:
        return False

    user_status = (getattr(user, 'status', None) or '').strip().lower()
    if user_status != 'active':
        return False

    if booking.user_id is not None:
        return booking.user_id == user.user_id

    booking_email = (booking.guest_email or '').strip().lower()
    user_email = (getattr(user, 'email', None) or '').strip().lower()
    if booking_email and user_email and booking_email == user_email:
        return True

    return False


def can_access_booking(user, booking, require_manage_bookings=False, require_manage_payments=False):
    """
    Evaluates whether `user` is authorised to access `booking`, enforcing fail-closed
    Admin permissions, corporate assignment isolation, and customer ownership.
    Returns (allowed: bool, is_admin_access: bool, denied_corporate_enquiry_or_None).
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return False, False, None

    if is_authorized_admin_for_records(
        user,
        require_manage_bookings=require_manage_bookings,
        require_manage_payments=require_manage_payments
    ):
        if booking is None:
            return True, True, None
        corp_ok, linked_enq = check_corporate_assignment_access(user, booking)
        if corp_ok:
            return True, True, None
        if user_owns_booking(user, booking):
            return True, False, None
        return False, True, linked_enq

    if booking is not None and user_owns_booking(user, booking):
        return True, False, None

    return False, False, None


def deny_unauthenticated_access(is_ajax=None, message='Please log in to access this resource.'):
    ajax = is_ajax_request() if is_ajax is None else bool(is_ajax)
    if ajax:
        resp = jsonify({
            'success': False,
            'message': 'Authentication required. Please log in.',
            'redirect': url_for('auth.login')
        })
        resp.status_code = 401
        resp.headers.update(_NO_STORE_HEADERS)
        return resp
    flash(message, 'warning')
    resp = redirect(url_for('auth.login', next=request.path))
    resp.headers.update(_NO_STORE_HEADERS)
    return resp


def deny_protected_record_access(resource_label='record', is_ajax=None):
    """
    Returns a uniform, non-disclosing HTTP 403 response so callers cannot distinguish
    between a nonexistent identifier and an identifier owned by another customer.
    """
    ajax = is_ajax_request() if is_ajax is None else bool(is_ajax)
    msg = f'The requested {resource_label} could not be found or you do not have permission to access it.'
    if ajax:
        resp = jsonify({'success': False, 'message': msg})
        resp.status_code = 403
        resp.headers.update(_NO_STORE_HEADERS)
        return resp
    return Response(msg, status=403, mimetype='text/plain', headers=_NO_STORE_HEADERS)


def audit_failure_response(resource_label='resource', action='UNKNOWN', is_ajax=None):
    """
    Fail-closed HTTP 503 response returned whenever a required durable audit record
    cannot be persisted before serving sensitive data. Never discloses protected
    record contents or internal database error details.
    """
    try:
        if 'export' in (resource_label or '').lower():
            current_app.logger.error(
                f"[AUDIT] Blocking export '{request.path}' "
                f"because required audit event '{action}' could not be persisted."
            )
        else:
            current_app.logger.error(
                f"[AUDIT] Blocking access to {resource_label} on '{request.path}' "
                f"because required audit event '{action}' could not be persisted."
            )
    except RuntimeError:
        pass

    ajax = is_ajax_request() if is_ajax is None else bool(is_ajax)
    msg = 'This service is temporarily unavailable because required audit logging could not be completed. Please try again later.'
    if ajax:
        resp = jsonify({'success': False, 'message': msg})
        resp.status_code = 503
        resp.headers.update(_NO_STORE_HEADERS)
        return resp
    return Response(msg, status=503, mimetype='text/plain', headers=_NO_STORE_HEADERS)


def _record_security_denial(user_id, action, activity_type, description):
    from app.services import AuditService

    ok = AuditService.record_durable_audit_event(
        user_id=user_id,
        action=action,
        activity_type=activity_type,
        module='SECURITY',
        description=description,
        ip_address=request.remote_addr,
    )
    if not ok:
        try:
            current_app.logger.warning(
                f"[AUDIT] Security rejection '{action}' proceeded without persisted durable audit record."
            )
        except RuntimeError:
            pass
    return ok


def admin_permission_required(
    *permissions,
    audit_action='ADMIN_PERMISSION_DENIED',
    activity_type='SECURITY_RBAC_DENIAL',
    redirect_endpoint='public.index'
):
    """
    Central fail-closed decorator for all operational administrative routes.
    Requires an active SuperAdmin OR an active ordinary Admin with an active `Admin`
    profile AND every explicitly listed operational permission.
    """
    if not permissions or any(p not in ADMIN_PERMISSION_FIELDS for p in permissions):
        raise ValueError(f"admin_permission_required requires valid permission(s) from {ADMIN_PERMISSION_FIELDS}")

    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            is_ajax = is_ajax_request()

            if not current_user.is_authenticated:
                _record_security_denial(
                    user_id=None,
                    action=audit_action,
                    activity_type=activity_type,
                    description=f"Denied unauthenticated administrative request on '{request.path}'.",
                )
                if is_ajax:
                    resp = jsonify({
                        'success': False,
                        'message': 'Session expired or authentication required. Please log in.',
                        'redirect': url_for('auth.login'),
                    })
                    resp.status_code = 401
                    resp.headers.update(_NO_STORE_HEADERS)
                    return resp
                flash('Please log in to access this section.', 'warning')
                resp = redirect(url_for('auth.login', next=request.path))
                resp.headers.update(_NO_STORE_HEADERS)
                return resp

            allowed, reason = has_admin_permissions(current_user, *permissions)
            if not allowed:
                reason_text_map = {
                    'missing_admin_profile': 'missing Admin profile',
                    'inactive_admin_profile': 'inactive Admin profile',
                    'account_inactive': 'account inactive or suspended',
                    'insufficient_role': 'insufficient role privilege',
                }
                reason_label = reason_text_map.get(reason, reason)
                _record_security_denial(
                    user_id=current_user.user_id,
                    action=audit_action,
                    activity_type=activity_type,
                    description=(
                        f"Denied administrative request on '{request.path}' by user #{current_user.user_id} "
                        f"({reason_label}; required={','.join(permissions)})."
                    ),
                )
                if reason in ('account_inactive', 'inactive_admin_profile'):
                    msg = 'Unauthorized access: Your account is suspended or deactivated.'
                    target_ep = 'public.index'
                elif reason == 'insufficient_role':
                    msg = 'Unauthorized access: Insufficient privileges for this section.'
                    target_ep = 'public.index'
                else:
                    msg = 'Unauthorized access: You do not have the required administrative permission.'
                    target_ep = redirect_endpoint or 'public.index'

                if is_ajax:
                    resp = jsonify({'success': False, 'message': msg})
                    resp.status_code = 403
                    resp.headers.update(_NO_STORE_HEADERS)
                    return resp
                flash(msg, 'danger')
                resp = redirect(url_for(target_ep))
                resp.headers.update(_NO_STORE_HEADERS)
                return resp

            return f(*args, **kwargs)
        return decorated_function
    return decorator


def role_required(role_name=None, min_hierarchy=None):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            is_ajax = is_ajax_request()

            if not current_user.is_authenticated:
                if is_ajax:
                    return jsonify({
                        'success': False,
                        'message': 'Session expired or authentication required. Please log in.',
                        'redirect': url_for('auth.login')
                    }), 401
                flash('Please log in to access this section.', 'warning')
                return redirect(url_for('auth.login', next=request.path))

            # Enforce active account status for protected role routes so suspended or
            # deactivated accounts cannot continue using an existing authenticated session.
            user_status = (getattr(current_user, 'status', None) or '').strip().lower()
            if user_status != 'active':
                if is_ajax:
                    return jsonify({
                        'success': False,
                        'message': 'Unauthorized access: Your account is suspended or deactivated.'
                    }), 403
                flash('Unauthorized access: Your account is suspended or deactivated.', 'danger')
                return redirect(url_for('public.index'))

            user_role = current_user.role
            user_level = user_role.hierarchy_level if (user_role and hasattr(user_role, 'hierarchy_level')) else 1
            role_name_str = user_role.role_name if (user_role and hasattr(user_role, 'role_name')) else ''
            # Only a genuine active SuperAdmin (hierarchy_level == 4) with can_override
            # may override role-specific routes; can_override on lower roles never escalates.
            has_superadmin_override = (
                is_active_superadmin(current_user)
                and bool(getattr(user_role, 'can_override', False))
            )

            if role_name and role_name_str != role_name and not has_superadmin_override:
                if is_ajax:
                    return jsonify({
                        'success': False,
                        'message': 'Unauthorized access: Insufficient privileges for this section.'
                    }), 403
                flash('Unauthorized access: Insufficient privileges for this section.', 'danger')
                return redirect(url_for('public.index'))

            if min_hierarchy and user_level < min_hierarchy and not has_superadmin_override:
                if is_ajax:
                    return jsonify({
                        'success': False,
                        'message': 'Unauthorized access: Insufficient hierarchy level.'
                    }), 403
                flash('Unauthorized access: Insufficient hierarchy level.', 'danger')
                return redirect(url_for('public.index'))

            # Fail closed for ordinary Admin routes: require an existing active Admin profile
            if min_hierarchy is not None and min_hierarchy >= 3 and not is_active_superadmin(current_user):
                admin_profile = getattr(current_user, 'admin_profile', None)
                if admin_profile is None or admin_profile.is_active is not True:
                    if is_ajax:
                        return jsonify({
                            'success': False,
                            'message': 'Unauthorized access: Your administrator profile is inactive or not provisioned.'
                        }), 403
                    flash('Unauthorized access: Your administrator profile is inactive or not provisioned.', 'danger')
                    return redirect(url_for('public.index'))

            return f(*args, **kwargs)
        return decorated_function
    return decorator


def superadmin_only(f):
    return role_required(min_hierarchy=4)(f)


def admin_only(f):
    return role_required(min_hierarchy=3)(f)


def agent_only(f):
    return role_required(role_name='Agent')(f)
