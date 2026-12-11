from flask import render_template, request, flash, redirect, url_for, jsonify, current_app
from flask_login import login_user, current_user
from app.decorators import (
    ADMIN_PERM_AGENTS,
    ADMIN_PERM_APARTMENTS,
    ADMIN_PERM_BOOKINGS,
    ADMIN_PERM_PAYMENTS,
    admin_only,
    admin_permission_required,
    audit_failure_response,
    check_corporate_assignment_access,
    deny_protected_record_access,
    deny_unauthenticated_access,
    filter_bookings_for_corporate_isolation,
    is_active_superadmin,
    is_authorized_admin_for_records,
    superadmin_only,
)
from app.models import User
from app.extensions import db
from app.services import ApartmentService

apt_service = ApartmentService()

from datetime import datetime
import secrets
from flask import session, make_response
from app.services import Superadmin2FAService, SuperadminTOTPService

def init_admin_routes(app):
    def _record_admin_rejection_audit(**kwargs):
        from app.services import AuditService

        audit_recorded = AuditService.record_durable_audit_event(**kwargs)
        if not audit_recorded:
            current_app.logger.warning(
                f"[AUDIT] Security rejection '{kwargs.get('action', 'UNKNOWN')}' proceeded without persisted durable audit record."
            )
        return audit_recorded

    def _extract_expected_apartment_id():
        raw_val = None
        if request.is_json:
            payload = request.get_json(silent=True) or {}
            if isinstance(payload, dict) and 'apartment_id' in payload:
                raw_val = payload.get('apartment_id')
        elif 'apartment_id' in request.form:
            raw_val = request.form.get('apartment_id')
        elif 'apartment_id' in request.args:
            raw_val = request.args.get('apartment_id')
        if raw_val is None or str(raw_val).strip() == '':
            return None, False
        try:
            return int(raw_val), True
        except (TypeError, ValueError):
            return None, True

    def _validate_image_room_ownership(existing_img, is_ajax, reject_action='GALLERY_CROSS_ROOM_MISMATCH'):
        expected_apt_id, supplied = _extract_expected_apartment_id()
        if not supplied or existing_img is None:
            return None
        if expected_apt_id is None or existing_img.apartment_id != expected_apt_id:
            _record_admin_rejection_audit(
                user_id=current_user.user_id if current_user.is_authenticated else None,
                action=reject_action,
                activity_type='SECURITY_CROSS_ROOM_TAMPER',
                module='SECURITY',
                description=(
                    f"Rejected cross-room image operation on '{request.path}': image #{existing_img.image_id} "
                    f"belongs to Apartment #{existing_img.apartment_id}, not submitted apartment_id={expected_apt_id}."
                ),
                ip_address=request.remote_addr
            )
            msg = 'Selected photograph does not belong to the specified room.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('admin_panel.manage_gallery', apartment_id=expected_apt_id or existing_img.apartment_id))
        return None

    def _apply_no_store_headers(response):
        response.headers['Cache-Control'] = 'private, no-store, no-cache, must-revalidate'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Expires'] = '0'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    def _get_masked_superadmin_email():
        approved_email, _ = Superadmin2FAService.get_approved_recipient_email()
        if approved_email:
            return Superadmin2FAService.mask_email(approved_email)
        return 'your authorised security mailbox'

    @app.route('/admin/login', methods=['GET', 'POST'], endpoint='admin_panel.admin_login')
    def admin_login():
        from app.decorators import is_active_superadmin

        if current_user.is_authenticated:
            if is_active_superadmin(current_user):
                return redirect(url_for('superadmin_panel.dashboard'))
            admin_prof = getattr(current_user, 'admin_profile', None)
            if (
                current_user.is_admin
                and (getattr(current_user, 'status', None) or '').strip().lower() == 'active'
                and admin_prof is not None
                and admin_prof.is_active is True
            ):
                return redirect(url_for('admin_panel.dashboard'))

        if request.method == 'POST':
            email = request.form.get('email', '').strip()
            password = request.form.get('password', '')
            generic_err = 'Invalid administrative credentials or insufficient privileges.'

            user = User.query.filter_by(email=email).first()

            if user and user.check_password(password):
                user_status = (getattr(user, 'status', None) or '').strip().lower()
                if user.is_superadmin:
                    if user_status != 'active':
                        _record_admin_rejection_audit(
                            user_id=user.user_id,
                            action='ADMIN_LOGIN_DENIED',
                            activity_type='SECURITY_AUTH_DENIAL',
                            module='SECURITY',
                            description=f"Denied admin portal login for inactive SuperAdmin account #{user.user_id} (status='{user_status}').",
                            ip_address=request.remote_addr
                        )
                        flash(generic_err, 'danger')
                        return _apply_no_store_headers(make_response(render_template('admin_panel/admin_login.html')))

                    # Stage 1 succeeded (Password verified) — record durable audit event, NEVER call login_user()
                    _record_admin_rejection_audit(
                        user_id=user.user_id,
                        action='SUPERADMIN_PASSWORD_OK',
                        activity_type='SECURITY_MFA_PASSWORD_VERIFIED',
                        module='SECURITY',
                        description=f"SuperAdmin account #{user.user_id} passed Stage 1 password verification; initiating Stage 2 Email OTP.",
                        ip_address=request.remote_addr
                    )

                    # Stage 2: Mandatory Email OTP to strictly approved SUPERADMIN_2FA_EMAIL (fail closed)
                    nonce = secrets.token_urlsafe(32)[:64]
                    otp_rec, sent_ok, msg = Superadmin2FAService.generate_otp(
                        user.user_id,
                        client_ip=request.remote_addr,
                        session_nonce=nonce,
                        purpose='login',
                    )
                    if not sent_ok or otp_rec is None:
                        is_cooldown_rejection = 'before requesting a new verification code' in (msg or '').lower()
                        if is_cooldown_rejection and _has_valid_pending_email_otp_session(user.user_id):
                            flash(
                                msg or 'A verification code was recently sent. Please enter the code sent to your authorised mailbox.',
                                'warning',
                            )
                            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_2fa'))))

                        _clear_superadmin_2fa_session()
                        flash(msg or 'Unable to deliver the Super Admin verification code. Please try again later.', 'danger')
                        return _apply_no_store_headers(make_response(render_template('admin_panel/admin_login.html')))

                    session['2fa_pending_user_id'] = user.user_id
                    session['2fa_pending_time'] = datetime.utcnow().timestamp()
                    session['2fa_pending_nonce'] = otp_rec.session_nonce or nonce
                    session['2fa_pending_stage'] = 'email_otp'
                    session.pop('2fa_totp_challenge', None)
                    session.pop('last_otp_resend', None)

                    flash(
                        f'Password verified. A 6-digit verification code has been sent to your authorised security mailbox ({_get_masked_superadmin_email()}).',
                        'info',
                    )
                    return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_2fa'))))
                elif user.is_admin:
                    admin_prof = getattr(user, 'admin_profile', None)
                    if user_status != 'active' or admin_prof is None or admin_prof.is_active is not True:
                        reason_detail = (
                            f"account status='{user_status}'"
                            if user_status != 'active'
                            else ('missing Admin profile' if admin_prof is None else 'inactive Admin profile')
                        )
                        _record_admin_rejection_audit(
                            user_id=user.user_id,
                            action='ADMIN_LOGIN_DENIED',
                            activity_type='SECURITY_AUTH_DENIAL',
                            module='SECURITY',
                            description=f"Denied admin portal login for ordinary Admin #{user.user_id} ({reason_detail}).",
                            ip_address=request.remote_addr
                        )
                        flash(generic_err, 'danger')
                        return render_template('admin_panel/admin_login.html')

                    login_user(user)
                    flash(f'Welcome, {user.full_name}! Admin session initiated.', 'success')
                    return redirect(url_for('admin_panel.dashboard'))
                else:
                    flash(generic_err, 'danger')
            else:
                if user and getattr(user, 'is_superadmin', False):
                    _record_admin_rejection_audit(
                        user_id=user.user_id,
                        action='SUPERADMIN_PASSWORD_FAILED',
                        activity_type='SECURITY_MFA_PASSWORD_FAILED',
                        module='SECURITY',
                        description=f"Failed Stage 1 password verification for SuperAdmin account #{user.user_id}.",
                        ip_address=request.remote_addr
                    )
                flash(generic_err, 'danger')

        return _apply_no_store_headers(make_response(render_template('admin_panel/admin_login.html')))

    def _parse_valid_2fa_timestamp(raw_val):
        import math
        if raw_val is None or isinstance(raw_val, bool):
            return None
        if not isinstance(raw_val, (int, float)):
            return None
        val = float(raw_val)
        if not math.isfinite(val) or val <= 0:
            return None
        return val

    def _clear_superadmin_2fa_session():
        session.pop('2fa_pending_user_id', None)
        session.pop('2fa_pending_time', None)
        session.pop('2fa_pending_nonce', None)
        session.pop('2fa_pending_stage', None)
        session.pop('2fa_totp_challenge', None)
        session.pop('last_otp_resend', None)

    def _has_valid_pending_email_otp_session(user_id):
        """
        Returns True only when the current session already holds a valid, unexpired,
        non-malformed Stage 2 (`email_otp`) pending MFA session for `user_id` AND
        a matching active, unused, unexpired `SuperadminOTP` record exists within
        the resend cooldown window.
        """
        from datetime import timedelta
        from app.models import SuperadminOTP

        pending_user_id = session.get('2fa_pending_user_id')
        pending_stage = session.get('2fa_pending_stage')
        pending_nonce = session.get('2fa_pending_nonce')
        pending_time = _parse_valid_2fa_timestamp(session.get('2fa_pending_time'))
        now_utc = datetime.utcnow()
        now_ts = now_utc.timestamp()

        if (
            isinstance(pending_user_id, bool)
            or pending_user_id != user_id
            or pending_stage != 'email_otp'
            or not isinstance(pending_nonce, str)
            or not pending_nonce.strip()
            or pending_time is None
            or (now_ts - pending_time > 600)
            or (pending_time > now_ts + 5)
        ):
            return False

        cooldown_cutoff = now_utc - timedelta(seconds=Superadmin2FAService.RESEND_COOLDOWN_SECONDS)
        active_otp = SuperadminOTP.query.filter_by(
            user_id=user_id,
            session_nonce=pending_nonce,
            used=False,
        ).order_by(SuperadminOTP.created_at.desc()).first()

        if active_otp is None:
            return False
        if active_otp.expires_at is None or active_otp.expires_at <= now_utc:
            return False
        if active_otp.created_at is None or active_otp.created_at < cooldown_cutoff:
            return False
        return True

    def _is_valid_active_superadmin_user(user):
        user_role = getattr(user, 'role', None) if user else None
        return bool(
            user
            and getattr(user, 'is_superadmin', False)
            and user_role is not None
            and getattr(user_role, 'hierarchy_level', 0) == 4
            and (getattr(user, 'status', None) or '').strip().lower() == 'active'
        )

    def _validate_stage3_pending_session(expected_stage):
        pending_user_id = session.get('2fa_pending_user_id')
        pending_time = _parse_valid_2fa_timestamp(session.get('2fa_pending_time'))
        pending_stage = session.get('2fa_pending_stage')
        raw_challenge = session.get('2fa_totp_challenge')
        now_ts = datetime.utcnow().timestamp()

        if (
            not pending_user_id
            or pending_time is None
            or (now_ts - pending_time > 600)
            or (pending_time > now_ts + 5)
            or pending_stage != expected_stage
            or not raw_challenge
        ):
            if pending_user_id:
                SuperadminTOTPService.consume_mfa_challenge(pending_user_id)
            _clear_superadmin_2fa_session()
            flash('Multi-factor authentication session expired or invalid. Please log in again.', 'warning')
            return None, _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

        user = User.query.get(pending_user_id)
        if not _is_valid_active_superadmin_user(user):
            SuperadminTOTPService.consume_mfa_challenge(pending_user_id)
            _clear_superadmin_2fa_session()
            _record_admin_rejection_audit(
                user_id=(user.user_id if user else None),
                action='SUPERADMIN_2FA_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied SuperAdmin Stage 3 MFA ({expected_stage}) for inactive/ineligible pending account #{pending_user_id}.",
                ip_address=request.remote_addr
            )
            flash('Invalid administrative credentials or insufficient privileges.', 'danger')
            return None, _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

        if not SuperadminTOTPService.validate_mfa_challenge(user.user_id, raw_challenge, purpose='login'):
            SuperadminTOTPService.consume_mfa_challenge(user.user_id)
            _clear_superadmin_2fa_session()
            _record_admin_rejection_audit(
                user_id=user.user_id,
                action='SUPERADMIN_2FA_DENIED',
                activity_type='SECURITY_MFA_CHALLENGE_INVALID',
                module='SECURITY',
                description=f"Rejected Stage 3 MFA ({expected_stage}) for SuperAdmin #{user.user_id}: invalid or expired server-bound challenge.",
                ip_address=request.remote_addr
            )
            flash('Authentication challenge expired or invalid. Please log in again.', 'warning')
            return None, _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

        return user, None

    @app.route('/admin/superadmin/2fa', methods=['GET'], endpoint='admin_panel.superadmin_2fa')
    def superadmin_2fa():
        pending_user_id = session.get('2fa_pending_user_id')
        pending_time = _parse_valid_2fa_timestamp(session.get('2fa_pending_time'))
        pending_stage = session.get('2fa_pending_stage')
        now_ts = datetime.utcnow().timestamp()

        if (
            not pending_user_id
            or pending_time is None
            or (now_ts - pending_time > 600)
            or (pending_time > now_ts + 5)
        ):
            _clear_superadmin_2fa_session()
            flash('2FA session expired. Please log in again.', 'warning')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

        if pending_stage == 'totp_enrol':
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_enrol'))))
        if pending_stage == 'totp_verify':
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_verify'))))

        user = User.query.get(pending_user_id)
        if not _is_valid_active_superadmin_user(user):
            _clear_superadmin_2fa_session()
            flash('Invalid administrative credentials or insufficient privileges.', 'danger')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

        return _apply_no_store_headers(make_response(render_template(
            'admin_panel/superadmin_2fa.html',
            masked_email=_get_masked_superadmin_email(),
        )))

    @app.route('/admin/superadmin/2fa/verify', methods=['POST'], endpoint='admin_panel.superadmin_2fa_verify')
    def superadmin_2fa_verify():
        pending_user_id = session.get('2fa_pending_user_id')
        pending_time = _parse_valid_2fa_timestamp(session.get('2fa_pending_time'))
        pending_stage = session.get('2fa_pending_stage')
        now_ts = datetime.utcnow().timestamp()

        if (
            not pending_user_id
            or pending_time is None
            or (now_ts - pending_time > 600)
            or (pending_time > now_ts + 5)
        ):
            _clear_superadmin_2fa_session()
            flash('No pending 2FA authentication session. Please log in.', 'warning')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

        if pending_stage == 'totp_enrol':
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_enrol'))))
        if pending_stage == 'totp_verify':
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_verify'))))

        # Re-check active SuperAdmin status BEFORE verifying OTP
        user = User.query.get(pending_user_id)
        if not _is_valid_active_superadmin_user(user):
            _clear_superadmin_2fa_session()
            _record_admin_rejection_audit(
                user_id=(user.user_id if user else None),
                action='SUPERADMIN_2FA_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied SuperAdmin 2FA completion for inactive/ineligible pending account #{pending_user_id}.",
                ip_address=request.remote_addr
            )
            flash('Invalid administrative credentials or insufficient privileges.', 'danger')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

        otp_code = request.form.get('otp_code', '').strip()
        pending_nonce = session.get('2fa_pending_nonce')

        if pending_nonce:
            ok, msg = Superadmin2FAService.verify_otp(
                pending_user_id,
                otp_code,
                session_nonce=pending_nonce,
                client_ip=request.remote_addr,
            )
        else:
            ok, msg = Superadmin2FAService.verify_otp(
                pending_user_id,
                otp_code,
                client_ip=request.remote_addr,
            )

        if ok:
            # Re-verify active SuperAdmin status before advancing to mandatory Stage 3 (Google Authenticator)
            user = User.query.get(pending_user_id)
            if not _is_valid_active_superadmin_user(user):
                _clear_superadmin_2fa_session()
                flash('Invalid administrative credentials or insufficient privileges.', 'danger')
                return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

            # NEVER call login_user() here — advance to Stage 3 server-bound TOTP challenge
            raw_challenge = SuperadminTOTPService.issue_mfa_challenge(user.user_id, purpose='login')
            if not raw_challenge:
                _clear_superadmin_2fa_session()
                flash('Unable to initiate Google Authenticator verification. Please log in again.', 'danger')
                return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

            session['2fa_totp_challenge'] = raw_challenge
            session['2fa_pending_time'] = datetime.utcnow().timestamp()
            session.pop('2fa_pending_nonce', None)
            session.pop('last_otp_resend', None)

            if SuperadminTOTPService.is_enrolled(user.user_id):
                session['2fa_pending_stage'] = 'totp_verify'
                flash('Email code verified. Enter your 6-digit Google Authenticator code to continue.', 'info')
                return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_verify'))))
            else:
                session['2fa_pending_stage'] = 'totp_enrol'
                flash('Email code verified. Complete mandatory Google Authenticator enrolment to access your account.', 'info')
                return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_enrol'))))
        else:
            flash(msg, 'danger')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_2fa'))))

    @app.route('/admin/superadmin/2fa/resend', methods=['POST'], endpoint='admin_panel.superadmin_2fa_resend')
    def superadmin_2fa_resend():
        pending_user_id = session.get('2fa_pending_user_id')
        pending_time = _parse_valid_2fa_timestamp(session.get('2fa_pending_time'))
        pending_stage = session.get('2fa_pending_stage')
        now_ts = datetime.utcnow().timestamp()

        if (
            not pending_user_id
            or pending_time is None
            or (now_ts - pending_time > 600)
            or (pending_time > now_ts + 5)
        ):
            _clear_superadmin_2fa_session()
            flash('2FA session expired. Please log in again.', 'warning')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

        if pending_stage in ('totp_enrol', 'totp_verify'):
            return _apply_no_store_headers(make_response(redirect(
                url_for('admin_panel.superadmin_totp_enrol' if pending_stage == 'totp_enrol' else 'admin_panel.superadmin_totp_verify')
            )))

        user = User.query.get(pending_user_id)
        if not _is_valid_active_superadmin_user(user):
            _clear_superadmin_2fa_session()
            _record_admin_rejection_audit(
                user_id=(user.user_id if user else None),
                action='SUPERADMIN_2FA_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied SuperAdmin 2FA OTP resend for inactive/ineligible pending account #{pending_user_id}.",
                ip_address=request.remote_addr
            )
            flash('Invalid administrative credentials or insufficient privileges.', 'danger')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

        raw_last_resend = session.get('last_otp_resend')
        if raw_last_resend is not None:
            last_resend = _parse_valid_2fa_timestamp(raw_last_resend)
            if last_resend is None or last_resend > now_ts + 5:
                _clear_superadmin_2fa_session()
                flash('2FA session expired. Please log in again.', 'warning')
                return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))
            if now_ts - last_resend < 60:
                cooldown_rem = int(60 - (now_ts - last_resend))
                flash(f'Please wait {cooldown_rem} seconds before requesting a new verification code.', 'warning')
                return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_2fa'))))

        otp_rec, sent_ok, msg = Superadmin2FAService.generate_otp(pending_user_id)
        if sent_ok:
            session['last_otp_resend'] = now_ts
            if hasattr(otp_rec, 'session_nonce') and otp_rec.session_nonce:
                session['2fa_pending_nonce'] = otp_rec.session_nonce
            flash(
                f'A new 6-digit verification code has been sent to your authorised security mailbox ({_get_masked_superadmin_email()}).',
                'success',
            )
        else:
            flash(msg or 'Unable to resend the Super Admin verification code. Please try again later.', 'danger')
        return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_2fa'))))

    @app.route('/admin/superadmin/totp/enrol', methods=['GET'], endpoint='admin_panel.superadmin_totp_enrol')
    def superadmin_totp_enrol():
        user, err_resp = _validate_stage3_pending_session('totp_enrol')
        if err_resp is not None:
            return err_resp

        if SuperadminTOTPService.is_enrolled(user.user_id):
            session['2fa_pending_stage'] = 'totp_verify'
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_verify'))))

        ok, setup_data, msg = SuperadminTOTPService.start_enrolment(
            user.user_id,
            account_label=user.email,
            ip_address=request.remote_addr,
            force_new=False,
        )
        if not ok or not setup_data:
            SuperadminTOTPService.consume_mfa_challenge(user.user_id)
            _clear_superadmin_2fa_session()
            flash(msg or 'Authenticator enrolment is currently unavailable.', 'danger')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

        return _apply_no_store_headers(make_response(render_template(
            'admin_panel/superadmin_totp_enrol.html',
            qr_data_uri=setup_data['qr_data_uri'],
            manual_key=setup_data['manual_key'],
            issuer=setup_data['issuer'],
            account_name=setup_data['account_name'],
        )))

    @app.route('/admin/superadmin/totp/enrol/confirm', methods=['POST'], endpoint='admin_panel.superadmin_totp_enrol_confirm')
    def superadmin_totp_enrol_confirm():
        user, err_resp = _validate_stage3_pending_session('totp_enrol')
        if err_resp is not None:
            return err_resp

        totp_code = request.form.get('totp_code', '').strip()
        raw_challenge = session.get('2fa_totp_challenge')
        ok, msg, recovery_codes = SuperadminTOTPService.confirm_enrolment(
            user.user_id,
            totp_code,
            ip_address=request.remote_addr,
            is_replacement=False,
            raw_challenge=raw_challenge,
            challenge_purpose='login',
            require_challenge=True,
        )
        if not ok:
            flash(msg, 'danger')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_enrol'))))

        # Final active SuperAdmin check immediately before establishing authenticated session
        fresh_user = User.query.get(user.user_id)
        if not _is_valid_active_superadmin_user(fresh_user):
            session.clear()
            flash('Invalid administrative credentials or insufficient privileges.', 'danger')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

        # Session fixation hardening: purge all pre-authentication session state before login_user()
        from app import stamp_superadmin_auth_session
        session.clear()
        login_user(fresh_user)
        stamp_superadmin_auth_session(session)
        flash('Google Authenticator enrolled successfully. Save your 8 single-use recovery codes now — they will not be shown again.', 'success')
        return _apply_no_store_headers(make_response(render_template(
            'admin_panel/superadmin_totp_recovery_codes.html',
            recovery_codes=recovery_codes or [],
            context_title='Google Authenticator Enrolled',
            return_url=url_for('superadmin_panel.dashboard'),
            return_label='Continue to Super Admin Dashboard',
        )))

    @app.route('/admin/superadmin/totp/verify', methods=['GET', 'POST'], endpoint='admin_panel.superadmin_totp_verify')
    def superadmin_totp_verify():
        user, err_resp = _validate_stage3_pending_session('totp_verify')
        if err_resp is not None:
            return err_resp

        if not SuperadminTOTPService.is_enrolled(user.user_id):
            session['2fa_pending_stage'] = 'totp_enrol'
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_enrol'))))

        if request.method == 'POST':
            totp_code = request.form.get('totp_code', '').strip()
            raw_challenge = session.get('2fa_totp_challenge')
            ok, msg = SuperadminTOTPService.verify_totp(
                user.user_id,
                totp_code,
                ip_address=request.remote_addr,
                consume_challenge=True,
                raw_challenge=raw_challenge,
                challenge_purpose='login',
                require_challenge=True,
            )
            if ok:
                fresh_user = User.query.get(user.user_id)
                if not _is_valid_active_superadmin_user(fresh_user):
                    session.clear()
                    flash('Invalid administrative credentials or insufficient privileges.', 'danger')
                    return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

                # Session fixation hardening: purge all pre-authentication session state before login_user()
                from app import stamp_superadmin_auth_session
                session.clear()
                login_user(fresh_user)
                stamp_superadmin_auth_session(session)
                flash(f'Welcome, {fresh_user.full_name}! Super Admin three-layer MFA session verified.', 'success')
                return _apply_no_store_headers(make_response(redirect(url_for('superadmin_panel.dashboard'))))

            flash(msg, 'danger')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_verify'))))

        return _apply_no_store_headers(make_response(render_template(
            'admin_panel/superadmin_totp_verify.html',
            mode='totp',
        )))

    @app.route('/admin/superadmin/totp/recovery', methods=['GET', 'POST'], endpoint='admin_panel.superadmin_totp_recovery')
    def superadmin_totp_recovery():
        user, err_resp = _validate_stage3_pending_session('totp_verify')
        if err_resp is not None:
            return err_resp

        if not SuperadminTOTPService.is_enrolled(user.user_id):
            session['2fa_pending_stage'] = 'totp_enrol'
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_enrol'))))

        if request.method == 'POST':
            recovery_code = request.form.get('recovery_code', '').strip()
            raw_challenge = session.get('2fa_totp_challenge')
            ok, msg = SuperadminTOTPService.verify_recovery_code(
                user.user_id,
                recovery_code,
                ip_address=request.remote_addr,
                consume_challenge=True,
                raw_challenge=raw_challenge,
                challenge_purpose='login',
                require_challenge=True,
            )
            if ok:
                fresh_user = User.query.get(user.user_id)
                if not _is_valid_active_superadmin_user(fresh_user):
                    session.clear()
                    flash('Invalid administrative credentials or insufficient privileges.', 'danger')
                    return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.admin_login'))))

                # Session fixation hardening: purge all pre-authentication session state before login_user()
                from app import stamp_superadmin_auth_session
                session.clear()
                login_user(fresh_user)
                stamp_superadmin_auth_session(session)
                flash(
                    f'Welcome, {fresh_user.full_name}! Single-use recovery code accepted. '
                    'Visit Authenticator Management if you need to replace your authenticator device.',
                    'warning',
                )
                return _apply_no_store_headers(make_response(redirect(url_for('superadmin_panel.dashboard'))))

            flash(msg, 'danger')
            return _apply_no_store_headers(make_response(redirect(url_for('admin_panel.superadmin_totp_recovery'))))

        return _apply_no_store_headers(make_response(render_template(
            'admin_panel/superadmin_totp_verify.html',
            mode='recovery',
        )))


    @app.route('/admin/', endpoint='admin_panel.dashboard')
    @admin_only
    def admin_dashboard_route():
        from app.models import Apartment
        from app.services import ApartmentService

        apartments = apt_service.get_all_active_apartments()
        pricing_categories = apt_service.get_category_showcase()
        all_apartments = Apartment.query.order_by(Apartment.apartment_id.asc()).all()
        room_readiness = {
            a.apartment_id: ApartmentService.get_room_publication_readiness(a)
            for a in all_apartments
        }
        incomplete_rooms_count = sum(
            1 for r in room_readiness.values() if r and not r['meets_minimum']
        )
        return render_template(
            'dashboard/admin_dashboard.html',
            apartments=apartments,
            pricing_categories=pricing_categories,
            all_apartments=all_apartments,
            room_readiness=room_readiness,
            incomplete_rooms_count=incomplete_rooms_count
        )

    @app.route('/admin/apartments/<int:apartment_id>/price', methods=['POST'], endpoint='admin_panel.update_apartment_price')
    @superadmin_only
    def update_price_route(apartment_id):
        is_ajax = (
            request.is_json
            or request.headers.get('Accept') == 'application/json'
            or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        )
        new_price = request.form.get('price_per_night')
        if new_price is None and request.is_json:
            payload_in = request.get_json(silent=True) or {}
            new_price = payload_in.get('price_per_night')

        apt, msg = apt_service.update_apartment_price(
            apartment_id,
            new_price,
            user_id=current_user.user_id,
            ip_address=request.remote_addr,
        )
        if is_ajax:
            if apt:
                return jsonify({'success': True, 'message': msg, 'price_per_night': float(apt.price_per_night)}), 200
            return jsonify({'success': False, 'message': msg}), 400
        if apt:
            flash(msg, 'success')
        else:
            flash(msg, 'danger')
        target = request.form.get('redirect_to', '').strip().lower()
        if target == 'superadmin':
            return redirect(url_for('superadmin_panel.dashboard'))
        return redirect(url_for('admin_panel.dashboard'))

    # -------------------------------------------------------------------------
    # ENTERPRISE COMMISSION MANAGEMENT ROUTES
    # -------------------------------------------------------------------------
    @app.route('/admin/commissions', methods=['GET'], endpoint='admin_panel.manage_commissions')
    @admin_permission_required(ADMIN_PERM_AGENTS)
    def manage_commissions():
        from app.models import Commission, CommissionAuditLog, Agent
        from app.services import CommissionService

        status_filter = request.args.get('status', '').strip().upper()
        search_query = request.args.get('search', '').strip()

        query = Commission.query
        if status_filter:
            query = query.filter_by(commission_status=status_filter)
        if search_query:
            query = query.filter(
                (Commission.commission_reference.like(f"%{search_query}%")) |
                (Commission.referral_code.like(f"%{search_query}%")) |
                (Commission.payment_reference.like(f"%{search_query}%"))
            )

        commissions = query.order_by(Commission.created_at.desc()).all()
        metrics = CommissionService.get_commission_metrics()
        agents = Agent.query.filter_by(status='active').all()

        return render_template(
            'admin/manage_commissions.html',
            commissions=commissions,
            metrics=metrics,
            agents=agents,
            status_filter=status_filter,
            search_query=search_query
        )

    @app.route('/admin/commissions/<int:commission_id>/status', methods=['POST'], endpoint='admin_panel.update_commission_status')
    @admin_permission_required(ADMIN_PERM_AGENTS)
    def update_commission_status_route(commission_id):
        from app.services import CommissionService

        new_status = request.form.get('status', '').strip().upper()
        remarks = request.form.get('remarks', '').strip()
        ip_addr = request.remote_addr
        user_agent = request.user_agent.string[:250] if request.user_agent else ''

        succ, msg = CommissionService.update_commission_status(
            commission_id=commission_id,
            new_status=new_status,
            performed_by_user_id=current_user.user_id,
            remarks=remarks,
            ip_address=ip_addr,
            device=user_agent
        )

        if succ:
            flash(msg, 'success')
        else:
            flash(msg, 'danger')
        return redirect(request.referrer or url_for('admin_panel.dashboard'))

    @app.route('/admin/commissions/manual', methods=['POST'], endpoint='admin_panel.create_manual_commission')
    @admin_permission_required(ADMIN_PERM_AGENTS)
    def create_manual_commission_route():
        from app.services import CommissionService

        agent_id = request.form.get('agent_id')
        amount = request.form.get('amount')
        comm_type = request.form.get('commission_type', 'BONUS')
        notes = request.form.get('notes', '').strip()

        comm, msg = CommissionService.create_manual_commission(
            agent_id=agent_id,
            amount=amount,
            commission_type=comm_type,
            notes=notes,
            performed_by_user_id=current_user.user_id
        )

        if comm:
            flash(msg, 'success')
        else:
            flash(msg, 'danger')
        return redirect(request.referrer or url_for('admin_panel.dashboard'))

    @app.route('/admin/commissions/export', methods=['GET'], endpoint='admin_panel.export_commissions')
    @admin_permission_required(ADMIN_PERM_AGENTS, audit_action='COMMISSIONS_EXPORT_REJECTED', activity_type='EXPORT_REJECTED')
    def export_commissions_route():
        import csv, io
        from flask import Response
        from app.models import Commission
        from app.services import AuditService

        commissions = Commission.query.order_by(Commission.created_at.desc()).all()

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            'Commission Ref', 'Booking ID', 'Agent Code', 'Payment Ref',
            'Booking Amount (NGN)', 'Discount (NGN)', 'Net Amount (NGN)',
            'Commission Rate (%)', 'Commission Amount (NGN)', 'Status',
            'Payment Provider', 'Generated At', 'Paid At'
        ])

        for c in commissions:
            writer.writerow([
                AuditService.sanitize_csv_cell(c.commission_reference),
                c.booking_id or 'N/A',
                AuditService.sanitize_csv_cell(c.referral_code),
                AuditService.sanitize_csv_cell(c.payment_reference),
                f"{float(c.booking_amount):.2f}",
                f"{float(c.discount_amount):.2f}",
                f"{float(c.net_booking_amount):.2f}",
                f"{float(c.commission_percentage):.2f}",
                f"{float(c.commission_amount):.2f}",
                AuditService.sanitize_csv_cell(c.commission_status),
                AuditService.sanitize_csv_cell(c.payment_provider),
                c.generated_at.strftime('%Y-%m-%d %H:%M:%S') if c.generated_at else '',
                c.paid_at.strftime('%Y-%m-%d %H:%M:%S') if c.paid_at else ''
            ])

        audit_recorded = AuditService.record_durable_audit_event(
            user_id=current_user.user_id,
            action='EXPORT_COMMISSIONS_CSV',
            activity_type='COMMISSIONS_EXPORT',
            module='AGENTS',
            description=(
                f"Acting officer #{current_user.user_id} ({current_user.full_name}) exported commissions CSV "
                f"({len(commissions)} record(s))."
            ),
            ip_address=request.remote_addr
        )
        if not audit_recorded:
            return audit_failure_response('commissions export', 'EXPORT_COMMISSIONS_CSV')

        output.seek(0)
        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment;filename=commission_report.csv'}
        )

    # -------------------------------------------------------------------------
    # ENTERPRISE BOOKINGS MANAGEMENT MODULE
    # -------------------------------------------------------------------------
    @app.route('/admin/bookings', methods=['GET'], endpoint='admin_panel.manage_bookings')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def manage_bookings():
        from datetime import datetime, timedelta
        from sqlalchemy import or_
        from app.models import Booking, Apartment, Payment, Receipt, Agent

        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 10, type=int)
        status_filter = request.args.get('status', '').strip().lower()
        payment_status_filter = request.args.get('payment_status', '').strip().upper()
        apartment_id_filter = request.args.get('apartment_id', type=int)
        search_query = request.args.get('search', '').strip()
        start_date = request.args.get('start_date', '').strip()
        end_date = request.args.get('end_date', '').strip()

        base_query = filter_bookings_for_corporate_isolation(Booking.query, current_user)
        query = base_query

        if status_filter and status_filter != 'all':
            query = query.filter(Booking.status.ilike(status_filter))

        if payment_status_filter and payment_status_filter != 'ALL':
            query = query.filter(Booking.payment_status.ilike(payment_status_filter))

        if apartment_id_filter:
            query = query.filter_by(apartment_id=apartment_id_filter)

        if search_query:
            query = query.filter(
                or_(
                    Booking.booking_ref.ilike(f"%{search_query}%"),
                    Booking.guest_name.ilike(f"%{search_query}%"),
                    Booking.guest_email.ilike(f"%{search_query}%"),
                    Booking.guest_phone.ilike(f"%{search_query}%"),
                    Booking.payment_reference.ilike(f"%{search_query}%")
                )
            )

        if start_date:
            try:
                s_dt = datetime.strptime(start_date, '%Y-%m-%d').date()
                query = query.filter(Booking.check_in >= s_dt)
            except ValueError:
                pass

        if end_date:
            try:
                e_dt = datetime.strptime(end_date, '%Y-%m-%d').date()
                query = query.filter(Booking.check_in <= e_dt)
            except ValueError:
                pass

        pagination = query.order_by(Booking.created_at.desc()).paginate(page=page, per_page=per_page, error_out=False)
        bookings = pagination.items

        # Real-time Metrics Calculation (RBAC-scoped; exclude unpaid bookings from collected revenue and caution held)
        all_b_query = base_query.all()
        total_bookings_count = len(all_b_query)
        confirmed_count = len([b for b in all_b_query if b.status in ['confirmed', 'CONFIRMED', 'checked_in', 'CHECKED_IN']])
        checked_in_count = len([b for b in all_b_query if b.status in ['checked_in', 'CHECKED_IN']])
        verified_pay_states = {'VERIFIED', 'PAID', 'SUCCESS'}
        total_room_revenue = sum(
            float(b.final_amount if b.final_amount is not None else (b.total_price or 0.0))
            for b in all_b_query
            if b.status in ['confirmed', 'CONFIRMED', 'checked_in', 'CHECKED_IN', 'checked_out', 'CHECKED_OUT']
            and (b.payment_status or '').strip().upper() in verified_pay_states
        )
        total_caution_held = sum(
            float(b.caution_fee or 50000.00)
            for b in all_b_query
            if b.status in ['confirmed', 'CONFIRMED', 'checked_in', 'CHECKED_IN']
            and (b.payment_status or '').strip().upper() in verified_pay_states
        )

        metrics = {
            'total_bookings': total_bookings_count,
            'confirmed_count': confirmed_count,
            'checked_in_count': checked_in_count,
            'total_room_revenue': total_room_revenue,
            'total_caution_held': total_caution_held
        }

        apartments = Apartment.query.all()

        return render_template(
            'admin/manage_bookings.html',
            bookings=bookings,
            pagination=pagination,
            metrics=metrics,
            apartments=apartments,
            status_filter=status_filter,
            payment_status_filter=payment_status_filter,
            apartment_id_filter=apartment_id_filter,
            search_query=search_query,
            start_date=start_date,
            end_date=end_date
        )

    # -------------------------------------------------------------------------
    # MANAGEMENT RESERVATIONS & CALENDAR AVAILABILITY API ENDPOINTS
    # -------------------------------------------------------------------------
    @app.route('/admin/api/apartments/<int:apartment_id>/calendar-availability', methods=['GET'], endpoint='admin_panel.api_calendar_availability')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def api_calendar_availability(apartment_id):
        from datetime import date, timedelta
        from app.models import Apartment, Booking, Availability

        apt = Apartment.query.get_or_404(apartment_id)
        today = date.today()
        calendar_data = []

        for i in range(30):
            curr_date = today + timedelta(days=i)
            
            # Check if date is booked by active reservation
            booked = Booking.query.filter(
                Booking.apartment_id == apartment_id,
                Booking.status.in_(['confirmed', 'CONFIRMED', 'active', 'ACTIVE', 'checked_in', 'CHECKED_IN']),
                Booking.check_in <= curr_date,
                Booking.check_out > curr_date
            ).first()

            # Check if date is blocked on Availability table
            blocked = Availability.query.filter_by(
                apartment_id=apartment_id,
                date=curr_date,
                status='blocked'
            ).first()

            if booked or blocked:
                st = 'booked' if booked else 'blocked'
                icon = '🔴 Booked' if booked else '🔴 Blocked'
            else:
                st = 'available'
                icon = '🟢 Available'

            calendar_data.append({
                'date': curr_date.strftime('%Y-%m-%d'),
                'day_label': curr_date.strftime('%b %d'),
                'status': st,
                'status_icon': icon
            })

        return jsonify({
            'apartment_id': apartment_id,
            'apartment_title': apt.title,
            'calendar': calendar_data
        })

    @app.route('/admin/bookings/management-reservation', methods=['POST'], endpoint='admin_panel.create_management_reservation')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def create_management_reservation_route():
        from datetime import datetime, date, timedelta
        from app.models import Apartment, Booking, Availability, AuditLog
        from app.services import BookingService, NotificationService

        apt_id = request.form.get('apartment_id', type=int)
        booking_type = request.form.get('booking_type', 'regular').strip().lower()
        company_name = request.form.get('company_name', '').strip()
        guest_name = request.form.get('guest_name', '').strip()
        guest_email = request.form.get('guest_email', '').strip()
        guest_phone = request.form.get('guest_phone', '').strip()
        guest_count = request.form.get('guest_count', 1, type=int)
        check_in_str = request.form.get('check_in', '').strip()
        check_out_str = request.form.get('check_out', '').strip()
        special_requests = request.form.get('special_requests', '').strip()

        try:
            check_in_dt = datetime.strptime(check_in_str, '%Y-%m-%d').date()
            check_out_dt = datetime.strptime(check_out_str, '%Y-%m-%d').date()
        except ValueError:
            flash("Invalid check-in or check-out date format.", "danger")
            return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

        if check_in_dt >= check_out_dt:
            flash("Check-out date must be after check-in date.", "danger")
            return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

        # Capture actor scalars before entering the fresh locked transaction
        actor_user_id = current_user.user_id
        actor_full_name = current_user.full_name

        # Construct full guest name / notes if Corporate Customer
        full_name = f"{company_name} / {guest_name}" if (booking_type == 'corporate' and company_name) else guest_name
        notes = f"[Corporate Reservation: {company_name}] {special_requests}" if (booking_type == 'corporate' and company_name) else special_requests

        # Atomic transaction: create_booking(commit=False) expires stale bookings first, resets any
        # clean read transaction, acquires Apartment row locks in canonical order, and flushes
        # without committing so the Apartment lock stays held through current-read conflict checks,
        # confirmation, Availability blocking, and AuditLog persistence.
        b_service = BookingService()
        try:
            booking, msg = b_service.create_booking(
                apartment_id=apt_id,
                check_in_date=check_in_dt,
                check_out_date=check_out_dt,
                guest_name=full_name,
                guest_email=guest_email,
                guest_phone=guest_phone,
                guest_count=guest_count,
                special_requests=notes,
                source='management_corporate' if booking_type == 'corporate' else 'management',
                commit=False
            )

            if not booking:
                db.session.rollback()
                flash(f"Reservation creation failed: {msg}", "danger")
                return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

            # Management reservations target the explicitly selected physical unit;
            # reject if the requested unit was unavailable and fell back to another unit.
            if apt_id and booking.apartment_id != apt_id:
                db.session.rollback()
                flash("Selected apartment is unavailable for the chosen dates.", "danger")
                return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

            # Lock Booking row in canonical Apartment -> Booking order and revalidate inventory
            # using locking current reads (for_update=True) for InnoDB REPEATABLE READ freshness.
            booking = db.session.query(Booking).filter_by(booking_id=booking.booking_id).with_for_update().first()
            has_conflict, conflict_reason = BookingService.has_inventory_conflict(
                apartment_id=booking.apartment_id,
                check_in_date=check_in_dt,
                check_out_date=check_out_dt,
                exclude_booking_id=booking.booking_id,
                include_pending=True,
                for_update=True
            )
            if has_conflict:
                db.session.rollback()
                flash(f"Selected dates are unavailable: {conflict_reason}", "danger")
                return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

            # Immediately Confirm Management Reservation within the same locked transaction
            booking.status = 'confirmed'
            booking.booking_status = 'Confirmed'
            booking.payment_status = 'VERIFIED'
            booking.verified_at = datetime.utcnow()

            # Block dates on Availability table for the ACTUAL assigned apartment unit
            assigned_apt_id = booking.apartment_id
            curr = check_in_dt
            while curr < check_out_dt:
                avail = Availability.query.filter_by(apartment_id=assigned_apt_id, date=curr).with_for_update().first()
                if not avail:
                    avail = Availability(apartment_id=assigned_apt_id, date=curr, status='booked')
                    db.session.add(avail)
                else:
                    avail.status = 'booked'
                curr += timedelta(days=1)

            # Audit Log in same atomic transaction
            audit = AuditLog(
                user_id=actor_user_id,
                action='CREATE_MANAGEMENT_RESERVATION',
                activity_type='MANAGEMENT_RESERVATION',
                module='RESERVATIONS',
                ip_address=request.remote_addr,
                description=f"Created {booking_type.upper()} reservation ({booking.booking_ref}) for {full_name} ({check_in_str} to {check_out_str})"
            )
            db.session.add(audit)
            db.session.commit()
        except Exception as e:
            db.session.rollback()
            flash(f"Reservation creation failed due to an internal error: {str(e)}", "danger")
            return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

        NotificationService.create_notification(
            portal='BOOKINGS',
            title=f"Management Reservation Created ({booking.booking_ref})",
            message=f"Admin {actor_full_name} created a {booking_type.upper()} reservation for {full_name}.",
            notification_type='BOOKING_MANAGEMENT_CREATED',
            related_type='Booking',
            related_id=booking.booking_id,
            action_url='/admin/bookings'
        )

        flash(f"Management Reservation ({booking.booking_ref}) created and confirmed successfully for {full_name}!", "success")
        return redirect(url_for('admin_panel.manage_bookings'))

    @app.route('/admin/bookings/block-dates', methods=['POST'], endpoint='admin_panel.block_property_dates')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def block_property_dates_route():
        from datetime import datetime, date, timedelta
        from app.models import Apartment, Availability, AuditLog, Booking
        from app.services import BookingService

        actor_user_id = current_user.user_id
        apt_id = request.form.get('apartment_id', type=int)
        check_in_str = request.form.get('check_in', '').strip()
        check_out_str = request.form.get('check_out', '').strip()
        reason = request.form.get('reason', 'Management Block').strip()

        try:
            check_in_dt = datetime.strptime(check_in_str, '%Y-%m-%d').date()
            check_out_dt = datetime.strptime(check_out_str, '%Y-%m-%d').date()
        except ValueError:
            flash("Invalid check-in or check-out date format.", "danger")
            return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

        if check_in_dt >= check_out_dt:
            flash("Check-out date must be after check-in date.", "danger")
            return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

        # Expire stale pending holds BEFORE locking Apartment so expiry commit cannot drop the lock
        BookingService().expire_stale_pending_bookings()

        try:
            # Start a fresh transaction before locking Apartment so InnoDB REPEATABLE READ
            # does not pin an older pre-lock snapshot.
            BookingService._reset_clean_read_transaction()

            # Lock target Apartment row in canonical order to serialize with booking & payment flows
            target_apt = db.session.query(Apartment).filter_by(apartment_id=apt_id).with_for_update().first()
            if not target_apt:
                db.session.rollback()
                flash("Selected apartment not found.", "danger")
                return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

            # Prevent overwriting active confirmed, checked-in, or unexpired pending reservations
            # using a locking current read in canonical Apartment -> Booking order.
            active_booking = (
                Booking.query.filter(
                    Booking.apartment_id == apt_id,
                    Booking.status.in_(['confirmed', 'CONFIRMED', 'active', 'ACTIVE', 'checked_in', 'CHECKED_IN', 'pending', 'PENDING']),
                    Booking.check_in < check_out_dt,
                    Booking.check_out > check_in_dt
                )
                .order_by(Booking.booking_id.asc())
                .with_for_update()
                .first()
            )
            if active_booking:
                db.session.rollback()
                flash(
                    f"Cannot block dates: Apartment #{apt_id} has an active or pending reservation ({active_booking.booking_ref}) during this period.",
                    "danger"
                )
                return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

            curr = check_in_dt
            count = 0
            while curr < check_out_dt:
                avail = Availability.query.filter_by(apartment_id=apt_id, date=curr).with_for_update().first()
                if not avail:
                    avail = Availability(apartment_id=apt_id, date=curr, status='blocked')
                    db.session.add(avail)
                else:
                    avail.status = 'blocked'
                curr += timedelta(days=1)
                count += 1

            audit = AuditLog(
                user_id=actor_user_id,
                action='BLOCK_PROPERTY_DATES',
                activity_type='DATE_BLOCKING',
                module='AVAILABILITY',
                ip_address=request.remote_addr,
                description=f"Blocked {count} date(s) for Apartment #{apt_id} ({check_in_str} to {check_out_str}). Reason: {reason}"
            )
            db.session.add(audit)
            db.session.commit()
        except Exception as e:
            db.session.rollback()
            flash(f"Failed to block dates: {str(e)}", "danger")
            return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

        flash(f"Successfully blocked {count} night(s) for Apartment #{apt_id}!", "success")
        return redirect(url_for('admin_panel.manage_bookings'))

    @app.route('/admin/bookings/<int:booking_id>/status', methods=['POST'], endpoint='admin_panel.update_booking_status')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def update_booking_status_route(booking_id):
        from datetime import datetime, timedelta
        from app.models import Apartment, Booking, Availability, Payment
        from app.services import BookingService, CommissionService
        from app.extensions import db

        # Lightweight apartment lookup first so locks are acquired in strict canonical
        # Apartment -> Booking order (prevents MySQL deadlocks with booking/payment paths).
        booking_apt_id = db.session.query(Booking.apartment_id).filter_by(booking_id=booking_id).scalar()
        if not booking_apt_id:
            flash('Booking record not found.', 'danger')
            return redirect(url_for('admin_panel.manage_bookings'))

        # Start a fresh InnoDB transaction before locking Apartment -> Booking so REPEATABLE READ
        # cannot pin an earlier pre-lock snapshot.
        BookingService._reset_clean_read_transaction()

        db.session.query(Apartment).filter_by(apartment_id=booking_apt_id).with_for_update().first()
        booking = db.session.query(Booking).filter_by(booking_id=booking_id).with_for_update().first()
        if not booking:
            db.session.rollback()
            flash('Booking record not found.', 'danger')
            return redirect(url_for('admin_panel.manage_bookings'))

        # Enforce corporate assignment isolation before any booking status mutation
        corp_ok, linked_enq = check_corporate_assignment_access(current_user, booking)
        if not corp_ok:
            db.session.rollback()
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='UPDATE_BOOKING_STATUS_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate booking status update attempt on Booking {booking.booking_ref} "
                    f"(CORP-{linked_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=linked_enq.enquiry_id,
                old_status=linked_enq.status,
                new_status=linked_enq.status,
            )
            return deny_protected_record_access('booking')

        b_ref = booking.booking_ref
        b_payment_status = booking.payment_status
        b_source = (booking.source or '').strip().lower()

        new_status = request.form.get('status', '').strip().lower()
        if new_status not in ['confirmed', 'checked_in', 'checked_out', 'cancelled', 'pending']:
            db.session.rollback()
            flash('Invalid booking status provided.', 'danger')
            return redirect(url_for('admin_panel.manage_bookings'))

        old_status = booking.status
        old_status_upper = (old_status or '').strip().upper()
        new_status_upper = new_status.upper()

        # Idempotent same-status no-op (prevents overwriting timestamps or re-triggering side effects)
        if old_status_upper == new_status_upper:
            db.session.rollback()
            flash(f"Booking {b_ref} is already in status '{new_status}'.", 'info')
            return redirect(url_for('admin_panel.manage_bookings'))

        # Terminal states cannot be revived or downgraded via ordinary status updates
        if old_status_upper in ('CANCELLED', 'CANCELED'):
            db.session.rollback()
            flash(f"Cannot change status of cancelled booking {b_ref}.", 'danger')
            return redirect(url_for('admin_panel.manage_bookings'))

        if old_status_upper in ('CHECKED_OUT', 'COMPLETED'):
            db.session.rollback()
            flash(f"Cannot downgrade or modify completed/checked-out booking {b_ref}.", 'danger')
            return redirect(url_for('admin_panel.manage_bookings'))

        # Evaluate ONLY genuinely verified payment evidence using locking current reads
        # in canonical Apartment -> Booking -> Payment order.
        # Uploaded bank-transfer proof alone is NEVER verified payment and must go through
        # the dedicated admin payment verification workflow (POST /admin/payments/<id>/verify).
        verified_payment = (
            Payment.query.filter(
                Payment.booking_id == booking.booking_id,
                Payment.status.in_(['verified', 'SUCCESS', 'paid', 'PAID']),
                Payment.verification_status == 'verified'
            )
            .order_by(Payment.created_at.desc())
            .with_for_update()
            .first()
        )
        pending_bank_proof = (
            Payment.query.filter(
                Payment.booking_id == booking.booking_id,
                Payment.payment_method == 'bank_transfer',
                Payment.status == 'pending',
                Payment.payment_proof_path.isnot(None)
            )
            .order_by(Payment.created_at.desc())
            .with_for_update()
            .first()
        )
        has_pending_bank_proof = pending_bank_proof is not None
        payment_status_upper = (b_payment_status or '').strip().upper()
        is_payment_verified = (
            verified_payment is not None
            or payment_status_upper in ('VERIFIED', 'PAID', 'SUCCESS')
        )

        # Enforce valid state transitions
        if new_status == 'pending':
            db.session.rollback()
            flash(f"Cannot downgrade booking {b_ref} from '{old_status}' to 'pending'.", 'danger')
            return redirect(url_for('admin_panel.manage_bookings'))

        elif new_status == 'confirmed':
            if old_status_upper == 'CHECKED_IN':
                db.session.rollback()
                flash(f"Cannot downgrade checked-in booking {b_ref} back to 'confirmed'.", 'danger')
                return redirect(url_for('admin_panel.manage_bookings'))

            if not is_payment_verified:
                db.session.rollback()
                if has_pending_bank_proof:
                    flash(
                        f"Cannot confirm booking {b_ref}: bank transfer proof has been uploaded "
                        f"but payment has not yet been verified. Please review the proof and click "
                        f"'Verify Payment Received' in the booking details modal.",
                        'danger'
                    )
                else:
                    flash(
                        f"Cannot confirm booking {b_ref}: no verified payment exists.",
                        'danger'
                    )
                return redirect(url_for('admin_panel.manage_bookings'))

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
                flash(f"Cannot confirm booking {b_ref}: {conflict_reason}", 'danger')
                return redirect(url_for('admin_panel.manage_bookings'))

            booking.status = 'confirmed'
            booking.booking_status = 'Confirmed'
            if not booking.verified_at:
                booking.verified_at = datetime.utcnow()

            # Ensure calendar dates are blocked
            curr_d = booking.check_in
            while curr_d < booking.check_out:
                avail = Availability.query.filter_by(apartment_id=booking.apartment_id, date=curr_d).with_for_update().first()
                if not avail:
                    db.session.add(Availability(apartment_id=booking.apartment_id, date=curr_d, status='booked'))
                else:
                    avail.status = 'booked'
                curr_d += timedelta(days=1)

        elif new_status == 'checked_in':
            from app.services import AuditService

            if old_status_upper not in ('CONFIRMED', 'ACTIVE'):
                db.session.rollback()
                flash(f"Cannot check in booking {b_ref}: booking must be confirmed first.", 'danger')
                return redirect(url_for('admin_panel.manage_bookings'))

            if not is_payment_verified:
                db.session.rollback()
                if b_source == 'corporate':
                    _record_admin_rejection_audit(
                        user_id=current_user.user_id,
                        action='CORPORATE_CHECKIN_REJECTED',
                        activity_type='BOOKING_STATUS_REJECTED',
                        module='CORPORATE',
                        description=f"Blocked check-in for unpaid corporate booking {b_ref} (payment_status='{b_payment_status}').",
                        ip_address=request.remote_addr
                    )
                flash(f"Cannot check in booking {b_ref}: payment has not been verified.", 'danger')
                return redirect(url_for('admin_panel.manage_bookings'))

            booking.status = 'checked_in'
            booking.booking_status = 'Checked In'
            if not booking.checked_in_at:
                booking.checked_in_at = datetime.utcnow()

            # Ensure calendar dates remain blocked
            curr_d = booking.check_in
            while curr_d < booking.check_out:
                avail = Availability.query.filter_by(apartment_id=booking.apartment_id, date=curr_d).with_for_update().first()
                if not avail:
                    db.session.add(Availability(apartment_id=booking.apartment_id, date=curr_d, status='booked'))
                else:
                    avail.status = 'booked'
                curr_d += timedelta(days=1)

            if b_source == 'corporate':
                AuditService.add_audit_log(
                    user_id=current_user.user_id,
                    action='CORPORATE_CHECK_IN',
                    activity_type='CORPORATE_BOOKING_STATUS',
                    module='CORPORATE',
                    ip_address=request.remote_addr,
                    description=f"Checked in corporate booking {b_ref}: status '{old_status}' -> 'checked_in'."
                )

        elif new_status == 'checked_out':
            from app.services import AuditService

            if old_status_upper != 'CHECKED_IN':
                db.session.rollback()
                flash(f"Cannot check out booking {b_ref}: guest must be checked in first.", 'danger')
                return redirect(url_for('admin_panel.manage_bookings'))

            if not is_payment_verified:
                db.session.rollback()
                flash(f"Cannot check out booking {b_ref}: payment has not been verified.", 'danger')
                return redirect(url_for('admin_panel.manage_bookings'))

            booking.status = 'checked_out'
            booking.booking_status = 'Checked Out'
            if not booking.checked_out_at:
                booking.checked_out_at = datetime.utcnow()

            # Trigger 7% agent referral commission only after eligible completed stay checkout
            if booking.agent_id and not booking.commission_generated:
                pay_ref = (
                    (booking.payment_reference or '').strip()
                    or (verified_payment.transaction_ref if verified_payment else None)
                    or (verified_payment.paystack_reference if verified_payment else None)
                    or f"TXN-{b_ref}"
                )
                CommissionService.generate_commission_for_booking(
                    booking_id=booking.booking_id,
                    payment_reference=pay_ref,
                    ip_address=request.remote_addr,
                    user_agent=request.user_agent.string[:250] if request.user_agent else ''
                )

            if b_source == 'corporate':
                AuditService.add_audit_log(
                    user_id=current_user.user_id,
                    action='CORPORATE_CHECK_OUT',
                    activity_type='CORPORATE_BOOKING_STATUS',
                    module='CORPORATE',
                    ip_address=request.remote_addr,
                    description=f"Checked out corporate booking {b_ref}: status '{old_status}' -> 'checked_out'."
                )

        elif new_status == 'cancelled':
            from app.models import CorporateEnquiry

            # Unify all corporate cancellations through BookingService.cancel_corporate_booking()
            # so RBAC, checked-in guards, inventory release, CorporateAuditLog, and AuditLog stay identical.
            if b_source == 'corporate':
                linked_enq = CorporateEnquiry.query.filter_by(booking_id=booking.booking_id).first()
                linked_enq_id = linked_enq.enquiry_id if linked_enq else None
                linked_enq_status = linked_enq.status if linked_enq else None
                can_access = (linked_enq is None) or _can_access_corporate_enquiry(linked_enq)
                db.session.rollback()

                if not can_access:
                    _record_admin_rejection_audit(
                        user_id=current_user.user_id,
                        action='CANCEL_CORPORATE_DENIED',
                        activity_type='SECURITY_RBAC_DENIAL',
                        module='SECURITY',
                        description=(
                            f"Denied unauthorised corporate booking cancellation for {b_ref} "
                            f"(CORP-{linked_enq_id}) via Bookings Portal by admin user #{current_user.user_id}."
                        ),
                        ip_address=request.remote_addr,
                        corporate_enquiry_id=linked_enq_id,
                        old_status=linked_enq_status,
                        new_status=linked_enq_status
                    )
                    flash('Access denied: You are not authorised to cancel this assigned corporate booking.', 'danger')
                    return redirect(url_for('admin_panel.manage_bookings'))

                ok, msg = BookingService().cancel_corporate_booking(
                    booking_id=booking_id,
                    actor_user_id=current_user.user_id,
                    allow_verified=True,
                    remarks=f"Cancelled corporate booking via Bookings Portal by {current_user.full_name}.",
                    ip_address=request.remote_addr
                )
                flash(msg, 'success' if ok else 'danger')
                return redirect(url_for('admin_panel.manage_bookings'))

            booking.status = 'cancelled'
            booking.booking_status = 'Cancelled'
            if payment_status_upper not in ('VERIFIED', 'PAID', 'SUCCESS', 'VERIFIED_CONFLICT'):
                booking.payment_status = 'CANCELLED'

            # Safe availability cleanup: release only 'booked' dates not covered by another active booking;
            # never delete management 'blocked' dates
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
                    booked_rows = (
                        Availability.query.filter_by(
                            apartment_id=booking.apartment_id,
                            date=curr_d,
                            status='booked'
                        )
                        .with_for_update()
                        .all()
                    )
                    for avail_row in booked_rows:
                        db.session.delete(avail_row)
                curr_d += timedelta(days=1)

        db.session.commit()
        flash(f"Booking {booking.booking_ref} status updated from '{old_status}' to '{new_status}' successfully.", 'success')
        return redirect(url_for('admin_panel.manage_bookings'))

    @app.route('/admin/payments/<int:payment_id>/verify', methods=['POST'], endpoint='admin_panel.verify_bank_transfer_payment')
    @admin_permission_required(ADMIN_PERM_PAYMENTS)
    def verify_bank_transfer_payment_route(payment_id):
        from app.models import AuditLog, CorporateEnquiry, Payment
        from app.services import PaymentService

        pay_service = PaymentService()
        payment_obj = Payment.query.get(payment_id)
        is_corporate_pay = bool(
            payment_obj
            and (
                (payment_obj.payment_method or '').strip().lower() == 'corporate_bank_transfer'
                or (payment_obj.payment_source or '').strip().lower() == 'corporate'
                or (payment_obj.booking and (payment_obj.booking.source or '').strip().lower() == 'corporate')
            )
        )

        if is_corporate_pay:
            linked_enq = (
                CorporateEnquiry.query.filter_by(booking_id=payment_obj.booking_id).first()
                if payment_obj.booking_id else None
            )
            if linked_enq and not is_active_superadmin(current_user) and linked_enq.assigned_to not in (None, current_user.user_id):
                _record_admin_rejection_audit(
                    user_id=current_user.user_id,
                    action='VERIFY_CORPORATE_PAYMENT_DENIED',
                    activity_type='SECURITY_RBAC_DENIAL',
                    module='SECURITY',
                    description=(
                        f"Denied unauthorised corporate payment verification attempt on Payment #{payment_id} "
                        f"(CORP-{linked_enq.enquiry_id}) by admin user #{current_user.user_id}."
                    ),
                    ip_address=request.remote_addr,
                    corporate_enquiry_id=linked_enq.enquiry_id,
                    old_status=linked_enq.status,
                    new_status=linked_enq.status
                )
                flash('Access denied: You are not authorised to verify payment for this assigned corporate booking.', 'danger')
                return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

            bank_ref = request.form.get('payment_reference')
            received_amount = request.form.get('received_amount')
            success, msg = pay_service.verify_payment(
                payment_id,
                current_user.user_id,
                bank_reference=bank_ref,
                received_amount=received_amount,
                ip_address=request.remote_addr
            )
            flash(msg, 'success' if success else 'danger')
            return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

        # Non-corporate verification records AuditLog atomically inside PaymentService.verify_payment()
        success, msg = pay_service.verify_payment(
            payment_id,
            current_user.user_id,
            ip_address=request.remote_addr
        )
        flash(msg, 'success' if success else 'danger')
        return redirect(request.referrer or url_for('admin_panel.manage_bookings'))

    @app.route('/admin/payments/<int:payment_id>/proof', methods=['GET'], endpoint='admin_panel.view_payment_proof')
    def view_payment_proof_admin_route(payment_id):
        import os
        import mimetypes
        from flask import Response
        from app.decorators import (
            is_authorized_admin_for_records,
            check_corporate_assignment_access,
            deny_unauthenticated_access,
            deny_protected_record_access,
        )
        from app.models import Payment
        from app.services import ApartmentService, PaymentService, AuditService

        if not current_user.is_authenticated:
            _record_admin_rejection_audit(
                user_id=None,
                action='PAYMENT_PROOF_ACCESS_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied unauthenticated admin payment proof retrieval on '{request.path}'.",
                ip_address=request.remote_addr
            )
            return deny_unauthenticated_access(message='Please log in as an authorised administrator to inspect payment evidence.')

        if not is_authorized_admin_for_records(current_user, require_manage_payments=True):
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='PAYMENT_PROOF_ACCESS_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied unauthorised payment proof retrieval on '{request.path}' by user #{current_user.user_id} "
                    f"(missing active Admin profile or can_manage_payments privilege)."
                ),
                ip_address=request.remote_addr
            )
            return deny_protected_record_access('payment proof')

        payment_obj = Payment.query.get(payment_id)
        if not payment_obj or not payment_obj.payment_proof_path:
            return Response(
                'Payment proof not found.',
                status=404,
                mimetype='text/plain',
                headers={'Cache-Control': 'private, no-store, no-cache, must-revalidate'}
            )

        # Enforce corporate enquiry assignment isolation for non-SuperAdmin administrators
        corp_ok, linked_enq = check_corporate_assignment_access(current_user, payment_obj.booking)
        if not corp_ok:
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='PAYMENT_PROOF_ACCESS_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate payment proof retrieval for Payment #{payment_id} "
                    f"(CORP-{linked_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=linked_enq.enquiry_id,
                old_status=linked_enq.status,
                new_status=linked_enq.status
            )
            return deny_protected_record_access('payment proof')

        # Fail closed with HTTP 503 if private persistent media storage is required and unavailable
        from app.storage import PrivateStorageError, get_storage_backend_name

        raw_proof_path = (payment_obj.payment_proof_path or '').strip().replace('\\', '/')
        backend_name = get_storage_backend_name()
        if raw_proof_path.startswith('private/payment_proofs/') and (
            (backend_name == 'local' and current_app.config.get('REQUIRE_PERSISTENT_MEDIA_VOLUME', False))
            or backend_name not in ('local', 's3')
        ):
            storage_read_ok, _ = ApartmentService.verify_persistent_media_storage(
                create_dirs=False,
                require_writable=False
            )
            if not storage_read_ok:
                return Response(
                    'Payment proof storage is temporarily unavailable.',
                    status=503,
                    mimetype='text/plain',
                    headers={
                        'Cache-Control': 'private, no-store, no-cache, must-revalidate',
                        'Pragma': 'no-cache',
                        'Expires': '0',
                        'X-Content-Type-Options': 'nosniff',
                    }
                )

        try:
            proof_bytes, mime_type, ext = PaymentService.read_payment_proof_bytes(payment_obj.payment_proof_path)
        except PrivateStorageError:
            return Response(
                'Payment proof storage is temporarily unavailable.',
                status=503,
                mimetype='text/plain',
                headers={
                    'Cache-Control': 'private, no-store, no-cache, must-revalidate',
                    'Pragma': 'no-cache',
                    'Expires': '0',
                    'X-Content-Type-Options': 'nosniff',
                }
            )
        except OSError:
            return Response(
                'Payment proof file could not be read.',
                status=404,
                mimetype='text/plain',
                headers={'Cache-Control': 'private, no-store, no-cache, must-revalidate'}
            )

        if proof_bytes is None:
            return Response(
                'Payment proof file is unavailable.',
                status=404,
                mimetype='text/plain',
                headers={
                    'Cache-Control': 'private, no-store, no-cache, must-revalidate',
                    'Pragma': 'no-cache',
                    'Expires': '0',
                    'X-Content-Type-Options': 'nosniff',
                }
            )

        booking_ref = payment_obj.booking.booking_ref if payment_obj.booking else 'N/A'
        perm_context = 'role=SuperAdmin' if getattr(current_user, 'is_superadmin', False) else 'permission=can_manage_payments'
        audit_recorded = AuditService.record_durable_audit_event(
            user_id=current_user.user_id,
            action='VIEW_PAYMENT_PROOF',
            activity_type='PAYMENT_EVIDENCE_ACCESS',
            module='PAYMENTS',
            description=(
                f"Acting officer #{current_user.user_id} ({current_user.full_name}) accessed payment proof "
                f"for Payment #{payment_obj.payment_id} (Booking {booking_ref}) under {perm_context}."
            ),
            ip_address=request.remote_addr
        )
        if not audit_recorded:
            return audit_failure_response('payment proof', 'VIEW_PAYMENT_PROOF')

        ext = ext or 'bin'
        disposition = 'attachment' if (ext == 'pdf' or mime_type == 'application/pdf') else 'inline'
        resp = Response(proof_bytes, status=200, mimetype=mime_type or 'application/octet-stream')
        resp.headers['Cache-Control'] = 'private, no-store, no-cache, must-revalidate'
        resp.headers['Pragma'] = 'no-cache'
        resp.headers['Expires'] = '0'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['Content-Security-Policy'] = "default-src 'none'"
        resp.headers['Content-Disposition'] = f'{disposition}; filename="payment_proof_{payment_obj.payment_id}.{ext}"'
        return resp

    @app.route('/admin/bookings/export', methods=['GET'], endpoint='admin_panel.export_bookings')
    @admin_permission_required(
        ADMIN_PERM_BOOKINGS,
        audit_action='BOOKINGS_EXPORT_REJECTED',
        activity_type='EXPORT_REJECTED'
    )
    def export_bookings():
        import csv
        import io
        from flask import Response
        from app.models import Booking
        from app.services import AuditService

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            'Booking Reference', 'Customer Name', 'Customer Email', 'Customer Phone',
            'Apartment Title', 'Check-in Date', 'Check-out Date', 'Nights',
            'Room Fee (NGN)', 'Discount (NGN)', 'Caution Fee (NGN)', 'Total Amount (NGN)',
            'Payment Status', 'Payment Review Status', 'Payment Reference', 'Booking Status', 'Referral Code', 'Created Date'
        ])

        bookings = (
            filter_bookings_for_corporate_isolation(Booking.query, current_user)
            .order_by(Booking.created_at.desc())
            .all()
        )
        for b in bookings:
            num_nights = (b.check_out - b.check_in).days if b.check_in and b.check_out else 1
            apt_title = b.apartment.title if b.apartment else 'N/A'
            ref_code = b.agent.agent_code if b.agent else 'None'
            review_flags = []
            for p in (b.payments or []):
                p_st = (p.status or '').strip().lower()
                v_st = (p.verification_status or '').strip().lower()
                if v_st in ('inventory_conflict', 'cancelled_conflict'):
                    review_flags.append(v_st)
                elif p_st == 'duplicate_charge' or v_st == 'duplicate_review':
                    review_flags.append('duplicate_charge')
            review_status = ', '.join(sorted(set(review_flags))) if review_flags else 'Normal'
            writer.writerow([
                AuditService.sanitize_csv_cell(b.booking_ref),
                AuditService.sanitize_csv_cell(b.guest_name or 'N/A'),
                AuditService.sanitize_csv_cell(b.guest_email or 'N/A'),
                AuditService.sanitize_csv_cell(b.guest_phone or 'N/A'),
                AuditService.sanitize_csv_cell(apt_title),
                b.check_in,
                b.check_out,
                num_nights,
                b.total_price or b.final_amount,
                b.discount_amount,
                b.caution_fee,
                b.total_amount,
                AuditService.sanitize_csv_cell(b.payment_status),
                AuditService.sanitize_csv_cell(review_status),
                AuditService.sanitize_csv_cell(b.payment_reference or 'N/A'),
                AuditService.sanitize_csv_cell(b.status),
                AuditService.sanitize_csv_cell(ref_code),
                b.created_at
            ])

        audit_recorded = AuditService.record_durable_audit_event(
            user_id=current_user.user_id,
            action='EXPORT_BOOKINGS_CSV',
            activity_type='BOOKINGS_EXPORT',
            module='BOOKINGS',
            description=f"Admin {current_user.full_name} exported bookings CSV report ({len(bookings)} record(s)).",
            ip_address=request.remote_addr
        )
        if not audit_recorded:
            return audit_failure_response('bookings export', 'EXPORT_BOOKINGS_CSV')

        output.seek(0)
        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment; filename=bookings_report.csv'}
        )

    # -------------------------------------------------------------------------
    # ENTERPRISE CORPORATE BOOKING REQUEST MANAGEMENT MODULE
    # -------------------------------------------------------------------------
    def _can_access_corporate_enquiry(enquiry):
        if not enquiry:
            return False
        if is_active_superadmin(current_user):
            return True
        return enquiry.assigned_to in (None, current_user.user_id)

    def _safe_csv_cell(value):
        from app.services import AuditService
        return AuditService.sanitize_csv_cell(value)

    @app.route('/admin/corporate', methods=['GET'], endpoint='admin_panel.manage_corporate')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def manage_corporate():
        from sqlalchemy import or_
        from app.models import CorporateEnquiry, CorporateQuote, User, Apartment, Role
        from app.services import BookingService

        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 10, type=int)
        status_filter = request.args.get('status', '').strip().lower()
        search_query = request.args.get('search', '').strip()
        assigned_filter = request.args.get('assigned_to', type=int)

        base_query = CorporateEnquiry.query

        # RBAC: Standard Admins see assigned/unassigned requests, SuperAdmin sees all
        if not is_active_superadmin(current_user):
            base_query = base_query.filter(
                or_(
                    CorporateEnquiry.assigned_to == current_user.user_id,
                    CorporateEnquiry.assigned_to.is_(None)
                )
            )

        query = base_query
        if status_filter and status_filter != 'all':
            query = query.filter(CorporateEnquiry.status.ilike(status_filter))

        if assigned_filter:
            query = query.filter_by(assigned_to=assigned_filter)

        if search_query:
            query = query.filter(
                or_(
                    CorporateEnquiry.company_name.ilike(f"%{search_query}%"),
                    CorporateEnquiry.contact_person.ilike(f"%{search_query}%"),
                    CorporateEnquiry.email.ilike(f"%{search_query}%"),
                    CorporateEnquiry.phone.ilike(f"%{search_query}%")
                )
            )

        pagination = query.order_by(CorporateEnquiry.created_at.desc()).paginate(page=page, per_page=per_page, error_out=False)
        enquiries = pagination.items

        # Real-time Metrics Calculation (RBAC-scoped; exclude unpaid bookings from collected revenue;
        # refundable caution fees are NEVER classified as accommodation revenue)
        visible_enquiries = base_query.all()
        verified_states = {'VERIFIED', 'PAID', 'SUCCESS'}
        verified_revenue = sum(
            float(e.booking.final_amount if (e.booking and e.booking.final_amount is not None) else (e.quoted_amount or 0.0))
            for e in visible_enquiries
            if (e.payment_status or '').strip().upper() in verified_states
            and (e.status or '').strip().lower() not in ('cancelled', 'canceled', 'rejected')
        )
        pending_payment_amount = sum(
            float(e.booking.total_amount if (e.booking and e.booking.total_amount is not None) else (e.total_amount or 0.0))
            for e in visible_enquiries
            if e.booking_id is not None
            and (e.payment_status or '').strip().upper() not in verified_states
            and (e.status or '').strip().lower() not in ('cancelled', 'canceled', 'rejected')
        )
        metrics = {
            'total_requests': len(visible_enquiries),
            'new_requests': len([e for e in visible_enquiries if e.status == 'new']),
            'under_review': len([e for e in visible_enquiries if e.status in ['under_review', 'quotation_sent']]),
            'awaiting_payment': len([e for e in visible_enquiries if e.status == 'awaiting_payment']),
            'completed': len([e for e in visible_enquiries if (e.payment_status or '').strip().upper() in verified_states]),
            'total_revenue': round(verified_revenue, 2),
            'pending_payment_amount': round(pending_payment_amount, 2)
        }

        admins = User.query.join(User.role).filter(Role.role_name.in_(['Admin', 'SuperAdmin'])).all()
        if not admins:
            admins = User.query.all()

        apartments = Apartment.query.filter_by(status='available').order_by(Apartment.apartment_id.asc()).all()
        mandatory_caution_fee = BookingService.resolve_mandatory_caution_fee()

        # Read-only per-enquiry availability summary, latest quote, and payment lookup for UI clarity
        enquiry_availability = {}
        enquiry_latest_quote = {}
        enquiry_payment_info = {}
        for e in enquiries:
            if e.check_in and e.check_out and e.check_in < e.check_out:
                enquiry_availability[e.enquiry_id] = apt_service.get_category_showcase(e.check_in, e.check_out)
            else:
                enquiry_availability[e.enquiry_id] = []

            latest_q = (
                CorporateQuote.query.filter_by(enquiry_id=e.enquiry_id)
                .order_by(CorporateQuote.created_at.desc(), CorporateQuote.quote_id.desc())
                .first()
            )
            enquiry_latest_quote[e.enquiry_id] = latest_q

            pending_pay = None
            verified_pay = None
            receipt_obj = None
            if e.booking:
                for p in (e.booking.payments or []):
                    p_st = (p.status or '').strip().lower()
                    v_st = (p.verification_status or '').strip().lower()
                    if p_st == 'verified' and v_st == 'verified':
                        verified_pay = p
                        if p.receipt:
                            receipt_obj = p.receipt
                    elif p_st == 'pending' and not pending_pay:
                        pending_pay = p
            enquiry_payment_info[e.enquiry_id] = {
                'pending_payment': pending_pay,
                'verified_payment': verified_pay,
                'receipt': receipt_obj
            }

        return render_template(
            'admin/manage_corporate.html',
            enquiries=enquiries,
            pagination=pagination,
            metrics=metrics,
            admins=admins,
            apartments=apartments,
            mandatory_caution_fee=mandatory_caution_fee,
            enquiry_availability=enquiry_availability,
            enquiry_latest_quote=enquiry_latest_quote,
            enquiry_payment_info=enquiry_payment_info,
            status_filter=status_filter,
            search_query=search_query,
            assigned_filter=assigned_filter
        )

    @app.route('/admin/corporate/availability', methods=['GET'], endpoint='admin_panel.corporate_availability')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def admin_corporate_availability_route():
        """
        Read-only administrative availability check for corporate stay dates.
        Reuses ApartmentService.get_category_showcase() and get_category_availability().
        """
        check_in_str = (request.args.get('check_in') or '').strip()
        check_out_str = (request.args.get('check_out') or '').strip()
        category_id = request.args.get('category_id', type=int)

        try:
            cin_dt = datetime.strptime(check_in_str, '%Y-%m-%d').date()
            cout_dt = datetime.strptime(check_out_str, '%Y-%m-%d').date()
        except ValueError:
            return jsonify({'success': False, 'message': 'Invalid check-in or check-out date format (YYYY-MM-DD).'}), 400

        if cin_dt >= cout_dt:
            return jsonify({'success': False, 'message': 'Check-out date must be after check-in date.'}), 400

        if category_id:
            avail_count, free_units = apt_service.get_category_availability(category_id, cin_dt, cout_dt)
            return jsonify({
                'success': True,
                'check_in': cin_dt.isoformat(),
                'check_out': cout_dt.isoformat(),
                'category_id': category_id,
                'available_units_count': avail_count,
                'units': [
                    {
                        'apartment_id': u.apartment_id,
                        'title': u.title,
                        'price_per_night': float(u.price_per_night or 0.0)
                    }
                    for u in free_units
                ]
            }), 200

        showcase = apt_service.get_category_showcase(cin_dt, cout_dt)
        return jsonify({
            'success': True,
            'check_in': cin_dt.isoformat(),
            'check_out': cout_dt.isoformat(),
            'categories': [
                {
                    'category_id': item['category_id'],
                    'name': item['name'],
                    'price_per_night': float(item['price_per_night'] or 0.0),
                    'total_units': item['total_units'],
                    'available_units_count': item['available_units_count'],
                    'is_available': item['is_available']
                }
                for item in showcase
            ]
        }), 200

    @app.route('/admin/corporate/<int:enquiry_id>/status', methods=['POST'], endpoint='admin_panel.update_corporate_status')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def update_corporate_status_route(enquiry_id):
        from app.models import CorporateEnquiry, CorporateAuditLog
        from app.services import AuditService, BookingService

        enquiry = CorporateEnquiry.query.get(enquiry_id)
        if not enquiry:
            flash('Corporate request record not found.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        new_status = request.form.get('status', '').strip().lower()
        remarks = request.form.get('remarks', '').strip()
        ip_addr = request.remote_addr
        old_status = enquiry.status or 'new'
        old_status_lower = old_status.strip().lower()

        if not _can_access_corporate_enquiry(enquiry):
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='CORPORATE_STATUS_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied unauthorised status update ('{old_status}' -> '{new_status}') on "
                    f"CORP-{enquiry_id} by admin user #{current_user.user_id}."
                ),
                ip_address=ip_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=old_status,
                new_status=old_status
            )
            flash('Access denied: You are not authorised to modify this assigned corporate request.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        allowed_statuses = {'new', 'under_review', 'quotation_sent', 'awaiting_payment', 'rejected', 'cancelled'}
        if new_status not in allowed_statuses:
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='CORPORATE_STATUS_REJECTED',
                activity_type='CORPORATE_STATUS_REJECTED',
                module='CORPORATE',
                description=(
                    f"Rejected invalid corporate status transition on CORP-{enquiry_id} "
                    f"('{old_status}' -> '{new_status}') by admin user #{current_user.user_id}."
                ),
                ip_address=ip_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=old_status,
                new_status=old_status
            )
            flash(
                "Invalid status transition. Use the Create Corporate Booking and Verify Bank Transfer workflows "
                "for booking confirmation and payment verification.",
                'danger'
            )
            return redirect(url_for('admin_panel.manage_corporate'))

        # Terminal enquiry states cannot be altered via direct status POST
        if old_status_lower in ('confirmed', 'cancelled', 'canceled', 'rejected'):
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='CORPORATE_STATUS_REJECTED',
                activity_type='CORPORATE_STATUS_REJECTED',
                module='CORPORATE',
                description=(
                    f"Rejected status overwrite on terminal corporate request CORP-{enquiry_id} "
                    f"('{old_status}' -> '{new_status}') by admin user #{current_user.user_id}."
                ),
                ip_address=ip_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=old_status,
                new_status=old_status
            )
            flash(
                f"Cannot modify status of corporate request #{enquiry_id} while in terminal status '{old_status}'.",
                'danger'
            )
            return redirect(url_for('admin_panel.manage_corporate'))

        # If enquiry already has a booking, ONLY safe cancellation is permitted via /status
        if enquiry.booking_id is not None:
            if new_status == 'cancelled':
                ok, msg = BookingService().cancel_corporate_booking(
                    booking_id=enquiry.booking_id,
                    actor_user_id=current_user.user_id,
                    allow_verified=False,
                    remarks=remarks or None,
                    ip_address=ip_addr
                )
                flash(msg, 'success' if ok else 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))

            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='CORPORATE_STATUS_REJECTED',
                activity_type='CORPORATE_STATUS_REJECTED',
                module='CORPORATE',
                description=(
                    f"Rejected status overwrite ('{old_status}' -> '{new_status}') on booked corporate request "
                    f"CORP-{enquiry_id} (booking_id={enquiry.booking_id}) by admin user #{current_user.user_id}."
                ),
                ip_address=ip_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=old_status,
                new_status=old_status
            )
            flash(
                f"Cannot change status of corporate request #{enquiry_id} to '{new_status}' because a booking already exists. "
                f"Use payment verification or safe cancellation workflows instead.",
                'danger'
            )
            return redirect(url_for('admin_panel.manage_corporate'))

        if old_status_lower == new_status:
            flash(f"Corporate request #{enquiry_id} is already in status '{new_status}'.", 'info')
            return redirect(url_for('admin_panel.manage_corporate'))

        try:
            enquiry.status = new_status
            if new_status == 'rejected':
                enquiry.rejected_by = current_user.user_id
                enquiry.rejection_reason = remarks

            audit = CorporateAuditLog(
                enquiry_id=enquiry_id,
                action=f"STATUS_CHANGE_{new_status.upper()}",
                old_status=old_status,
                new_status=new_status,
                performed_by=current_user.user_id,
                ip_address=ip_addr,
                remarks=remarks or f"Status updated from '{old_status}' to '{new_status}'"
            )
            db.session.add(audit)
            AuditService.add_audit_log(
                user_id=current_user.user_id,
                action=f"CORPORATE_STATUS_{new_status.upper()}",
                activity_type='CORPORATE_STATUS_CHANGE',
                module='CORPORATE',
                ip_address=ip_addr,
                description=(
                    f"Updated corporate request CORP-{enquiry_id} ('{enquiry.company_name}') "
                    f"status '{old_status}' -> '{new_status}'."
                    + (f" Remarks: {remarks}" if remarks else "")
                )
            )
            db.session.commit()
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"[CORPORATE] Failed status update for CORP-{enquiry_id}: {type(e).__name__}")
            flash('Failed to update corporate request status due to an internal error.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        flash(f"Corporate request #{enquiry_id} for '{enquiry.company_name}' updated to '{new_status}' successfully.", 'success')
        return redirect(url_for('admin_panel.manage_corporate'))

    @app.route('/admin/corporate/<int:enquiry_id>/assign', methods=['POST'], endpoint='admin_panel.assign_corporate')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def assign_corporate_route(enquiry_id):
        from app.models import CorporateEnquiry, CorporateAuditLog, User
        from app.services import AuditService

        enquiry = CorporateEnquiry.query.get(enquiry_id)
        if not enquiry:
            flash('Corporate request not found.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        old_status = enquiry.status or 'new'
        old_assignee_id = enquiry.assigned_to
        old_assignee_name = enquiry.assigned_admin.full_name if enquiry.assigned_admin else 'Unassigned'
        ip_addr = request.remote_addr

        if not _can_access_corporate_enquiry(enquiry):
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='CORPORATE_ASSIGN_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied unauthorised reassignment attempt on CORP-{enquiry_id} "
                    f"(currently assigned to '{old_assignee_name}') by admin user #{current_user.user_id}."
                ),
                ip_address=ip_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=old_status,
                new_status=old_status
            )
            flash('Access denied: You are not authorised to reassign this corporate request.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        raw_admin_id = (request.form.get('admin_id') or '').strip()
        if not raw_admin_id:
            if not current_user.is_superadmin:
                _record_admin_rejection_audit(
                    user_id=current_user.user_id,
                    action='CORPORATE_ASSIGN_REJECTED',
                    activity_type='CORPORATE_ASSIGNMENT_REJECTED',
                    module='CORPORATE',
                    description=(
                        f"Rejected blank/unassign attempt on CORP-{enquiry_id} by non-SuperAdmin user #{current_user.user_id}."
                    ),
                    ip_address=ip_addr,
                    corporate_enquiry_id=enquiry_id,
                    old_status=old_status,
                    new_status=old_status
                )
                flash('Please select a valid active administrator to assign this corporate request.', 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))
            admin_id = None
            assignee = None
        else:
            try:
                admin_id = int(raw_admin_id)
            except ValueError:
                _record_admin_rejection_audit(
                    user_id=current_user.user_id,
                    action='CORPORATE_ASSIGN_REJECTED',
                    activity_type='CORPORATE_ASSIGNMENT_REJECTED',
                    module='CORPORATE',
                    description=f"Rejected invalid admin_id '{raw_admin_id}' on CORP-{enquiry_id} by user #{current_user.user_id}.",
                    ip_address=ip_addr,
                    corporate_enquiry_id=enquiry_id,
                    old_status=old_status,
                    new_status=old_status
                )
                flash('Invalid administrator identifier supplied.', 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))

            assignee = User.query.get(admin_id)
            assignee_status = (getattr(assignee, 'status', None) or '').strip().lower() if assignee else ''
            assignee_admin_profile = getattr(assignee, 'admin_profile', None) if assignee else None
            assignee_profile_active = (assignee_admin_profile is None or assignee_admin_profile.is_active is not False)
            if not assignee or not getattr(assignee, 'is_admin', False) or assignee_status != 'active' or not assignee_profile_active:
                _record_admin_rejection_audit(
                    user_id=current_user.user_id,
                    action='CORPORATE_ASSIGN_REJECTED',
                    activity_type='CORPORATE_ASSIGNMENT_REJECTED',
                    module='CORPORATE',
                    description=(
                        f"Rejected assignment of CORP-{enquiry_id} to invalid/non-admin/inactive target user_id={admin_id} "
                        f"(existing assignee='{old_assignee_name}') by admin user #{current_user.user_id}."
                    ),
                    ip_address=ip_addr,
                    corporate_enquiry_id=enquiry_id,
                    old_status=old_status,
                    new_status=old_status
                )
                flash('Target user must be an active Administrator or SuperAdmin.', 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))

        new_assignee_name = assignee.full_name if assignee else 'Unassigned'
        try:
            enquiry.assigned_to = admin_id
            if enquiry.status == 'new' and admin_id is not None:
                enquiry.status = 'under_review'

            audit = CorporateAuditLog(
                enquiry_id=enquiry_id,
                action='ASSIGN_ADMIN',
                old_status=old_status,
                new_status=enquiry.status,
                performed_by=current_user.user_id,
                ip_address=ip_addr,
                remarks=(
                    f"Reassigned corporate request: assignee '{old_assignee_name}' (id={old_assignee_id}) "
                    f"-> '{new_assignee_name}' (id={admin_id}); status '{old_status}' -> '{enquiry.status}'."
                )
            )
            db.session.add(audit)
            AuditService.add_audit_log(
                user_id=current_user.user_id,
                action='ASSIGN_CORPORATE_ADMIN',
                activity_type='CORPORATE_ASSIGNMENT',
                module='CORPORATE',
                ip_address=ip_addr,
                description=(
                    f"Assigned CORP-{enquiry_id} ('{enquiry.company_name}'): "
                    f"assignee '{old_assignee_name}' (id={old_assignee_id}) -> '{new_assignee_name}' (id={admin_id}); "
                    f"status '{old_status}' -> '{enquiry.status}'."
                )
            )
            db.session.commit()
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"[CORPORATE] Failed admin assignment for CORP-{enquiry_id}: {type(e).__name__}")
            flash('Failed to assign corporate request due to an internal error.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        flash(f"Corporate request #{enquiry_id} assigned to '{new_assignee_name}' successfully.", 'success')
        return redirect(url_for('admin_panel.manage_corporate'))

    @app.route('/admin/corporate/<int:enquiry_id>/quote', methods=['POST'], endpoint='admin_panel.send_corporate_quote')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def send_corporate_quote_route(enquiry_id):
        import uuid
        from datetime import timedelta
        from app.models import CorporateEnquiry, CorporateQuote, CorporateAuditLog
        from app.services import AuditService, BookingService, EmailService

        enquiry = CorporateEnquiry.query.get(enquiry_id)
        if not enquiry:
            flash('Corporate request not found.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        old_status = enquiry.status or 'new'
        old_status_lower = old_status.strip().lower()
        ip_addr = request.remote_addr

        if not _can_access_corporate_enquiry(enquiry):
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='CORPORATE_QUOTE_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=f"Denied unauthorised quotation attempt on CORP-{enquiry_id} by admin user #{current_user.user_id}.",
                ip_address=ip_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=old_status,
                new_status=old_status
            )
            flash('Access denied: You are not authorised to quote this corporate request.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        # State guard: disallow creating/overwriting quotations once booked or in terminal state
        if enquiry.booking_id is not None or old_status_lower in ('confirmed', 'rejected', 'cancelled', 'canceled'):
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='CORPORATE_QUOTE_REJECTED',
                activity_type='CORPORATE_QUOTATION_REJECTED',
                module='CORPORATE',
                description=(
                    f"Rejected quotation attempt on CORP-{enquiry_id} "
                    f"(status='{old_status}', booking_id={enquiry.booking_id}) by admin user #{current_user.user_id}."
                ),
                ip_address=ip_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=old_status,
                new_status=old_status
            )
            flash(
                f"Cannot create or update a quotation for corporate request #{enquiry_id} "
                f"(status='{old_status}', booked={enquiry.booking_id is not None}).",
                'danger'
            )
            return redirect(url_for('admin_panel.manage_corporate'))

        raw_quote_caution = request.form.get('caution_fee')
        if raw_quote_caution is not None and str(raw_quote_caution).strip() != '':
            try:
                submitted_q_caution = round(float(raw_quote_caution), 2)
            except (TypeError, ValueError):
                _record_admin_rejection_audit(
                    user_id=current_user.user_id,
                    action='CORPORATE_QUOTE_REJECTED',
                    activity_type='CORPORATE_QUOTATION_REJECTED',
                    module='CORPORATE',
                    description=f"Rejected quotation on CORP-{enquiry_id}: invalid caution_fee format.",
                    ip_address=ip_addr,
                    corporate_enquiry_id=enquiry_id,
                    old_status=old_status,
                    new_status=old_status
                )
                flash('Invalid caution fee value supplied.', 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))
            if submitted_q_caution <= 0:
                _record_admin_rejection_audit(
                    user_id=current_user.user_id,
                    action='CORPORATE_QUOTE_REJECTED',
                    activity_type='CORPORATE_QUOTATION_REJECTED',
                    module='CORPORATE',
                    description=f"Rejected quotation on CORP-{enquiry_id}: attempted zero/negative caution fee waiver ({submitted_q_caution}).",
                    ip_address=ip_addr,
                    corporate_enquiry_id=enquiry_id,
                    old_status=old_status,
                    new_status=old_status
                )
                flash('A mandatory refundable caution fee is required for every corporate booking and cannot be waived or set to zero.', 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))

        try:
            amount = round(float(request.form.get('amount', 0)), 2)
            discount = round(float(request.form.get('discount', 0)), 2)
            valid_days = int(request.form.get('valid_days', 7))
        except (TypeError, ValueError):
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='CORPORATE_QUOTE_REJECTED',
                activity_type='CORPORATE_QUOTATION_REJECTED',
                module='CORPORATE',
                description=f"Rejected quotation on CORP-{enquiry_id}: invalid numeric amount/discount/valid_days.",
                ip_address=ip_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=old_status,
                new_status=old_status
            )
            flash('Invalid numeric value supplied for quotation amount, discount, or validity days.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        if amount <= 0 or discount < 0 or discount >= amount or valid_days < 1 or valid_days > 365:
            if amount <= 0:
                reason_q = 'Gross accommodation amount must be greater than zero.'
            elif discount < 0 or discount >= amount:
                reason_q = 'Negotiated accommodation discount must be zero or positive and strictly less than the gross accommodation amount.'
            else:
                reason_q = 'Quotation validity must be between 1 and 365 days.'
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='CORPORATE_QUOTE_REJECTED',
                activity_type='CORPORATE_QUOTATION_REJECTED',
                module='CORPORATE',
                description=f"Rejected quotation on CORP-{enquiry_id} (amount={amount}, discount={discount}, valid_days={valid_days}): {reason_q}",
                ip_address=ip_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=old_status,
                new_status=old_status
            )
            flash(reason_q, 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        room_type = (request.form.get('room_type') or 'Executive Suite').strip()[:100]
        terms = (request.form.get('terms') or 'Payment by bank transfer prior to check-in.').strip()
        priority_notes = (request.form.get('priority_notes') or '').strip()
        if priority_notes:
            terms = f"{terms}\nAgreed Priority Arrangements: {priority_notes}"
        send_email_flag = (request.form.get('send_email', '1').strip().lower() not in ('0', 'false', 'no'))

        final_amount = round(amount - discount, 2)
        caution_fee = BookingService.resolve_mandatory_caution_fee()
        total_payable = round(final_amount + caution_fee, 2)
        valid_until = datetime.utcnow().date() + timedelta(days=valid_days)

        prev_quoted = round(float(enquiry.quoted_amount or 0.0), 2)
        prev_caution = round(float(enquiry.caution_fee or 0.0), 2)
        prev_total = round(float(enquiry.total_amount or 0.0), 2)

        try:
            quote = CorporateQuote(
                enquiry_id=enquiry_id,
                created_by=current_user.user_id,
                quote_number=f"QT-THA-{uuid.uuid4().hex[:6].upper()}",
                amount=amount,
                discount=discount,
                final_amount=final_amount,
                room_type=room_type,
                terms=terms,
                valid_until=valid_until,
                status='draft',
                sent_at=None
            )
            db.session.add(quote)

            enquiry.quoted_amount = final_amount
            enquiry.caution_fee = caution_fee
            enquiry.total_amount = total_payable
            if enquiry.status == 'new':
                enquiry.status = 'under_review'

            db.session.flush()
            quote_id = quote.quote_id
            quote_number = quote.quote_number
            quote_summary = (
                f"Prepared quotation {quote_number} for CORP-{enquiry_id} ('{enquiry.company_name}'): "
                f"quoted_amount NGN {prev_quoted:,.2f} -> NGN {final_amount:,.2f}, "
                f"caution_fee NGN {prev_caution:,.2f} -> NGN {caution_fee:,.2f}, "
                f"total_amount NGN {prev_total:,.2f} -> NGN {total_payable:,.2f} "
                f"(Gross NGN {amount:,.2f}, Discount NGN {discount:,.2f}, Valid Until {valid_until})."
            )
            db.session.add(CorporateAuditLog(
                enquiry_id=enquiry_id,
                action='PREPARE_QUOTATION',
                old_status=old_status,
                new_status=enquiry.status,
                performed_by=current_user.user_id,
                ip_address=ip_addr,
                remarks=quote_summary
            ))
            AuditService.add_audit_log(
                user_id=current_user.user_id,
                action='PREPARE_CORPORATE_QUOTATION',
                activity_type='CORPORATE_QUOTATION',
                module='CORPORATE',
                ip_address=ip_addr,
                description=quote_summary
            )
            db.session.commit()
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"[CORPORATE] Failed to prepare quotation for CORP-{enquiry_id}: {type(e).__name__}")
            flash('Unable to generate corporate quotation due to an internal error.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        if send_email_flag:
            persisted_enq = CorporateEnquiry.query.get(enquiry_id)
            persisted_quote = CorporateQuote.query.get(quote_id)
            try:
                sent_ok, send_msg = EmailService.send_corporate_quotation_email(persisted_enq, persisted_quote)
            except Exception as mail_err:
                sent_ok = False
                send_msg = EmailService._sanitize_error(mail_err)
                current_app.logger.warning(
                    f"[EMAIL] Corporate quotation email error for CORP-{enquiry_id}: {send_msg}"
                )

            try:
                if sent_ok:
                    persisted_quote.status = 'sent'
                    persisted_quote.sent_at = datetime.utcnow()
                    prev_st = persisted_enq.status
                    if persisted_enq.status in ('new', 'under_review'):
                        persisted_enq.status = 'quotation_sent'
                    sent_desc = (
                        f"Quotation {quote_number} for CORP-{enquiry_id} accepted by SMTP provider "
                        f"for {persisted_enq.email} (status '{prev_st}' -> '{persisted_enq.status}')."
                    )
                    db.session.add(CorporateAuditLog(
                        enquiry_id=enquiry_id,
                        action='SEND_QUOTATION',
                        old_status=prev_st,
                        new_status=persisted_enq.status,
                        performed_by=current_user.user_id,
                        ip_address=ip_addr,
                        remarks=sent_desc
                    ))
                    AuditService.add_audit_log(
                        user_id=current_user.user_id,
                        action='SEND_CORPORATE_QUOTATION',
                        activity_type='CORPORATE_QUOTATION',
                        module='CORPORATE',
                        ip_address=ip_addr,
                        description=sent_desc
                    )
                    db.session.commit()
                    flash(
                        f"Quotation {quote_number} accepted by email provider for '{persisted_enq.company_name}' "
                        f"(Total Payable: ₦{total_payable:,.2f}, including mandatory ₦{caution_fee:,.2f} caution fee).",
                        'success'
                    )
                else:
                    persisted_quote.status = 'delivery_failed'
                    persisted_quote.sent_at = None
                    fail_desc = f"Quotation {quote_number} for CORP-{enquiry_id} saved but SMTP delivery failed."
                    db.session.add(CorporateAuditLog(
                        enquiry_id=enquiry_id,
                        action='SEND_QUOTATION_FAILED',
                        old_status=persisted_enq.status,
                        new_status=persisted_enq.status,
                        performed_by=current_user.user_id,
                        ip_address=ip_addr,
                        remarks=fail_desc
                    ))
                    AuditService.add_audit_log(
                        user_id=current_user.user_id,
                        action='SEND_CORPORATE_QUOTATION_FAILED',
                        activity_type='CORPORATE_QUOTATION',
                        module='CORPORATE',
                        ip_address=ip_addr,
                        description=fail_desc
                    )
                    db.session.commit()
                    flash(
                        f"Quotation {quote_number} was saved, but email delivery failed. "
                        f"Please retry or share the quotation details via WhatsApp/telephone.",
                        'warning'
                    )
            except Exception as upd_err:
                db.session.rollback()
                current_app.logger.error(f"[CORPORATE] Failed updating quotation status for CORP-{enquiry_id}: {type(upd_err).__name__}")
                flash(f"Quotation {quote_number} was saved, but status update encountered an error.", 'warning')
        else:
            flash(
                f"Quotation {quote_number} saved (not emailed). Total Payable: ₦{total_payable:,.2f} "
                f"(including mandatory ₦{caution_fee:,.2f} caution fee).",
                'success'
            )

        return redirect(url_for('admin_panel.manage_corporate'))

    @app.route('/admin/corporate/<int:enquiry_id>/convert', methods=['POST'], endpoint='admin_panel.convert_corporate_booking')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def convert_corporate_booking_route(enquiry_id):
        import uuid
        from datetime import timedelta
        from app.models import (
            AuditLog,
            Apartment,
            Availability,
            Booking,
            CorporateAuditLog,
            CorporateEnquiry,
            CorporateQuote,
            Payment,
        )
        from app.services import BookingService

        actor_user_id = current_user.user_id

        initial_enquiry = CorporateEnquiry.query.get(enquiry_id)
        if not initial_enquiry:
            flash('Corporate enquiry not found.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        if not _can_access_corporate_enquiry(initial_enquiry):
            _record_admin_rejection_audit(
                user_id=actor_user_id,
                action='CREATE_CORPORATE_BOOKING_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=f"Denied unauthorised corporate booking creation attempt on CORP-{enquiry_id} by admin user #{actor_user_id}.",
                ip_address=request.remote_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=initial_enquiry.status,
                new_status=initial_enquiry.status
            )
            flash('Access denied: You are not authorised to create a booking for this corporate enquiry.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        apt_id = request.form.get('apartment_id', type=int) or initial_enquiry.apartment_id
        if not apt_id:
            flash('Please select an available apartment unit before creating a corporate booking.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        if not initial_enquiry.check_in or not initial_enquiry.check_out or initial_enquiry.check_in >= initial_enquiry.check_out:
            flash('Corporate enquiry has invalid check-in or check-out dates.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        # Mandatory caution fee validation: reject any explicit zero/negative waiver attempt
        raw_caution = request.form.get('caution_fee')
        if raw_caution is not None and str(raw_caution).strip() != '':
            try:
                submitted_caution = round(float(raw_caution), 2)
            except (TypeError, ValueError):
                flash('Invalid caution fee value supplied.', 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))
            if submitted_caution <= 0:
                _record_admin_rejection_audit(
                    user_id=actor_user_id,
                    action='CREATE_CORPORATE_BOOKING_REJECTED',
                    activity_type='CORPORATE_BOOKING_REJECTED',
                    module='CORPORATE',
                    description=(
                        f"Rejected corporate booking creation on CORP-{enquiry_id}: "
                        f"attempted zero/negative caution fee waiver ({submitted_caution})."
                    ),
                    ip_address=request.remote_addr,
                    corporate_enquiry_id=enquiry_id,
                    old_status=initial_enquiry.status,
                    new_status=initial_enquiry.status
                )
                flash('A mandatory refundable caution fee is required for every corporate booking and cannot be waived or set to zero.', 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))

        mandatory_caution = BookingService.resolve_mandatory_caution_fee()

        # Negotiated gross accommodation amount & discount (NO arbitrary NGN 150,000 default)
        raw_gross = request.form.get('gross_amount')
        if raw_gross is None or str(raw_gross).strip() == '':
            raw_gross = request.form.get('amount')
        raw_discount = request.form.get('discount')

        latest_quote = (
            CorporateQuote.query.filter_by(enquiry_id=enquiry_id)
            .order_by(CorporateQuote.created_at.desc(), CorporateQuote.quote_id.desc())
            .first()
        )

        try:
            if raw_gross is not None and str(raw_gross).strip() != '':
                gross_amount = round(float(raw_gross), 2)
                discount_amount = round(float(raw_discount), 2) if (raw_discount is not None and str(raw_discount).strip() != '') else 0.00
            elif latest_quote and float(latest_quote.amount or 0) > 0:
                gross_amount = round(float(latest_quote.amount), 2)
                discount_amount = (
                    round(float(raw_discount), 2)
                    if (raw_discount is not None and str(raw_discount).strip() != '')
                    else round(float(latest_quote.discount or 0.0), 2)
                )
            elif initial_enquiry.quoted_amount is not None and float(initial_enquiry.quoted_amount) > 0:
                gross_amount = round(float(initial_enquiry.quoted_amount), 2)
                discount_amount = round(float(raw_discount), 2) if (raw_discount is not None and str(raw_discount).strip() != '') else 0.00
            else:
                flash('An explicitly negotiated gross accommodation amount greater than zero is required to create a corporate booking.', 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))
        except (TypeError, ValueError):
            flash('Invalid accommodation amount or discount format.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        if gross_amount <= 0:
            flash('Gross accommodation amount must be greater than zero.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))
        if discount_amount < 0 or discount_amount >= gross_amount:
            flash('Negotiated accommodation discount must be zero or positive and strictly less than the gross accommodation amount.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        net_accommodation = round(gross_amount - discount_amount, 2)
        discount_pct = round((discount_amount / gross_amount) * 100.0, 2) if gross_amount > 0 else 0.00
        total_payable = round(net_accommodation + mandatory_caution, 2)

        agreed_terms = (request.form.get('terms') or '').strip()
        priority_notes = (request.form.get('priority_notes') or '').strip()

        # Expire stale non-corporate pending holds BEFORE opening the locked booking transaction
        BookingService().expire_stale_pending_bookings()

        try:
            # Reset clean read transaction so InnoDB REPEATABLE READ starts fresh at lock acquisition
            BookingService._reset_clean_read_transaction()

            # Canonical lock order: Apartment -> CorporateEnquiry -> (Booking/Availability current reads)
            target_apt = db.session.query(Apartment).filter_by(apartment_id=apt_id).with_for_update().first()
            if not target_apt:
                db.session.rollback()
                flash('Selected apartment not found.', 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))

            enquiry = db.session.query(CorporateEnquiry).filter_by(enquiry_id=enquiry_id).with_for_update().first()
            if not enquiry:
                db.session.rollback()
                flash('Corporate enquiry not found.', 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))

            # Strict idempotency guard: prevent duplicate conversion or overwriting existing booking_id
            enquiry_status_raw = enquiry.status
            enquiry_status_lower = (enquiry_status_raw or '').strip().lower()
            if enquiry.booking_id is not None or enquiry_status_lower == 'confirmed':
                existing_booking = Booking.query.get(enquiry.booking_id) if enquiry.booking_id else None
                existing_ref = existing_booking.booking_ref if existing_booking else f"#{enquiry.booking_id}"
                db.session.rollback()
                flash(
                    f"Corporate request #{enquiry_id} already has reservation {existing_ref}.",
                    'info'
                )
                return redirect(url_for('admin_panel.manage_corporate'))

            # Explicit state guard: prevent converting rejected or cancelled enquiries
            if enquiry_status_lower in ('rejected', 'cancelled', 'canceled'):
                db.session.rollback()
                flash(
                    f"Cannot create corporate booking for request #{enquiry_id}: enquiry status is '{enquiry_status_raw}'.",
                    'danger'
                )
                return redirect(url_for('admin_panel.manage_corporate'))

            if not enquiry.check_in or not enquiry.check_out or enquiry.check_in >= enquiry.check_out:
                db.session.rollback()
                flash('Corporate enquiry has invalid check-in or check-out dates.', 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))

            has_conflict, conflict_reason = BookingService.has_inventory_conflict(
                apartment_id=apt_id,
                check_in_date=enquiry.check_in,
                check_out_date=enquiry.check_out,
                include_pending=True,
                for_update=True
            )
            if has_conflict:
                db.session.rollback()
                flash(f"Cannot create corporate booking: {conflict_reason}", 'danger')
                return redirect(url_for('admin_panel.manage_corporate'))

            # Combine negotiated terms/priority notes into the Booking special_requests (never mutating enquiry.special_requests)
            booking_notes_parts = []
            if enquiry.special_requests:
                booking_notes_parts.append(enquiry.special_requests.strip())
            if agreed_terms:
                booking_notes_parts.append(f"Agreed Payment Terms: {agreed_terms}")
            if priority_notes:
                booking_notes_parts.append(f"Negotiated Priority Arrangements: {priority_notes}")
            booking_special_requests = "\n".join(booking_notes_parts) if booking_notes_parts else None

            # Create Administratively Confirmed Corporate Booking with Payment Strictly PENDING
            booking = Booking(
                apartment_id=apt_id,
                agent_id=None,
                check_in=enquiry.check_in,
                check_out=enquiry.check_out,
                guest_count=enquiry.guest_count or 1,
                total_price=gross_amount,
                apartment_fee=gross_amount,
                discount_amount=discount_amount,
                discount_percentage=discount_pct,
                final_amount=net_accommodation,
                caution_fee_amount=mandatory_caution,
                caution_fee=mandatory_caution,
                total_amount=total_payable,
                payment_status='PENDING_PAYMENT',
                booking_status='Confirmed',
                booking_ref=f"THA-CORP-{uuid.uuid4().hex[:6].upper()}",
                status='confirmed',
                payment_reference=None,
                verified_at=None,
                guest_name=f"{enquiry.company_name} ({enquiry.contact_person})",
                guest_email=enquiry.email,
                guest_phone=enquiry.phone,
                special_requests=booking_special_requests,
                source='corporate'
            )
            db.session.add(booking)
            db.session.flush()

            # Create PENDING Corporate Bank-Transfer Payment (NO synthetic reference, NO receipt, NOT verified)
            payment = Payment(
                booking_id=booking.booking_id,
                amount=total_payable,
                payment_method='corporate_bank_transfer',
                payment_channel='bank_transfer',
                payment_gateway='corporate',
                payment_source='corporate',
                transaction_ref=None,
                paystack_reference=None,
                status='pending',
                verification_status='pending',
                verified_by=None,
                verified_at=None,
                notes=agreed_terms or None
            )
            db.session.add(payment)
            db.session.flush()

            # Protect Allocated Inventory on Availability Calendar
            curr_d = enquiry.check_in
            while curr_d < enquiry.check_out:
                avail = Availability.query.filter_by(apartment_id=apt_id, date=curr_d).with_for_update().first()
                if not avail:
                    db.session.add(Availability(apartment_id=apt_id, date=curr_d, status='booked'))
                else:
                    avail.status = 'booked'
                curr_d += timedelta(days=1)

            # Update Corporate Enquiry: booking created and awaiting bank-transfer verification
            old_enq_status = enquiry.status
            enquiry.booking_id = booking.booking_id
            enquiry.apartment_id = apt_id
            enquiry.quoted_amount = net_accommodation
            enquiry.caution_fee = mandatory_caution
            enquiry.total_amount = total_payable
            enquiry.payment_status = 'PENDING'
            enquiry.payment_reference = None
            enquiry.status = 'awaiting_payment'

            audit = CorporateAuditLog(
                enquiry_id=enquiry_id,
                action='CREATE_CORPORATE_BOOKING',
                old_status=old_enq_status,
                new_status='awaiting_payment',
                performed_by=actor_user_id,
                ip_address=request.remote_addr,
                remarks=(
                    f"Created corporate booking {booking.booking_ref} (Booking: Confirmed, Payment: PENDING_PAYMENT). "
                    f"Gross NGN {gross_amount:,.2f} - Discount NGN {discount_amount:,.2f} = Net NGN {net_accommodation:,.2f} "
                    f"+ Mandatory Caution NGN {mandatory_caution:,.2f} = Total Payable NGN {total_payable:,.2f}."
                )
            )
            db.session.add(audit)
            db.session.add(AuditLog(
                user_id=actor_user_id,
                action='CREATE_CORPORATE_BOOKING',
                activity_type='CORPORATE_BOOKING',
                module='CORPORATE',
                ip_address=request.remote_addr,
                description=(
                    f"Created corporate booking {booking.booking_ref} (CORP-{enquiry_id}) for '{enquiry.company_name}' "
                    f"(Total Payable: NGN {total_payable:,.2f}, Payment Status: PENDING_PAYMENT)."
                )
            ))
            booking_ref_created = booking.booking_ref
            company_name_created = enquiry.company_name
            db.session.commit()
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"[CORPORATE] Failed to create corporate booking for CORP-{enquiry_id}: {type(e).__name__}")
            flash('Failed to create corporate booking due to an internal error.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        flash(
            f"Corporate booking {booking_ref_created} created and confirmed for '{company_name_created}'. "
            f"Payment status is PENDING_PAYMENT (Total Payable: ₦{total_payable:,.2f}, including mandatory ₦{mandatory_caution:,.2f} caution fee). "
            f"Verify the bank transfer once funds arrive to generate the official receipt.",
            'success'
        )
        return redirect(url_for('admin_panel.manage_corporate'))

    @app.route('/admin/corporate/<int:enquiry_id>/verify-payment', methods=['POST'], endpoint='admin_panel.verify_corporate_payment')
    @admin_permission_required(ADMIN_PERM_PAYMENTS)
    def verify_corporate_payment_route(enquiry_id):
        from app.models import CorporateEnquiry, Payment
        from app.services import PaymentService

        enquiry = CorporateEnquiry.query.get(enquiry_id)
        if not enquiry:
            flash('Corporate enquiry not found.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        if not _can_access_corporate_enquiry(enquiry):
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='VERIFY_CORPORATE_PAYMENT_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=f"Denied unauthorised payment verification attempt on CORP-{enquiry_id} by admin user #{current_user.user_id}.",
                ip_address=request.remote_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=enquiry.status,
                new_status=enquiry.status
            )
            flash('Access denied: You are not authorised to verify payment for this corporate request.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        if not enquiry.booking_id:
            flash('Cannot verify payment: no corporate booking has been created for this enquiry yet.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        # Locate pending corporate bank-transfer payment (or already-verified payment for idempotency)
        target_payment = (
            Payment.query.filter_by(
                booking_id=enquiry.booking_id,
                payment_method='corporate_bank_transfer',
                status='pending'
            )
            .order_by(Payment.payment_id.desc())
            .first()
        )
        if not target_payment:
            target_payment = (
                Payment.query.filter_by(
                    booking_id=enquiry.booking_id,
                    payment_method='corporate_bank_transfer',
                    status='verified'
                )
                .order_by(Payment.payment_id.desc())
                .first()
            )
        if not target_payment:
            flash('No corporate bank-transfer payment record found for this booking.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        bank_ref = (request.form.get('payment_reference') or '').strip()
        received_amount = request.form.get('received_amount')

        ok, msg = PaymentService().verify_corporate_bank_transfer_payment(
            payment_id=target_payment.payment_id,
            verified_by_user_id=current_user.user_id,
            bank_reference=bank_ref,
            received_amount=received_amount,
            ip_address=request.remote_addr
        )
        flash(msg, 'success' if ok else 'danger')
        return redirect(url_for('admin_panel.manage_corporate'))

    @app.route('/admin/corporate/<int:enquiry_id>/cancel-booking', methods=['POST'], endpoint='admin_panel.cancel_corporate_booking')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def cancel_corporate_booking_route(enquiry_id):
        from app.models import CorporateEnquiry
        from app.services import AuditService, BookingService

        enquiry = CorporateEnquiry.query.get(enquiry_id)
        if not enquiry:
            flash('Corporate enquiry not found.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        if not _can_access_corporate_enquiry(enquiry):
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='CANCEL_CORPORATE_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=f"Denied unauthorised corporate cancellation attempt on CORP-{enquiry_id} by admin user #{current_user.user_id}.",
                ip_address=request.remote_addr,
                corporate_enquiry_id=enquiry_id,
                old_status=enquiry.status,
                new_status=enquiry.status
            )
            flash('Access denied: You are not authorised to cancel this corporate booking.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        if not enquiry.booking_id:
            flash('This corporate enquiry does not have an active booking to cancel.', 'warning')
            return redirect(url_for('admin_panel.manage_corporate'))

        remarks = (request.form.get('remarks') or '').strip() or None
        ok, msg = BookingService().cancel_corporate_booking(
            booking_id=enquiry.booking_id,
            actor_user_id=current_user.user_id,
            allow_verified=False,
            remarks=remarks,
            ip_address=request.remote_addr
        )
        flash(msg, 'success' if ok else 'danger')
        return redirect(url_for('admin_panel.manage_corporate'))

    @app.route('/admin/corporate/export', methods=['GET'], endpoint='admin_panel.export_corporate')
    @admin_permission_required(
        ADMIN_PERM_BOOKINGS,
        audit_action='CORPORATE_EXPORT_REJECTED',
        activity_type='EXPORT_REJECTED'
    )
    def export_corporate_route():
        import csv
        import io
        from flask import Response
        from sqlalchemy import or_
        from app.models import CorporateEnquiry
        from app.services import AuditService

        requested_assigned = request.args.get('assigned_to', type=int)
        if requested_assigned and not is_active_superadmin(current_user) and requested_assigned != current_user.user_id:
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='CORPORATE_EXPORT_REJECTED',
                activity_type='EXPORT_REJECTED',
                module='SECURITY',
                description=(
                    f"Rejected cross-admin corporate CSV export attempt by admin #{current_user.user_id} "
                    f"requesting assigned_to={requested_assigned}."
                ),
                ip_address=request.remote_addr
            )
            flash('Access denied: You cannot export corporate requests assigned to another administrator.', 'danger')
            return redirect(url_for('admin_panel.manage_corporate'))

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            'Request ID', 'Company Name', 'Contact Person', 'Email', 'Phone',
            'Check-in Date', 'Check-out Date', 'Nights', 'Guest Count', 'Suite Count',
            'Net Accommodation (NGN)', 'Mandatory Caution Fee (NGN)', 'Total Payable (NGN)',
            'Booking Ref', 'Booking Status', 'Payment Status', 'Payment Reference',
            'Assigned Admin', 'Submitted Date'
        ])

        query = CorporateEnquiry.query
        if not is_active_superadmin(current_user):
            query = query.filter(
                or_(
                    CorporateEnquiry.assigned_to == current_user.user_id,
                    CorporateEnquiry.assigned_to.is_(None)
                )
            )
        elif requested_assigned:
            query = query.filter_by(assigned_to=requested_assigned)

        enquiries = query.order_by(CorporateEnquiry.created_at.desc()).all()
        for e in enquiries:
            num_nights = (e.check_out - e.check_in).days if e.check_in and e.check_out else 1
            assigned_name = e.assigned_admin.full_name if e.assigned_admin else 'Unassigned'
            booking_ref = e.booking.booking_ref if e.booking else 'Unbooked'
            booking_status = e.booking.status if e.booking else e.status
            caution_val = float(e.caution_fee) if e.caution_fee is not None else 0.00
            writer.writerow([
                _safe_csv_cell(f"CORP-{e.enquiry_id}"),
                _safe_csv_cell(e.company_name),
                _safe_csv_cell(e.contact_person),
                _safe_csv_cell(e.email),
                _safe_csv_cell(e.phone),
                e.check_in,
                e.check_out,
                num_nights,
                e.guest_count,
                e.suite_count,
                f"{float(e.quoted_amount or 0):.2f}",
                f"{caution_val:.2f}",
                f"{float(e.total_amount or 0):.2f}",
                _safe_csv_cell(booking_ref),
                _safe_csv_cell(booking_status),
                _safe_csv_cell(e.payment_status),
                _safe_csv_cell(e.payment_reference or ''),
                _safe_csv_cell(assigned_name),
                e.created_at
            ])

        scope_label = 'all' if current_user.is_superadmin else 'assigned_or_unassigned'
        audit_recorded = AuditService.record_durable_audit_event(
            user_id=current_user.user_id,
            action='EXPORT_CORPORATE_CSV',
            activity_type='CORPORATE_EXPORT',
            module='CORPORATE',
            description=(
                f"Admin {current_user.full_name} exported corporate requests CSV "
                f"({len(enquiries)} record(s), scope='{scope_label}')."
            ),
            ip_address=request.remote_addr
        )
        if not audit_recorded:
            return audit_failure_response('corporate export', 'EXPORT_CORPORATE_CSV')

        output.seek(0)
        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment; filename=corporate_requests_report.csv'}
        )

    # -------------------------------------------------------------------------
    # ENTERPRISE AGENT REFERRAL MANAGEMENT MODULE
    # -------------------------------------------------------------------------
    @app.route('/admin/agents', methods=['GET'], endpoint='admin_panel.manage_agents')
    @admin_permission_required(ADMIN_PERM_AGENTS)
    def manage_agents():
        import uuid
        from datetime import datetime
        from sqlalchemy import or_
        from app.models import Agent, User, Commission, ReferralHistory, Booking

        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 10, type=int)
        status_filter = request.args.get('status', '').strip().lower()
        search_query = request.args.get('search', '').strip()

        query = Agent.query.join(User, Agent.user_id == User.user_id)

        if status_filter and status_filter != 'all':
            query = query.filter(Agent.status == status_filter)

        if search_query:
            query = query.filter(
                or_(
                    Agent.agent_code.ilike(f"%{search_query}%"),
                    User.full_name.ilike(f"%{search_query}%"),
                    User.email.ilike(f"%{search_query}%"),
                    User.phone.ilike(f"%{search_query}%")
                )
            )

        pagination = query.order_by(Agent.registration_date.desc()).paginate(page=page, per_page=per_page, error_out=False)
        agents = pagination.items

        # Real-time Agent Analytics Calculation
        all_agents = Agent.query.all()
        total_registered = len(all_agents)
        active_count = len([a for a in all_agents if a.status == 'active'])
        pending_count = len([a for a in all_agents if a.status == 'pending'])
        suspended_count = len([a for a in all_agents if a.status == 'suspended'])

        all_commissions = Commission.query.all()
        total_earned = sum(float(c.commission_amount) for c in all_commissions)
        total_paid = sum(float(c.commission_amount) for c in all_commissions if c.commission_status == 'PAID')
        total_outstanding = sum(float(c.commission_amount) for c in all_commissions if c.commission_status in ['PENDING', 'APPROVED'])

        all_referrals_count = ReferralHistory.query.count()

        metrics = {
            'total_registered': total_registered,
            'active_count': active_count,
            'pending_count': pending_count,
            'suspended_count': suspended_count,
            'total_earned': total_earned,
            'total_paid': total_paid,
            'total_outstanding': total_outstanding,
            'total_referrals_count': all_referrals_count
        }

        # Calculate per-agent performance metrics
        agent_stats = {}
        for a in agents:
            a_comms = Commission.query.filter_by(agent_id=a.agent_id).all()
            earned = sum(float(c.commission_amount) for c in a_comms)
            paid = sum(float(c.commission_amount) for c in a_comms if c.commission_status == 'PAID')
            pending = sum(float(c.commission_amount) for c in a_comms if c.commission_status in ['PENDING', 'APPROVED'])
            
            ref_clicks = ReferralHistory.query.filter_by(agent_id=a.agent_id).count()
            successful_bookings = len([b for b in a.bookings if b.status in ['confirmed', 'checked_in', 'checked_out']])
            revenue_generated = sum(float(b.final_amount or b.total_price) for b in a.bookings if b.status in ['confirmed', 'checked_in', 'checked_out'])

            conversion_rate = round((successful_bookings / ref_clicks * 100), 1) if ref_clicks > 0 else 0.0

            # Badge logic
            if successful_bookings >= 20:
                badge = 'PLATINUM'
            elif successful_bookings >= 10:
                badge = 'GOLD'
            elif successful_bookings >= 5:
                badge = 'SILVER'
            else:
                badge = 'BRONZE'

            agent_stats[a.agent_id] = {
                'earned': earned,
                'paid': paid,
                'pending': pending,
                'clicks': ref_clicks,
                'bookings_count': successful_bookings,
                'revenue': revenue_generated,
                'conversion_rate': conversion_rate,
                'badge': badge
            }

        return render_template(
            'admin/manage_agents.html',
            agents=agents,
            pagination=pagination,
            metrics=metrics,
            agent_stats=agent_stats,
            status_filter=status_filter,
            search_query=search_query
        )

    @app.route('/admin/agents/<int:agent_id>/status', methods=['POST'], endpoint='admin_panel.update_agent_status')
    @admin_permission_required(ADMIN_PERM_AGENTS)
    def update_agent_status_route(agent_id):
        from app.models import Agent
        from app.extensions import db

        agent = Agent.query.get(agent_id)
        if not agent:
            flash('Agent profile not found.', 'danger')
            return redirect(url_for('admin_panel.manage_agents'))

        new_status = request.form.get('status', '').strip().lower()
        if new_status not in ['active', 'suspended', 'pending']:
            flash('Invalid agent status.', 'danger')
            return redirect(url_for('admin_panel.manage_agents'))

        old_status = agent.status
        agent.status = new_status
        db.session.commit()

        flash(f"Agent '{agent.user.full_name}' status updated from '{old_status}' to '{new_status}' successfully.", 'success')
        return redirect(url_for('admin_panel.manage_agents'))

    @app.route('/admin/agents/<int:agent_id>/reset_code', methods=['POST'], endpoint='admin_panel.reset_agent_code')
    @admin_permission_required(ADMIN_PERM_AGENTS)
    def reset_agent_code_route(agent_id):
        import uuid
        from app.models import Agent
        from app.extensions import db

        agent = Agent.query.get(agent_id)
        if not agent:
            flash('Agent profile not found.', 'danger')
            return redirect(url_for('admin_panel.manage_agents'))

        old_code = agent.agent_code
        new_code = f"AGT-THA-{uuid.uuid4().hex[:6].upper()}"
        agent.agent_code = new_code
        db.session.commit()

        flash(f"Referral Code for agent '{agent.user.full_name}' reset from '{old_code}' to '{new_code}' successfully.", 'success')
        return redirect(url_for('admin_panel.manage_agents'))

    @app.route('/admin/agents/<int:agent_id>/delete', methods=['POST'], endpoint='admin_panel.delete_agent')
    @admin_permission_required(ADMIN_PERM_AGENTS)
    def delete_agent_route(agent_id):
        from app.models import Agent
        from app.extensions import db

        if not is_active_superadmin(current_user):
            flash('Unauthorized. Only Super Admin can delete agent profiles.', 'danger')
            return redirect(url_for('admin_panel.manage_agents'))

        agent = Agent.query.get(agent_id)
        if not agent:
            flash('Agent profile not found.', 'danger')
            return redirect(url_for('admin_panel.manage_agents'))

        agent_name = agent.user.full_name
        agent.status = 'suspended'
        db.session.delete(agent)
        db.session.commit()

        flash(f"Agent '{agent_name}' deleted permanently by SuperAdmin.", 'warning')
        return redirect(url_for('admin_panel.manage_agents'))

    @app.route('/admin/agents/export', methods=['GET'], endpoint='admin_panel.export_agents')
    @admin_permission_required(ADMIN_PERM_AGENTS, audit_action='AGENTS_EXPORT_REJECTED', activity_type='EXPORT_REJECTED')
    def export_agents_route():
        import csv
        import io
        from flask import Response
        from app.models import Agent, Commission
        from app.services import AuditService

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            'Agent ID', 'Full Name', 'Referral Code', 'Email', 'Phone',
            'Bank Name', 'Account Number', 'Status', 'Total Referrals',
            'Successful Bookings', 'Total Earnings (NGN)', 'Commission Paid (NGN)',
            'Outstanding Balance (NGN)', 'Registration Date'
        ])

        agents = Agent.query.order_by(Agent.registration_date.desc()).all()
        for a in agents:
            a_comms = Commission.query.filter_by(agent_id=a.agent_id).all()
            earned = sum(float(c.commission_amount) for c in a_comms)
            paid = sum(float(c.commission_amount) for c in a_comms if c.commission_status == 'PAID')
            pending = sum(float(c.commission_amount) for c in a_comms if c.commission_status in ['PENDING', 'APPROVED'])
            succ_b = len([b for b in a.bookings if b.status in ['confirmed', 'checked_in', 'checked_out']])

            writer.writerow([
                f"AGT-{a.agent_id}",
                AuditService.sanitize_csv_cell(a.user.full_name if a.user else 'N/A'),
                AuditService.sanitize_csv_cell(a.agent_code),
                AuditService.sanitize_csv_cell(a.user.email if a.user else 'N/A'),
                AuditService.sanitize_csv_cell(a.user.phone if a.user else 'N/A'),
                AuditService.sanitize_csv_cell(a.bank_name or 'N/A'),
                AuditService.sanitize_csv_cell(a.account_number or 'N/A'),
                AuditService.sanitize_csv_cell(a.status),
                len(a.bookings),
                succ_b,
                f"{earned:.2f}",
                f"{paid:.2f}",
                f"{pending:.2f}",
                a.registration_date
            ])

        audit_recorded = AuditService.record_durable_audit_event(
            user_id=current_user.user_id,
            action='EXPORT_AGENTS_CSV',
            activity_type='AGENTS_EXPORT',
            module='AGENTS',
            description=(
                f"Acting officer #{current_user.user_id} ({current_user.full_name}) exported agents CSV "
                f"({len(agents)} record(s))."
            ),
            ip_address=request.remote_addr
        )
        if not audit_recorded:
            return audit_failure_response('agents export', 'EXPORT_AGENTS_CSV')

        output.seek(0)
        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment; filename=agent_referrals_report.csv'}
        )

    # -------------------------------------------------------------------------
    # ENTERPRISE REVIEW MANAGEMENT MODULE
    # -------------------------------------------------------------------------
    @app.route('/admin/reviews', methods=['GET'], endpoint='admin_panel.manage_reviews')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def manage_reviews():
        from sqlalchemy import or_
        from app.models import Booking, Review, Apartment, AuditLog

        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 10, type=int)
        status_filter = request.args.get('status', '').strip().lower()
        rating_filter = request.args.get('rating', type=int)
        apartment_filter = request.args.get('apartment_id', type=int)
        search_query = request.args.get('search', '').strip()

        base_review_query = filter_bookings_for_corporate_isolation(
            Review.query.join(Booking), current_user
        )
        query = base_review_query

        if status_filter and status_filter != 'all':
            if status_filter == 'published':
                query = query.filter(Review.is_public == True)
            elif status_filter == 'hidden':
                query = query.filter(Review.is_public == False)
            else:
                query = query.filter(Review.status.ilike(status_filter))

        if rating_filter:
            query = query.filter(Review.rating == rating_filter)

        if apartment_filter:
            query = query.filter(Review.apartment_id == apartment_filter)

        if search_query:
            query = query.filter(
                or_(
                    Review.title.ilike(f"%{search_query}%"),
                    Review.comment.ilike(f"%{search_query}%")
                )
            )

        pagination = query.order_by(Review.created_at.desc()).paginate(page=page, per_page=per_page, error_out=False)
        reviews = pagination.items

        # Real-time Metrics Calculation (corporate-isolated, same authorised dataset)
        all_reviews = base_review_query.all()
        total_reviews = len(all_reviews)
        published_reviews = len([r for r in all_reviews if r.is_public])
        hidden_reviews = len([r for r in all_reviews if not r.is_public])
        pending_reviews = len([r for r in all_reviews if r.status == 'pending'])
        reported_reviews = len([r for r in all_reviews if r.status == 'reported'])
        avg_rating = round(sum(r.rating for r in all_reviews) / total_reviews, 1) if total_reviews > 0 else 5.0

        metrics = {
            'total_reviews': total_reviews,
            'published_reviews': published_reviews,
            'hidden_reviews': hidden_reviews,
            'pending_reviews': pending_reviews,
            'reported_reviews': reported_reviews,
            'avg_rating': avg_rating
        }

        apartments = Apartment.query.all()

        return render_template(
            'admin/manage_reviews.html',
            reviews=reviews,
            pagination=pagination,
            metrics=metrics,
            apartments=apartments,
            status_filter=status_filter,
            rating_filter=rating_filter,
            apartment_filter=apartment_filter,
            search_query=search_query
        )

    @app.route('/admin/reviews/<int:review_id>/toggle_visibility', methods=['POST'], endpoint='admin_panel.toggle_review_visibility')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def toggle_review_visibility_route(review_id):
        from app.models import Review, AuditLog
        from app.extensions import db

        review = Review.query.get(review_id)
        if not review:
            flash('Review record not found.', 'danger')
            return redirect(url_for('admin_panel.manage_reviews'))

        corp_ok, linked_enq = check_corporate_assignment_access(current_user, review.booking)
        if not corp_ok:
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='REVIEW_MODERATION_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate review visibility toggle on Review #{review_id} "
                    f"(CORP-{linked_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=linked_enq.enquiry_id,
                old_status=linked_enq.status,
                new_status=linked_enq.status
            )
            return deny_protected_record_access('review')

        review.is_public = not review.is_public
        review.status = 'published' if review.is_public else 'hidden'

        action_name = 'RESTORE_REVIEW_VISIBILITY' if review.is_public else 'HIDE_REVIEW_VISIBILITY'
        audit = AuditLog(
            user_id=current_user.user_id,
            activity_type='REVIEW_MODERATION',
            description=f"Review #{review_id} visibility set to {'Public' if review.is_public else 'Hidden'}",
            module='REVIEWS',
            action=action_name,
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()

        status_msg = 'restored to public view' if review.is_public else 'hidden from public view (retained in database)'
        flash(f"Review #{review_id} {status_msg} successfully.", 'success')
        return redirect(url_for('admin_panel.manage_reviews'))

    @app.route('/admin/reviews/<int:review_id>/status', methods=['POST'], endpoint='admin_panel.update_review_status')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def update_review_status_route(review_id):
        from app.models import Review, AuditLog
        from app.extensions import db

        review = Review.query.get(review_id)
        if not review:
            flash('Review not found.', 'danger')
            return redirect(url_for('admin_panel.manage_reviews'))

        corp_ok, linked_enq = check_corporate_assignment_access(current_user, review.booking)
        if not corp_ok:
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='REVIEW_MODERATION_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate review moderation on '{request.path}' "
                    f"(Review #{review_id}, CORP-{linked_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=linked_enq.enquiry_id,
                old_status=linked_enq.status,
                new_status=linked_enq.status
            )
            return deny_protected_record_access('review')

        new_status = request.form.get('status', '').strip().lower()
        old_status = review.status
        review.status = new_status

        if new_status in ['published', 'approved']:
            review.is_public = True
        elif new_status in ['hidden', 'archived', 'reported']:
            review.is_public = False

        audit = AuditLog(
            user_id=current_user.user_id,
            activity_type='REVIEW_STATUS_UPDATE',
            description=f"Review #{review_id} status changed from '{old_status}' to '{new_status}'",
            module='REVIEWS',
            action=f"SET_STATUS_{new_status.upper()}",
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()

        flash(f"Review #{review_id} status updated to '{new_status}' successfully.", 'success')
        return redirect(url_for('admin_panel.manage_reviews'))

    @app.route('/admin/reviews/<int:review_id>/reply', methods=['POST'], endpoint='admin_panel.reply_to_review')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def reply_to_review_route(review_id):
        from datetime import datetime
        from app.models import Review, ReviewResponse, AuditLog
        from app.extensions import db

        review = Review.query.get(review_id)
        if not review:
            flash('Review not found.', 'danger')
            return redirect(url_for('admin_panel.manage_reviews'))

        corp_ok, linked_enq = check_corporate_assignment_access(current_user, review.booking)
        if not corp_ok:
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='REVIEW_MODERATION_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate review moderation on '{request.path}' "
                    f"(Review #{review_id}, CORP-{linked_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=linked_enq.enquiry_id,
                old_status=linked_enq.status,
                new_status=linked_enq.status
            )
            return deny_protected_record_access('review')

        response_text = request.form.get('response', '').strip()
        if not response_text:
            flash('Response text cannot be empty.', 'warning')
            return redirect(url_for('admin_panel.manage_reviews'))

        if review.response:
            review.response.response = response_text
            review.response.admin_id = current_user.user_id
            review.response.created_at = datetime.utcnow()
        else:
            rr = ReviewResponse(
                review_id=review_id,
                admin_id=current_user.user_id,
                response=response_text
            )
            db.session.add(rr)

        audit = AuditLog(
            user_id=current_user.user_id,
            activity_type='REVIEW_RESPONSE',
            description=f"Admin replied to Review #{review_id}",
            module='REVIEWS',
            action='POST_REVIEW_RESPONSE',
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()

        flash(f"Official response posted for Review #{review_id} successfully!", 'success')
        return redirect(url_for('admin_panel.manage_reviews'))

    @app.route('/admin/reviews/export', methods=['GET'], endpoint='admin_panel.export_reviews')
    @admin_permission_required(ADMIN_PERM_BOOKINGS, audit_action='REVIEWS_EXPORT_REJECTED', activity_type='EXPORT_REJECTED')
    def export_reviews_route():
        import csv
        import io
        from flask import Response
        from app.models import Booking, Review
        from app.services import AuditService

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            'Review ID', 'Booking Reference', 'Customer Name', 'Customer Email',
            'Apartment Title', 'Rating', 'Title', 'Comment',
            'Is Visible Publicly', 'Status', 'Submitted Date'
        ])

        reviews = (
            filter_bookings_for_corporate_isolation(Review.query.join(Booking), current_user)
            .order_by(Review.created_at.desc())
            .all()
        )
        for r in reviews:
            c_name = r.user.full_name if r.user else 'Guest'
            c_email = r.user.email if r.user else 'N/A'
            b_ref = r.booking.booking_ref if r.booking else 'N/A'
            apt_title = r.apartment.title if r.apartment else 'N/A'

            writer.writerow([
                f"REV-{r.review_id}",
                AuditService.sanitize_csv_cell(b_ref),
                AuditService.sanitize_csv_cell(c_name),
                AuditService.sanitize_csv_cell(c_email),
                AuditService.sanitize_csv_cell(apt_title),
                r.rating,
                AuditService.sanitize_csv_cell(r.title or ''),
                AuditService.sanitize_csv_cell(r.comment or ''),
                'Yes' if r.is_public else 'No',
                AuditService.sanitize_csv_cell(r.status),
                r.created_at
            ])

        audit_recorded = AuditService.record_durable_audit_event(
            user_id=current_user.user_id,
            action='EXPORT_REVIEWS_CSV',
            activity_type='REVIEWS_EXPORT',
            module='REVIEWS',
            description=(
                f"Acting officer #{current_user.user_id} ({current_user.full_name}) exported reviews CSV "
                f"({len(reviews)} record(s))."
            ),
            ip_address=request.remote_addr
        )
        if not audit_recorded:
            return audit_failure_response('reviews export', 'EXPORT_REVIEWS_CSV')

        output.seek(0)
        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment; filename=customer_reviews_report.csv'}
        )

    # -------------------------------------------------------------------------
    # ENTERPRISE ROOM INSPECTION & CAUTION FEE REFUND MODULE
    # -------------------------------------------------------------------------
    @app.route('/admin/inspections', methods=['GET'], endpoint='admin_panel.manage_inspections')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def manage_inspections():
        from sqlalchemy import or_
        from app.models import Inspection, Refund, Booking, AuditLog

        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 10, type=int)
        status_filter = request.args.get('status', '').strip().lower()
        search_query = request.args.get('search', '').strip()

        base_insp_query = filter_bookings_for_corporate_isolation(
            Inspection.query.join(Booking), current_user
        )
        query = base_insp_query

        if status_filter and status_filter != 'all':
            query = query.filter(Inspection.approval_status == status_filter)

        if search_query:
            query = query.filter(
                or_(
                    Booking.booking_ref.ilike(f"%{search_query}%"),
                    Booking.guest_name.ilike(f"%{search_query}%"),
                    Booking.guest_email.ilike(f"%{search_query}%")
                )
            )

        pagination = query.order_by(Inspection.created_at.desc()).paginate(page=page, per_page=per_page, error_out=False)
        inspections = pagination.items

        # RBAC-scoped inspection & refund metrics (excludes other Admins' assigned corporate bookings)
        all_inspections = base_insp_query.all()
        total_inspections = len(all_inspections)
        passed_inspections = len([i for i in all_inspections if not i.damage_found])
        pending_reviews = len([i for i in all_inspections if i.approval_status == 'pending'])
        damage_claims = len([i for i in all_inspections if i.damage_found])

        all_refunds = filter_bookings_for_corporate_isolation(
            Refund.query.join(Booking), current_user
        ).all()
        total_refunded = sum(float(r.refund_amount) for r in all_refunds if r.refund_status == 'processed')
        total_deductions = sum(float(i.estimated_repair_cost) for i in all_inspections if i.damage_found)

        metrics = {
            'total_inspections': total_inspections,
            'passed_inspections': passed_inspections,
            'pending_reviews': pending_reviews,
            'damage_claims': damage_claims,
            'total_refunded': total_refunded,
            'total_deductions': total_deductions
        }

        # Active checked-out/confirmed bookings eligible for inspection (corporate-isolated)
        eligible_bookings = filter_bookings_for_corporate_isolation(
            Booking.query.filter(Booking.status.in_(['checked_out', 'confirmed', 'checked_in'])),
            current_user
        ).all()

        return render_template(
            'admin/manage_inspections.html',
            inspections=inspections,
            pagination=pagination,
            metrics=metrics,
            eligible_bookings=eligible_bookings,
            status_filter=status_filter,
            search_query=search_query
        )

    @app.route('/admin/inspections/submit', methods=['POST'], endpoint='admin_panel.submit_inspection')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def submit_inspection_route():
        from datetime import datetime
        from app.models import Inspection, Booking, AuditLog
        from app.extensions import db

        booking_id = request.form.get('booking_id', type=int)
        if not booking_id:
            flash('Please select a valid booking reference.', 'danger')
            return redirect(url_for('admin_panel.manage_inspections'))

        booking = Booking.query.get(booking_id)
        if not booking:
            flash('Booking record not found.', 'danger')
            return redirect(url_for('admin_panel.manage_inspections'))

        corp_ok, linked_enq = check_corporate_assignment_access(current_user, booking)
        if not corp_ok:
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='INSPECTION_SUBMIT_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate inspection submission on Booking {booking.booking_ref} "
                    f"(CORP-{linked_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=linked_enq.enquiry_id,
                old_status=linked_enq.status,
                new_status=linked_enq.status
            )
            return deny_protected_record_access('booking')

        damage_found = request.form.get('damage_found') == 'true'
        damage_desc = request.form.get('damage_description', '').strip()
        repair_cost = float(request.form.get('estimated_repair_cost', 0.00)) if damage_found else 0.00

        inspection = Inspection(
            booking_id=booking_id,
            inspector_id=current_user.user_id,
            property_condition=request.form.get('property_condition', 'excellent'),
            furniture_status=request.form.get('furniture_status', 'good'),
            electronics_status=request.form.get('electronics_status', 'good'),
            kitchen_status=request.form.get('kitchen_status', 'good'),
            bathroom_status=request.form.get('bathroom_status', 'good'),
            keys_status=request.form.get('keys_status', 'returned'),
            remotes_status=request.form.get('remotes_status', 'returned'),
            damage_found=damage_found,
            damage_description=damage_desc,
            estimated_repair_cost=repair_cost,
            recommendation='partial_refund' if damage_found else 'full_refund',
            approval_status='pending'
        )
        db.session.add(inspection)

        audit = AuditLog(
            user_id=current_user.user_id,
            activity_type='ROOM_INSPECTION_SUBMIT',
            description=f"Inspection report submitted for Booking {booking.booking_ref} (Damage Found: {damage_found})",
            module='INSPECTIONS',
            action='CREATE_ROOM_INSPECTION',
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()

        # Trigger SuperAdmin Notification for Inspection Report
        from app.services import NotificationService
        if damage_found:
            NotificationService.create_notification(
                notification_type='PROPERTY_DAMAGE_REPORTED',
                portal='INSPECTIONS',
                title='Room Inspection - Property Damage Reported',
                message=f"Checkout inspection for Booking #{booking.booking_ref} reported property damage (Est. Repair: NGN {repair_cost:,.2f}). Caution fee deduction decision required.",
                priority='CRITICAL',
                requires_action=True,
                related_type='Inspection',
                related_id=inspection.inspection_id,
                action_url=url_for('admin_panel.manage_inspections')
            )
        else:
            NotificationService.create_notification(
                notification_type='ROOM_INSPECTION_COMPLETED',
                portal='INSPECTIONS',
                title='Room Inspection Completed',
                message=f"Checkout inspection for Booking #{booking.booking_ref} completed with zero damage found.",
                priority='LOW',
                requires_action=False,
                related_type='Inspection',
                related_id=inspection.inspection_id,
                action_url=url_for('admin_panel.manage_inspections')
            )

        flash(f"Room Inspection report submitted for Booking {booking.booking_ref} successfully!", 'success')
        return redirect(url_for('admin_panel.manage_inspections'))

    @app.route('/admin/inspections/<int:inspection_id>/approve', methods=['POST'], endpoint='admin_panel.approve_inspection')
    @admin_permission_required(ADMIN_PERM_BOOKINGS, ADMIN_PERM_PAYMENTS)
    def approve_inspection_route(inspection_id):
        from datetime import datetime
        from app.models import Inspection, Refund, Booking, Payment, AuditLog
        from app.extensions import db

        inspection = Inspection.query.get(inspection_id)
        if not inspection:
            flash('Inspection record not found.', 'danger')
            return redirect(url_for('admin_panel.manage_inspections'))

        if (inspection.approval_status or '').strip().lower() == 'approved':
            flash(f"Inspection #{inspection_id} has already been approved.", 'info')
            return redirect(url_for('admin_panel.manage_inspections'))

        booking = Booking.query.get(inspection.booking_id)
        if not booking:
            flash('Associated booking record not found.', 'danger')
            return redirect(url_for('admin_panel.manage_inspections'))

        corp_ok, linked_enq = check_corporate_assignment_access(current_user, booking)
        if not corp_ok:
            _record_admin_rejection_audit(
                user_id=current_user.user_id,
                action='INSPECTION_APPROVE_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate inspection/refund approval on Inspection #{inspection_id} "
                    f"(Booking {booking.booking_ref}, CORP-{linked_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=linked_enq.enquiry_id,
                old_status=linked_enq.status,
                new_status=linked_enq.status
            )
            return deny_protected_record_access('inspection')

        booking_status_upper = (booking.status or '').strip().upper()
        if booking_status_upper in ('CANCELLED', 'CANCELED'):
            flash(f"Cannot approve inspection for cancelled booking {booking.booking_ref}.", 'danger')
            return redirect(url_for('admin_panel.manage_inspections'))

        payment = Payment.query.filter_by(booking_id=booking.booking_id).first()

        caution_liability = float(booking.caution_fee_amount or booking.caution_fee or 50000.00)
        repair_cost = float(inspection.estimated_repair_cost or 0.00)

        if not inspection.damage_found or inspection.recommendation == 'full_refund':
            net_refund = caution_liability
            refund_type = 'full'
            refund_reason = 'Full refundable caution fee approved. Room passed checkout inspection with zero damage.'
        else:
            net_refund = max(0.0, caution_liability - repair_cost)
            refund_type = 'partial' if net_refund > 0 else 'none'
            refund_reason = f"Partial caution fee refund processed after deducting estimated repair cost of NGN {repair_cost:,.2f} for damage: {inspection.damage_description}"

        # Create Refund Record
        refund = Refund(
            booking_id=booking.booking_id,
            payment_id=payment.payment_id if payment else None,
            inspection_id=inspection_id,
            approved_by=current_user.user_id,
            refund_amount=net_refund,
            refund_reason=refund_reason,
            refund_type=refund_type,
            refund_status='processed',
            approved_at=datetime.utcnow(),
            processed_at=datetime.utcnow()
        )
        db.session.add(refund)

        inspection.approval_status = 'approved'
        # Inspection approval is not a substitute for checkout; only mark completed if checkout was completed
        if booking_status_upper in ('CHECKED_OUT', 'COMPLETED') and booking.checked_out_at is not None:
            booking.status = 'completed'
            booking.booking_status = 'Completed'

        audit = AuditLog(
            user_id=current_user.user_id,
            activity_type='CAUTION_FEE_REFUND',
            description=f"Approved caution fee refund of NGN {net_refund:,.2f} for Booking {booking.booking_ref} (Inspection #{inspection_id})",
            module='REFUNDS',
            action='APPROVE_CAUTION_REFUND',
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()

        flash(f"Caution Fee Refund of NGN {net_refund:,.2f} approved and processed for Booking {booking.booking_ref}!", 'success')
        return redirect(url_for('admin_panel.manage_inspections'))

    @app.route('/admin/inspections/export', methods=['GET'], endpoint='admin_panel.export_inspections')
    @admin_permission_required(ADMIN_PERM_BOOKINGS, audit_action='INSPECTIONS_EXPORT_REJECTED', activity_type='EXPORT_REJECTED')
    def export_inspections_route():
        import csv
        import io
        from flask import Response
        from app.decorators import is_active_superadmin
        from app.models import Booking, Inspection
        from app.services import AuditService

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            'Inspection ID', 'Booking Reference', 'Guest Name', 'Apartment',
            'Property Condition', 'Furniture Status', 'Electronics Status',
            'Damage Found', 'Repair Cost (NGN)', 'Recommendation', 'Approval Status', 'Submitted Date'
        ])

        inspections = (
            filter_bookings_for_corporate_isolation(Inspection.query.join(Booking), current_user)
            .order_by(Inspection.created_at.desc())
            .all()
        )
        for i in inspections:
            b_ref = i.booking.booking_ref if i.booking else 'N/A'
            g_name = i.booking.guest_name if i.booking else 'N/A'
            apt_title = i.booking.apartment.title if (i.booking and i.booking.apartment) else 'N/A'

            writer.writerow([
                f"INSP-{i.inspection_id}",
                AuditService.sanitize_csv_cell(b_ref),
                AuditService.sanitize_csv_cell(g_name),
                AuditService.sanitize_csv_cell(apt_title),
                AuditService.sanitize_csv_cell(i.property_condition),
                AuditService.sanitize_csv_cell(i.furniture_status),
                AuditService.sanitize_csv_cell(i.electronics_status),
                'Yes' if i.damage_found else 'No',
                f"{float(i.estimated_repair_cost or 0):.2f}",
                AuditService.sanitize_csv_cell(i.recommendation),
                AuditService.sanitize_csv_cell(i.approval_status),
                i.created_at
            ])

        scope_label = 'all' if is_active_superadmin(current_user) else 'corporate_isolated'
        audit_recorded = AuditService.record_durable_audit_event(
            user_id=current_user.user_id,
            action='EXPORT_INSPECTIONS_CSV',
            activity_type='INSPECTIONS_EXPORT',
            module='INSPECTIONS',
            description=(
                f"Acting officer #{current_user.user_id} ({current_user.full_name}) exported room inspections CSV "
                f"({len(inspections)} record(s), scope='{scope_label}')."
            ),
            ip_address=request.remote_addr
        )
        if not audit_recorded:
            return audit_failure_response('inspections export', 'EXPORT_INSPECTIONS_CSV')

        output.seek(0)
        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment; filename=room_inspections_report.csv'}
        )

    @app.route('/admin/apartments/gallery', methods=['GET', 'POST'], endpoint='admin_panel.manage_gallery')
    @admin_permission_required(
        ADMIN_PERM_APARTMENTS,
        audit_action='GALLERY_ACCESS_DENIED',
        redirect_endpoint='admin_panel.dashboard'
    )
    def manage_gallery():
        from app.models import Apartment, ApartmentImage
        from app.services import ApartmentService

        is_ajax = request.is_json or request.headers.get('Accept') == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest'

        if request.method == 'POST':
            apartment_id = request.form.get('apartment_id', type=int)
            if not apartment_id:
                msg = 'Please select an apartment suite.'
                if is_ajax:
                    return jsonify({'success': False, 'message': msg}), 400
                flash(msg, 'danger')
                return redirect(url_for('admin_panel.manage_gallery'))

            apartment = Apartment.query.get(apartment_id)
            if not apartment:
                msg = 'Selected apartment does not exist.'
                if is_ajax:
                    return jsonify({'success': False, 'message': msg}), 404
                flash(msg, 'danger')
                return redirect(url_for('admin_panel.manage_gallery'))

            uploaded_files = [f for f in request.files.getlist('images') if f and f.filename]
            if not uploaded_files:
                msg = 'Please select at least one valid image file to upload.'
                if is_ajax:
                    return jsonify({'success': False, 'message': msg}), 400
                flash(msg, 'warning')
                return redirect(url_for('admin_panel.manage_gallery', apartment_id=apartment_id))

            max_files = int(current_app.config.get('MAX_GALLERY_UPLOAD_FILES', 10))
            if len(uploaded_files) > max_files:
                msg = f'You can upload at most {max_files} photographs per batch.'
                if is_ajax:
                    return jsonify({'success': False, 'message': msg}), 400
                flash(msg, 'danger')
                return redirect(url_for('admin_panel.manage_gallery', apartment_id=apartment_id))

            max_per_apt = ApartmentService.MAX_IMAGES_PER_APARTMENT
            existing_count = ApartmentImage.query.filter_by(apartment_id=apartment_id).count()
            remaining_slots = max(0, max_per_apt - existing_count)
            if remaining_slots <= 0:
                msg = (
                    f"Cannot upload more photographs: '{apartment.display_title}' already has the maximum "
                    f"of {max_per_apt} images."
                )
                if is_ajax:
                    return jsonify({'success': False, 'message': msg}), 400
                flash(msg, 'danger')
                return redirect(url_for('admin_panel.manage_gallery', apartment_id=apartment_id))
            if len(uploaded_files) > remaining_slots:
                msg = (
                    f"Cannot upload {len(uploaded_files)} photograph(s): '{apartment.display_title}' already has "
                    f"{existing_count} of {max_per_apt} maximum images ({remaining_slots} slot(s) remaining)."
                )
                if is_ajax:
                    return jsonify({'success': False, 'message': msg}), 400
                flash(msg, 'danger')
                return redirect(url_for('admin_panel.manage_gallery', apartment_id=apartment_id))

            per_file_categories = request.form.getlist('categories')
            per_file_captions = request.form.getlist('captions')
            per_file_publish = request.form.getlist('publish_modes')
            default_category = request.form.get('category', 'other')
            default_caption = request.form.get('caption')
            default_publish_raw = (request.form.get('is_published', '0') or '0').strip().lower()
            default_publish = default_publish_raw in ('1', 'true', 'yes', 'published', 'on')

            success_ids = []
            errors = []
            for idx, file_obj in enumerate(uploaded_files):
                cat_val = per_file_categories[idx] if idx < len(per_file_categories) and per_file_categories[idx] else default_category
                cap_val = per_file_captions[idx] if idx < len(per_file_captions) else default_caption
                if idx < len(per_file_publish):
                    pub_val = str(per_file_publish[idx]).strip().lower() in ('1', 'true', 'yes', 'published', 'on')
                else:
                    pub_val = default_publish

                img_obj, err_or_msg = apt_service.upload_apartment_image(
                    apartment_id=apartment_id,
                    file_obj=file_obj,
                    user_id=current_user.user_id,
                    category=cat_val,
                    caption=cap_val,
                    is_published=pub_val,
                    is_cover=False,
                    ip_address=request.remote_addr
                )
                if img_obj:
                    success_ids.append(img_obj.image_id)
                else:
                    errors.append(f"{file_obj.filename}: {err_or_msg}")

            success_count = len(success_ids)
            rejected_count = len(errors)
            readiness = ApartmentService.get_room_publication_readiness(apartment_id)

            if success_count > 0:
                if rejected_count > 0:
                    msg = (
                        f"Uploaded {success_count} photograph(s) for '{apartment.display_title}'. "
                        f"{rejected_count} file(s) rejected ({'; '.join(errors[:3])})."
                    )
                else:
                    msg = f"Successfully uploaded {success_count} photograph(s) for '{apartment.display_title}'."
                if is_ajax:
                    return jsonify({
                        'success': True,
                        'message': msg,
                        'count': success_count,
                        'rejected': rejected_count,
                        'image_ids': success_ids,
                        'errors': errors,
                        'readiness': readiness,
                    }), 200
                flash(msg, 'warning' if rejected_count > 0 else 'success')
            else:
                msg = f"Upload failed: {'; '.join(errors[:3]) if errors else 'All selected files were rejected.'}"
                if is_ajax:
                    return jsonify({'success': False, 'message': msg, 'errors': errors}), 400
                flash(msg, 'danger')

            return redirect(url_for('admin_panel.manage_gallery', apartment_id=apartment_id))

        apartments = Apartment.query.order_by(Apartment.apartment_id.asc()).all()
        readiness_map = {
            apt.apartment_id: ApartmentService.get_room_publication_readiness(apt)
            for apt in apartments
        }
        selected_apt_id = request.args.get('apartment_id', type=int)
        selected_apartment = None
        if selected_apt_id:
            selected_apartment = next((a for a in apartments if a.apartment_id == selected_apt_id), None)
        if not selected_apartment and apartments:
            selected_apartment = apartments[0]

        return render_template(
            'admin_panel/manage_gallery.html',
            apartments=apartments,
            selected_apartment=selected_apartment,
            readiness_map=readiness_map,
            category_labels=ApartmentImage.CATEGORY_LABELS
        )

    @app.route('/admin/apartments/images/<int:image_id>/preview', methods=['GET'], endpoint='admin_panel.preview_apartment_image')
    @admin_permission_required(
        ADMIN_PERM_APARTMENTS,
        audit_action='GALLERY_PREVIEW_DENIED',
        redirect_endpoint='admin_panel.dashboard'
    )
    def preview_apartment_image(image_id):
        import os
        from flask import Response
        from app.models import ApartmentImage
        from app.services import ApartmentService

        img = ApartmentImage.query.get(image_id)
        if not img:
            return Response('', status=404, headers={'Cache-Control': 'private, no-store, no-cache, must-revalidate'})

        mismatch = _validate_image_room_ownership(img, is_ajax=False)
        if mismatch is not None:
            return Response('', status=404, headers={'Cache-Control': 'private, no-store, no-cache, must-revalidate'})

        from app.storage import PrivateStorageError, get_storage_backend_name

        backend_name = get_storage_backend_name()
        if img.is_private_storage and (
            (backend_name == 'local' and current_app.config.get('REQUIRE_PERSISTENT_MEDIA_VOLUME', False))
            or backend_name not in ('local', 's3')
        ):
            storage_read_ok, _ = ApartmentService.verify_persistent_media_storage(
                create_dirs=False,
                require_writable=False
            )
            if not storage_read_ok:
                return Response('', status=503, headers={'Cache-Control': 'private, no-store, no-cache, must-revalidate'})

        try:
            img_bytes, mime_type, _ = ApartmentService.read_image_bytes(img.image_url)
        except PrivateStorageError:
            return Response('', status=503, headers={'Cache-Control': 'private, no-store, no-cache, must-revalidate'})
        except OSError:
            return Response('', status=404, headers={'Cache-Control': 'private, no-store, no-cache, must-revalidate'})

        if img_bytes is None:
            return Response('', status=404, headers={'Cache-Control': 'private, no-store, no-cache, must-revalidate'})

        resp = Response(img_bytes, status=200, mimetype=mime_type or 'application/octet-stream')
        resp.headers['Cache-Control'] = 'private, no-store, no-cache, must-revalidate'
        resp.headers['Pragma'] = 'no-cache'
        resp.headers['Expires'] = '0'
        resp.headers['Vary'] = 'Cookie'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        return resp

    @app.route('/admin/apartments/images/<int:image_id>/replace', methods=['POST'], endpoint='admin_panel.replace_image')
    @admin_permission_required(
        ADMIN_PERM_APARTMENTS,
        audit_action='GALLERY_REPLACE_DENIED',
        redirect_endpoint='admin_panel.dashboard'
    )
    def replace_image_route(image_id):
        from app.models import ApartmentImage

        is_ajax = request.is_json or request.headers.get('Accept') == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        existing = ApartmentImage.query.get(image_id)
        mismatch = _validate_image_room_ownership(existing, is_ajax=is_ajax)
        if mismatch is not None:
            return mismatch
        apt_id = existing.apartment_id if existing else None

        file_obj = request.files.get('image') or request.files.get('file')
        updated_img, msg = apt_service.replace_apartment_image(
            image_id=image_id,
            file_obj=file_obj,
            user_id=current_user.user_id,
            ip_address=request.remote_addr
        )
        ok = updated_img is not None
        if is_ajax:
            payload = {'success': ok, 'message': msg}
            if ok:
                payload['preview_url'] = updated_img.admin_preview_url
                payload['public_url'] = updated_img.public_url
                payload['version_token'] = updated_img.version_token
            return jsonify(payload), (200 if ok else 400)
        flash(msg, 'success' if ok else 'danger')
        return redirect(url_for('admin_panel.manage_gallery', apartment_id=apt_id))

    @app.route('/admin/apartments/images/<int:image_id>/update', methods=['POST'], endpoint='admin_panel.update_image')
    @admin_permission_required(
        ADMIN_PERM_APARTMENTS,
        audit_action='GALLERY_UPDATE_DENIED',
        redirect_endpoint='admin_panel.dashboard'
    )
    def update_image_route(image_id):
        from app.models import ApartmentImage
        from app.services import ApartmentService

        is_ajax = request.is_json or request.headers.get('Accept') == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        existing = ApartmentImage.query.get(image_id)
        mismatch = _validate_image_room_ownership(existing, is_ajax=is_ajax)
        if mismatch is not None:
            return mismatch
        apt_id = existing.apartment_id if existing else None

        data = request.get_json(silent=True) if request.is_json else request.form
        category = data.get('category') if 'category' in data else None
        caption = data.get('caption') if 'caption' in data else None

        is_published = None
        if 'is_published' in data:
            raw_pub = str(data.get('is_published')).strip().lower()
            is_published = raw_pub in ('1', 'true', 'yes', 'published', 'on')

        emergency_override = str(data.get('emergency_override', '0')).strip().lower() in ('1', 'true', 'yes')
        emergency_reason = data.get('emergency_reason')

        updated_img, msg = apt_service.update_apartment_image(
            image_id=image_id,
            user_id=current_user.user_id,
            category=category,
            caption=caption,
            is_published=is_published,
            emergency_override=emergency_override,
            emergency_reason=emergency_reason,
            ip_address=request.remote_addr
        )
        ok = updated_img is not None
        if is_ajax:
            payload = {'success': ok, 'message': msg}
            if ok and apt_id:
                payload['readiness'] = ApartmentService.get_room_publication_readiness(apt_id)
                payload['is_published'] = bool(updated_img.is_published)
                payload['is_cover'] = bool(updated_img.is_cover)
                payload['category'] = updated_img.category
            return jsonify(payload), (200 if ok else 400)
        flash(msg, ('warning' if (ok and emergency_override) else ('success' if ok else 'danger')))
        return redirect(url_for('admin_panel.manage_gallery', apartment_id=apt_id))

    @app.route('/admin/apartments/<int:apartment_id>/images/reorder', methods=['POST'], endpoint='admin_panel.reorder_images')
    @admin_permission_required(
        ADMIN_PERM_APARTMENTS,
        audit_action='GALLERY_REORDER_DENIED',
        redirect_endpoint='admin_panel.dashboard'
    )
    def reorder_images_route(apartment_id):
        is_ajax = request.is_json or request.headers.get('Accept') == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        if request.is_json:
            payload = request.get_json(silent=True) or {}
            ordered_ids = payload.get('image_ids') or []
        else:
            raw_list = request.form.getlist('image_ids')
            if len(raw_list) == 1 and ',' in raw_list[0]:
                ordered_ids = [x.strip() for x in raw_list[0].split(',') if x.strip()]
            else:
                ordered_ids = [x.strip() for x in raw_list if x.strip()]

        ok, msg = apt_service.reorder_apartment_images(
            apartment_id=apartment_id,
            ordered_image_ids=ordered_ids,
            user_id=current_user.user_id,
            ip_address=request.remote_addr
        )
        if is_ajax:
            return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)
        flash(msg, 'success' if ok else 'danger')
        return redirect(url_for('admin_panel.manage_gallery', apartment_id=apartment_id))

    @app.route('/admin/apartments/images/<int:image_id>/delete', methods=['POST'], endpoint='admin_panel.delete_image')
    @admin_permission_required(
        ADMIN_PERM_APARTMENTS,
        audit_action='GALLERY_DELETE_DENIED',
        redirect_endpoint='admin_panel.dashboard'
    )
    def delete_image(image_id):
        from app.models import ApartmentImage
        from app.services import ApartmentService

        is_ajax = request.is_json or request.headers.get('Accept') == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        existing = ApartmentImage.query.get(image_id)
        mismatch = _validate_image_room_ownership(existing, is_ajax=is_ajax)
        if mismatch is not None:
            return mismatch
        apt_id = existing.apartment_id if existing else None

        data = request.get_json(silent=True) if request.is_json else request.form
        emergency_override = str(data.get('emergency_override', '0')).strip().lower() in ('1', 'true', 'yes')
        emergency_reason = data.get('emergency_reason')

        ok, msg = apt_service.delete_apartment_image(
            image_id=image_id,
            user_id=current_user.user_id,
            emergency_override=emergency_override,
            emergency_reason=emergency_reason,
            ip_address=request.remote_addr
        )
        if is_ajax:
            payload = {'success': ok, 'message': msg}
            if ok and apt_id:
                payload['readiness'] = ApartmentService.get_room_publication_readiness(apt_id)
            return jsonify(payload), (200 if ok else 400)
        flash(msg, ('warning' if (ok and emergency_override) else ('success' if ok else 'danger')))
        return redirect(url_for('admin_panel.manage_gallery', apartment_id=apt_id))

    @app.route('/admin/apartments/images/<int:image_id>/set_cover', methods=['POST'], endpoint='admin_panel.set_cover_image')
    @admin_permission_required(
        ADMIN_PERM_APARTMENTS,
        audit_action='GALLERY_SET_COVER_DENIED',
        redirect_endpoint='admin_panel.dashboard'
    )
    def set_cover_image_route(image_id):
        from app.models import ApartmentImage

        is_ajax = request.is_json or request.headers.get('Accept') == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        existing = ApartmentImage.query.get(image_id)
        mismatch = _validate_image_room_ownership(existing, is_ajax=is_ajax)
        if mismatch is not None:
            return mismatch
        apt_id = existing.apartment_id if existing else None

        ok, msg = apt_service.set_cover_image(
            image_id=image_id,
            user_id=current_user.user_id,
            ip_address=request.remote_addr
        )
        if is_ajax:
            return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)
        flash(msg, 'success' if ok else 'danger')
        return redirect(url_for('admin_panel.manage_gallery', apartment_id=apt_id))
