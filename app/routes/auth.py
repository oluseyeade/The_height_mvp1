import secrets
from datetime import datetime
from urllib.parse import urlsplit
from flask import render_template, request, flash, redirect, url_for, session, current_app
from flask_login import login_user, logout_user, login_required, current_user
from app.forms import LoginForm, RegisterForm, OTPVerifyForm, ForgotPasswordForm, ResetPasswordForm
from app.services import UserService, EmailOTPService, EmailService, PasswordResetService
from app.models import User, UserEmailOTP, Agent
from app.extensions import db

user_service = UserService()

def is_safe_redirect(target):
    """
    Validates that redirect target is strictly a relative local path,
    preventing open redirect vulnerabilities (blocks external schemes,
    protocol-relative //, backslash /\\ tricks, and CR/LF injection).
    """
    if not target or not isinstance(target, str):
        return False
    target = target.strip()
    if '\\' in target or '\r' in target or '\n' in target:
        return False
    parsed = urlsplit(target)
    return parsed.netloc == '' and parsed.scheme == '' and target.startswith('/') and not target.startswith('//')

def mask_email(email_str):
    """
    Masks user email for safe rendering on verification views (e.g. j***e@example.com).
    """
    if not email_str or '@' not in email_str:
        return '***@***.***'
    parts = email_str.split('@', 1)
    name = parts[0]
    domain = parts[1]
    if len(name) <= 2:
        masked_name = name[0] + '*'
    else:
        masked_name = name[0] + '*' * (len(name) - 2) + name[-1]
    return f"{masked_name}@{domain}"

def init_auth_routes(app):
    @app.route('/auth/login', methods=['GET', 'POST'], endpoint='auth.login')
    def login():
        if current_user.is_authenticated:
            return redirect(url_for('public.index'))

        form = LoginForm()
        raw_next = request.args.get('next') or request.form.get('next')
        safe_next = raw_next.strip() if is_safe_redirect(raw_next) else ''
        if form.validate_on_submit():
            user, msg = user_service.authenticate(form.email.data, form.password.data)
            if user:
                # 1. Enforce active account status
                if getattr(user, 'status', 'active') != 'active':
                    flash('Your account is currently inactive. Please contact support.', 'danger')
                    return render_template('auth/login.html', form=form, next_url=safe_next)

                # 2. Prevent SuperAdmin / Admin from using the Customer/Agent portal
                if getattr(user, 'is_superadmin', False) or getattr(user, 'is_admin', False):
                    flash('Please use the administrator login portal.', 'danger')
                    return render_template('auth/login.html', form=form, next_url=safe_next)

                # 3. Explicitly confirm Customer or Agent role
                role_name = user.role.role_name if user.role else ''
                if role_name not in ['Customer', 'Agent']:
                    flash('Access denied. Invalid account role.', 'danger')
                    return render_template('auth/login.html', form=form, next_url=safe_next)

                # 4. Initiate Email OTP Authentication (DO NOT call login_user yet)
                session_nonce = secrets.token_urlsafe(32)
                session['auth_pending_user_id'] = user.user_id
                session['auth_pending_nonce'] = session_nonce
                session['auth_pending_remember'] = bool(form.remember.data)
                session['auth_pending_time'] = datetime.utcnow().timestamp()
                session['auth_pending_next'] = safe_next

                # Generate and dispatch 6-digit OTP
                otp_record, sent_ok, otp_msg = EmailOTPService.generate_otp(
                    user_id=user.user_id,
                    session_nonce=session_nonce
                )

                if not sent_ok:
                    # Clean up pending session state on generation/delivery failure
                    session.pop('auth_pending_user_id', None)
                    session.pop('auth_pending_nonce', None)
                    session.pop('auth_pending_remember', None)
                    session.pop('auth_pending_time', None)
                    session.pop('auth_pending_next', None)
                    flash(otp_msg, 'danger')
                    return render_template('auth/login.html', form=form, next_url=safe_next)

                flash('Credentials verified. A 6-digit verification code has been sent to your registered email.', 'info')
                return redirect(url_for('auth.verify_otp'))
            else:
                flash(msg, 'danger')

        return render_template('auth/login.html', form=form, next_url=safe_next)

    @app.route('/auth/verify-otp', methods=['GET', 'POST'], endpoint='auth.verify_otp')
    def verify_otp():
        if current_user.is_authenticated:
            return redirect(url_for('public.index'))

        pending_user_id = session.get('auth_pending_user_id')
        pending_nonce = session.get('auth_pending_nonce')
        pending_time = session.get('auth_pending_time')

        # Session timeout guard (10 minutes max pending window)
        if not pending_user_id or not pending_nonce or not pending_time or (datetime.utcnow().timestamp() - pending_time > 600):
            session.pop('auth_pending_user_id', None)
            session.pop('auth_pending_nonce', None)
            session.pop('auth_pending_remember', None)
            session.pop('auth_pending_time', None)
            session.pop('auth_pending_next', None)
            flash('Verification session expired or not found. Please log in again.', 'warning')
            return redirect(url_for('auth.login'))

        user = User.query.get(pending_user_id)
        if not user or user.status != 'active' or (user.role and user.role.role_name not in ['Customer', 'Agent']):
            session.pop('auth_pending_user_id', None)
            session.pop('auth_pending_nonce', None)
            session.pop('auth_pending_remember', None)
            session.pop('auth_pending_time', None)
            session.pop('auth_pending_next', None)
            flash('Invalid authentication session. Please log in again.', 'danger')
            return redirect(url_for('auth.login'))

        form = OTPVerifyForm()

        # Calculate remaining expiry and cooldown for UI display
        last_otp = UserEmailOTP.query.filter_by(
            user_id=user.user_id,
            session_nonce=pending_nonce,
            used=False
        ).order_by(UserEmailOTP.created_at.desc()).first()

        now = datetime.utcnow()
        expires_remaining = max(0, int((last_otp.expires_at - now).total_seconds())) if last_otp else 0
        resend_cooldown = max(0, int(60 - (now - last_otp.created_at).total_seconds())) if last_otp else 0

        if form.validate_on_submit():
            otp_code = form.otp_code.data.strip()
            ok, v_msg = EmailOTPService.verify_otp(
                user_id=user.user_id,
                input_otp=otp_code,
                session_nonce=pending_nonce
            )

            if ok:
                # Retrieve preserved session properties
                remember = session.pop('auth_pending_remember', False)
                next_page = session.pop('auth_pending_next', '')

                # Clear pending authentication session keys
                session.pop('auth_pending_user_id', None)
                session.pop('auth_pending_nonce', None)
                session.pop('auth_pending_time', None)

                # Authenticate user session
                login_user(user, remember=remember)
                user.last_login = datetime.utcnow()
                try:
                    db.session.commit()
                except Exception:
                    db.session.rollback()

                flash(f'Successfully logged in. Welcome back, {user.full_name}!', 'success')

                # Safe role-based redirect
                if is_safe_redirect(next_page):
                    return redirect(next_page)
                elif user.is_agent:
                    agent = Agent.query.filter_by(user_id=user.user_id).first()
                    if agent:
                        return redirect(url_for('agents.dashboard'))
                    return redirect(url_for('agents.agent_portal'))
                else:
                    return redirect(url_for('public.index'))
            else:
                flash(v_msg, 'danger')

        return render_template(
            'auth/verify_otp.html',
            form=form,
            masked_email=mask_email(user.email),
            expires_remaining=expires_remaining,
            resend_cooldown=resend_cooldown
        )

    @app.route('/auth/resend-otp', methods=['POST'], endpoint='auth.resend_otp')
    def resend_otp():
        if current_user.is_authenticated:
            return redirect(url_for('public.index'))

        pending_user_id = session.get('auth_pending_user_id')
        pending_nonce = session.get('auth_pending_nonce')

        if not pending_user_id or not pending_nonce:
            flash('No active verification session. Please log in.', 'warning')
            return redirect(url_for('auth.login'))

        user = User.query.get(pending_user_id)
        if not user or user.status != 'active':
            flash('Account not found or inactive. Please log in.', 'danger')
            return redirect(url_for('auth.login'))

        otp_record, sent_ok, msg = EmailOTPService.generate_otp(
            user_id=user.user_id,
            session_nonce=pending_nonce
        )

        if sent_ok:
            flash('A new verification code has been sent to your email.', 'success')
        else:
            flash(msg, 'danger')

        return redirect(url_for('auth.verify_otp'))

    @app.route('/auth/cancel-otp', methods=['GET', 'POST'], endpoint='auth.cancel_otp')
    def cancel_otp():
        session.pop('auth_pending_user_id', None)
        session.pop('auth_pending_nonce', None)
        session.pop('auth_pending_remember', None)
        session.pop('auth_pending_time', None)
        session.pop('auth_pending_next', None)
        flash('Login cancelled.', 'info')
        return redirect(url_for('auth.login'))

    @app.route('/auth/register', methods=['GET', 'POST'], endpoint='auth.register')
    def register():
        if current_user.is_authenticated:
            return redirect(url_for('public.index'))

        form = RegisterForm()
        raw_next = request.args.get('next') or request.form.get('next')
        safe_next = raw_next.strip() if is_safe_redirect(raw_next) else ''
        if form.validate_on_submit():
            user, msg = user_service.register_user(
                full_name=form.full_name.data,
                email=form.email.data,
                phone=form.phone.data,
                password=form.password.data,
                role_name='Customer'
            )
            if user:
                try:
                    EmailService.send_registration_email(user)
                except Exception as email_err:
                    current_app.logger.warning(
                        f"[EMAIL] Post-registration welcome email error for user_id={user.user_id}: "
                        f"{EmailService._sanitize_error(email_err)}"
                    )
                flash(f"Welcome {user.full_name}", 'success')
                if safe_next:
                    return redirect(url_for('auth.login', next=safe_next))
                return redirect(url_for('auth.login'))
            else:
                flash(msg, 'danger')

        return render_template('auth/register.html', form=form, next_url=safe_next)

    @app.route('/auth/forgot-password', methods=['GET', 'POST'], endpoint='auth.forgot_password')
    def forgot_password():
        if current_user.is_authenticated:
            return redirect(url_for('public.index'))

        form = ForgotPasswordForm()
        if form.validate_on_submit():
            user = PasswordResetService.find_eligible_user_by_email(form.email.data)
            if user:
                rate_ok, _ = PasswordResetService.check_request_rate_limit(user.email)
                if rate_ok:
                    try:
                        token = PasswordResetService.generate_token(user)
                        scheme = None
                        if (
                            not current_app.debug
                            and not current_app.testing
                            and (current_app.config.get('PREFERRED_URL_SCHEME') or '').strip().lower() == 'https'
                        ):
                            scheme = 'https'
                        reset_url = url_for('auth.reset_password', token=token, _external=True, _scheme=scheme)
                        expires_minutes = max(1, PasswordResetService.get_max_age_seconds() // 60)
                        sent_ok, _ = EmailService.send_password_reset_email(
                            user=user,
                            reset_url=reset_url,
                            expires_minutes=expires_minutes
                        )
                        if not sent_ok:
                            current_app.logger.warning(
                                f"[PASSWORD_RESET] Reset email delivery failed for user_id={user.user_id}."
                            )
                    except Exception as reset_err:
                        # Log exception class and user_id only; never log raw message, token, reset_url, or password
                        current_app.logger.warning(
                            f"[PASSWORD_RESET] Unexpected {type(reset_err).__name__} while preparing reset email "
                            f"for user_id={user.user_id}."
                        )
                else:
                    current_app.logger.info(
                        f"[PASSWORD_RESET] Reset email request throttled for user_id={user.user_id}."
                    )

            # Uniform generic response prevents account enumeration
            flash(
                'If an account matching that email address exists, password reset instructions have been sent. '
                'Please check your inbox and spam folder.',
                'info'
            )
            return redirect(url_for('auth.forgot_password'))

        return render_template('auth/forgot_password.html', form=form)

    @app.route('/auth/reset-password/<token>', methods=['GET', 'POST'], endpoint='auth.reset_password')
    def reset_password(token):
        if current_user.is_authenticated:
            return redirect(url_for('public.index'))

        user, status_code, status_msg = PasswordResetService.verify_token(token)
        if status_code != 'valid' or not user:
            flash(status_msg, 'danger')
            return redirect(url_for('auth.forgot_password'))

        form = ResetPasswordForm()
        if form.validate_on_submit():
            # Re-verify token immediately prior to password write
            user_check, post_status, post_msg = PasswordResetService.verify_token(token)
            if post_status != 'valid' or not user_check:
                flash(post_msg, 'danger')
                return redirect(url_for('auth.forgot_password'))

            ok, update_msg = PasswordResetService.reset_password(user_check, form.password.data)
            if ok:
                # Clear any stale pending OTP login state; do NOT auto-authenticate
                session.pop('auth_pending_user_id', None)
                session.pop('auth_pending_nonce', None)
                session.pop('auth_pending_remember', None)
                session.pop('auth_pending_time', None)
                session.pop('auth_pending_next', None)
                flash(update_msg, 'success')
                return redirect(url_for('auth.login'))

            flash(update_msg, 'danger')

        return render_template('auth/reset_password.html', form=form, token=token)

    @app.route('/auth/logout', endpoint='auth.logout')
    @login_required
    def logout():
        from app import clear_superadmin_auth_session
        clear_superadmin_auth_session()
        logout_user()
        flash('You have been logged out.', 'info')
        return redirect(url_for('public.index'))

    @app.route('/auth/profile', endpoint='auth.profile')
    @login_required
    def profile():
        from app.models import Booking, Payment, Receipt
        from app.extensions import db

        # Auto-link legacy unlinked bookings matching current_user.email
        if current_user.email:
            unlinked = Booking.query.filter(Booking.user_id.is_(None), Booking.guest_email == current_user.email).all()
            if unlinked:
                for ub in unlinked:
                    ub.user_id = current_user.user_id
                try:
                    db.session.commit()
                except Exception:
                    db.session.rollback()

        # Retrieve user's complete booking history
        user_bookings = Booking.query.filter_by(user_id=current_user.user_id).order_by(Booking.created_at.desc()).all()

        # Summary statistics
        stats = {
            'total': len(user_bookings),
            'confirmed': sum(1 for b in user_bookings if (b.status and b.status.lower() in ['confirmed', 'paid']) or (b.payment_status and b.payment_status.upper() in ['PAID', 'VERIFIED'])),
            'pending': sum(1 for b in user_bookings if b.payment_status and b.payment_status.upper() in ['PENDING', 'PENDING_PAYMENT']),
            'completed': sum(1 for b in user_bookings if b.status and b.status.lower() == 'completed'),
            'cancelled': sum(1 for b in user_bookings if b.status and b.status.lower() in ['cancelled', 'expired', 'timed_out'])
        }

        # Map booking_id to receipt for direct receipt download
        booking_ids = [b.booking_id for b in user_bookings]
        payments = Payment.query.filter(Payment.booking_id.in_(booking_ids)).all() if booking_ids else []
        payment_ids = [p.payment_id for p in payments]
        receipts = Receipt.query.filter(Receipt.payment_id.in_(payment_ids)).all() if payment_ids else []
        
        receipts_by_booking = {}
        for p in payments:
            rcp = next((r for r in receipts if r.payment_id == p.payment_id), None)
            if rcp:
                receipts_by_booking[p.booking_id] = rcp

        return render_template(
            'auth/profile.html',
            bookings=user_bookings,
            stats=stats,
            receipts_map=receipts_by_booking
        )
