import hmac
import hashlib
import re
import time
from flask import request, jsonify, redirect, url_for, flash, current_app, Response
from flask_login import current_user
from app.decorators import (
    audit_failure_response,
    can_access_booking,
    check_corporate_assignment_access,
    is_active_superadmin,
    is_authorized_admin_for_records,
    user_owns_booking,
    deny_unauthenticated_access,
    deny_protected_record_access,
)
from app.extensions import csrf
from app.models import Booking, Payment
from app.services import ApartmentService, PaymentService, AuditService

payment_service = PaymentService()
_PAYSTACK_WEBHOOK_TOLERANCE_SECONDS = 300
_PAYSTACK_TS_RE = re.compile(r'^(?:0|[1-9]\d{0,11})$')
_PAYSTACK_V1_KEY_ID_RE = re.compile(r'^whk_[A-Za-z0-9_-]+$')
_PAYSTACK_V1_SIG_RE = re.compile(r'^[0-9a-fA-F]{128}$')


def _parse_paystack_signature_header(header_value):
    """
    Parses Paystack's 'Paystack-Signature' header ('t=UNIX_TS,v1=KEY_ID:HEX_SIG,...').
    Returns (timestamp_str, timestamp_int, v1_hex_signatures) or (None, None, []) if malformed.
    """
    raw_header = str(header_value or '').strip()
    if not raw_header or len(raw_header) > 8192 or not raw_header.isascii():
        return None, None, []

    timestamp_str = None
    timestamp_int = None
    v1_signatures = []

    for part in raw_header.split(','):
        segment = part.strip()
        if not segment or '=' not in segment:
            return None, None, []
        key, value = segment.split('=', 1)
        key = key.strip()
        value = value.strip()
        if not key or not value:
            return None, None, []

        if key == 't':
            if timestamp_str is not None or not _PAYSTACK_TS_RE.fullmatch(value):
                return None, None, []
            timestamp_str = value
            timestamp_int = int(value)
        elif key == 'v1':
            if ':' not in value:
                return None, None, []
            key_id, sig_hex = value.split(':', 1)
            key_id = key_id.strip()
            sig_hex = sig_hex.strip()
            if not _PAYSTACK_V1_KEY_ID_RE.fullmatch(key_id) or not _PAYSTACK_V1_SIG_RE.fullmatch(sig_hex):
                return None, None, []
            v1_signatures.append(sig_hex.lower())

    if timestamp_str is None or timestamp_int is None or not v1_signatures:
        return None, None, []

    return timestamp_str, timestamp_int, v1_signatures


def _compute_webhook_hmac_hex(secret, payload_bytes):
    try:
        return hmac.new(secret.encode('utf-8'), payload_bytes, hashlib.sha512).hexdigest().lower(), None
    except Exception:
        current_app.logger.exception("Paystack webhook rejected: HMAC signature computation failed.")
        return None, (jsonify({'status': 'error', 'message': 'Webhook signature verification failed.'}), 500)


def _verify_paystack_webhook_request():
    """
    Verifies incoming Paystack webhook authenticity using strict header precedence:
      1. If 'Paystack-Signature' is present, verifies exclusively with PAYSTACK_WEBHOOK_SECRET
         over '<timestamp>.<raw_body>' with +/-300s timestamp tolerance (never falls back to legacy).
      2. Only when 'Paystack-Signature' is completely absent, falls back to legacy
         'X-Paystack-Signature' verified with PAYSTACK_SECRET_KEY over '<raw_body>'.
    Returns None when authentic, or a (Response, status_code) failure tuple.
    """
    raw_body = request.get_data(cache=True)

    if 'Paystack-Signature' in request.headers:
        webhook_secret = (current_app.config.get('PAYSTACK_WEBHOOK_SECRET') or '').strip()
        if not webhook_secret:
            current_app.logger.error("Paystack webhook rejected: PAYSTACK_WEBHOOK_SECRET is not configured.")
            return jsonify({'status': 'error', 'message': 'Webhook authentication is not configured.'}), 500

        header_value = request.headers.get('Paystack-Signature')
        timestamp_str, timestamp_int, v1_signatures = _parse_paystack_signature_header(header_value)
        if timestamp_str is None or not v1_signatures:
            current_app.logger.warning("Paystack webhook rejected: Malformed Paystack-Signature header.")
            return jsonify({'status': 'error', 'message': 'Invalid webhook signature.'}), 401

        now_ts = int(time.time())
        if abs(now_ts - timestamp_int) > _PAYSTACK_WEBHOOK_TOLERANCE_SECONDS:
            current_app.logger.warning("Paystack webhook rejected: Expired or out-of-window Paystack-Signature timestamp.")
            return jsonify({'status': 'error', 'message': 'Invalid webhook signature.'}), 401

        signed_payload = f"{timestamp_str}.".encode('ascii') + raw_body
        computed_hmac, err_resp = _compute_webhook_hmac_hex(webhook_secret, signed_payload)
        if err_resp is not None:
            return err_resp

        matched = False
        for candidate_sig in v1_signatures:
            if hmac.compare_digest(computed_hmac, candidate_sig):
                matched = True

        if not matched:
            current_app.logger.warning("Paystack webhook rejected: Invalid Paystack-Signature.")
            return jsonify({'status': 'error', 'message': 'Invalid webhook signature.'}), 401

        return None

    secret_key = (current_app.config.get('PAYSTACK_SECRET_KEY') or '').strip()
    if not secret_key:
        current_app.logger.error("Paystack webhook rejected: PAYSTACK_SECRET_KEY is not configured.")
        return jsonify({'status': 'error', 'message': 'Webhook authentication is not configured.'}), 500

    paystack_signature = (request.headers.get('X-Paystack-Signature') or '').strip()
    if not paystack_signature:
        current_app.logger.warning("Paystack webhook rejected: Missing X-Paystack-Signature header.")
        return jsonify({'status': 'error', 'message': 'Missing webhook signature.'}), 401

    if not paystack_signature.isascii():
        current_app.logger.warning("Paystack webhook rejected: Invalid X-Paystack-Signature.")
        return jsonify({'status': 'error', 'message': 'Invalid webhook signature.'}), 401

    computed_hmac, err_resp = _compute_webhook_hmac_hex(secret_key, raw_body)
    if err_resp is not None:
        return err_resp

    if not hmac.compare_digest(computed_hmac, paystack_signature.lower()):
        current_app.logger.warning("Paystack webhook rejected: Invalid X-Paystack-Signature.")
        return jsonify({'status': 'error', 'message': 'Invalid webhook signature.'}), 401

    return None

def init_payment_routes(app):
    @app.route('/payments/paystack/initialize/<booking_ref>', methods=['POST'], endpoint='payments.paystack_initialize')
    def paystack_initialize(booking_ref):
        if not current_user.is_authenticated:
            AuditService.record_durable_audit_event(
                user_id=None,
                action='PAYMENT_INIT_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied unauthenticated Paystack initialization attempt on '{request.path}'.",
                ip_address=request.remote_addr
            )
            return deny_unauthenticated_access(message='Please log in to complete payment for your booking.')

        booking = Booking.query.filter_by(booking_ref=booking_ref).first()
        allowed, is_admin_access, denied_enq = can_access_booking(current_user, booking, require_manage_payments=True)
        if not booking or not allowed:
            if is_admin_access and not booking:
                if request.is_json or request.headers.get('Accept') == 'application/json':
                    return jsonify({"success": False, "message": "Booking record not found."}), 404
                flash('Booking record not found.', 'danger')
                return redirect(url_for('admin_panel.manage_bookings'))
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='PAYMENT_INIT_DENIED',
                activity_type='SECURITY_RBAC_DENIAL' if denied_enq else 'SECURITY_IDOR_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate Paystack initialization on '{request.path}' "
                    f"(CORP-{denied_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                    if denied_enq else
                    f"Denied unauthorised Paystack initialization attempt on '{request.path}' "
                    f"by user #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=(denied_enq.enquiry_id if denied_enq else None),
                old_status=(denied_enq.status if denied_enq else None),
                new_status=(denied_enq.status if denied_enq else None)
            )
            return deny_protected_record_access('booking')

        if is_admin_access and not user_owns_booking(current_user, booking):
            perm_context = 'role=SuperAdmin' if is_active_superadmin(current_user) else 'permission=can_manage_payments'
            audit_recorded = AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='INITIATE_PAYSTACK_PAYMENT',
                activity_type='PAYMENT_INITIATION',
                module='PAYMENTS',
                description=(
                    f"Acting officer #{current_user.user_id} ({current_user.full_name}) initiated Paystack checkout "
                    f"for Booking #{booking.booking_ref} under {perm_context}."
                ),
                ip_address=request.remote_addr
            )
            if not audit_recorded:
                return audit_failure_response('payment initiation', 'INITIATE_PAYSTACK_PAYMENT')

        user_id = current_user.user_id
        res, msg = payment_service.initialize_paystack_payment(booking_ref, user_id=user_id)
        
        if not res or not res.get('success'):
            if request.is_json or request.headers.get('Accept') == 'application/json':
                return jsonify({"success": False, "message": msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('bookings.detail', booking_ref=booking_ref))

        if request.is_json or request.headers.get('Accept') == 'application/json':
            return jsonify(res), 200

        return redirect(res.get('authorization_url'))

    _PAYMENT_NO_STORE_HEADERS = {
        'Cache-Control': 'private, no-store, no-cache, must-revalidate',
        'Pragma': 'no-cache',
        'Expires': '0',
        'X-Content-Type-Options': 'nosniff',
    }

    def _unauthenticated_payment_verification_response():
        """
        B1-DEF-04: Uniform, non-disclosing response for ALL unauthenticated callback and
        manual verification requests regardless of reference existence, payment outcome,
        or ownership. Performs ZERO state-changing verification calls.
        """
        AuditService.record_durable_audit_event(
            user_id=None,
            action='PAYMENT_CALLBACK_ACCESS_DENIED',
            activity_type='SECURITY_AUTH_DENIAL',
            module='SECURITY',
            description=f"Denied unauthenticated payment verification request on endpoint '{request.endpoint}'.",
            ip_address=request.remote_addr
        )
        flash('Please log in to verify your payment and view your reservation status.', 'warning')
        resp = redirect(url_for('auth.login'))
        resp.headers.update(_PAYMENT_NO_STORE_HEADERS)
        return resp

    def _denied_authenticated_payment_verification_response(denied_enq=None):
        AuditService.record_durable_audit_event(
            user_id=current_user.user_id,
            action='PAYMENT_CALLBACK_ACCESS_DENIED',
            activity_type='SECURITY_RBAC_DENIAL' if denied_enq else 'SECURITY_IDOR_DENIAL',
            module='SECURITY',
            description=(
                f"Blocked cross-admin corporate payment verification on endpoint '{request.endpoint}' "
                f"(CORP-{denied_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                if denied_enq else
                f"Blocked cross-account payment verification on endpoint '{request.endpoint}' "
                f"by user #{current_user.user_id}."
            ),
            ip_address=request.remote_addr,
            corporate_enquiry_id=(denied_enq.enquiry_id if denied_enq else None),
            old_status=(denied_enq.status if denied_enq else None),
            new_status=(denied_enq.status if denied_enq else None)
        )
        flash('The requested payment could not be found or you do not have permission to access it.', 'warning')
        resp = redirect(url_for('apartments.list_apartments'))
        resp.headers.update(_PAYMENT_NO_STORE_HEADERS)
        return resp

    def _redirect_after_payment_verification(booking, success, outcome, msg=None):
        """
        Safe post-verification redirect helper (B1-DEF-04):
        - Never places `booking_ref` in redirect URLs or responses for unauthenticated
          or unauthorised callers.
        - Preserves full redirect continuation to booking success/detail for authenticated
          owners and authorised Admins.
        """
        if not current_user.is_authenticated:
            return _unauthenticated_payment_verification_response()

        if not booking or not booking.booking_ref:
            flash('The requested payment could not be found or you do not have permission to access it.', 'warning')
            resp = redirect(url_for('apartments.list_apartments'))
            resp.headers.update(_PAYMENT_NO_STORE_HEADERS)
            return resp

        allowed, _, denied_enq = can_access_booking(current_user, booking, require_manage_bookings=True)
        if not allowed:
            return _denied_authenticated_payment_verification_response(denied_enq=denied_enq)

        if success:
            flash('Payment verified successfully! Your reservation is active and confirmed.', 'success')
            resp = redirect(url_for('bookings.success', booking_ref=booking.booking_ref))
            resp.headers.update(_PAYMENT_NO_STORE_HEADERS)
            return resp

        if outcome in ('transient_error', 'pending', 'config_error', 'db_error'):
            flash('Payment verification is still pending. Please refresh or check back shortly.', 'warning')
        elif outcome == 'inventory_conflict':
            flash(msg or 'Your payment was verified, but the dates are no longer available. Our desk has been notified.', 'warning')
        else:
            flash(msg or 'Payment was not successful or was cancelled. You may retry payment.', 'warning')
        resp = redirect(url_for('bookings.detail', booking_ref=booking.booking_ref))
        resp.headers.update(_PAYMENT_NO_STORE_HEADERS)
        return resp

    def _handle_payment_verification_request(reference, log_label):
        # 1. Fail closed BEFORE any DB lookup or state-changing payment verification
        if not current_user.is_authenticated:
            return _unauthenticated_payment_verification_response()

        ref_clean = str(reference or '').strip()
        if not ref_clean:
            flash('The requested payment could not be found or you do not have permission to access it.', 'warning')
            resp = redirect(url_for('apartments.list_apartments'))
            resp.headers.update(_PAYMENT_NO_STORE_HEADERS)
            return resp

        # 2. Enforce ownership & corporate assignment isolation BEFORE triggering Paystack verification
        payment_obj = Payment.query.filter(
            (Payment.transaction_ref == ref_clean) | (Payment.paystack_reference == ref_clean)
        ).first()
        booking_obj = payment_obj.booking if payment_obj else None
        if booking_obj is not None:
            allowed, _, denied_enq = can_access_booking(current_user, booking_obj, require_manage_bookings=True)
            if not allowed:
                return _denied_authenticated_payment_verification_response(denied_enq=denied_enq)

        try:
            result = payment_service.verify_paystack_payment_detailed(ref_clean)
        except Exception:
            current_app.logger.exception(f"Unexpected error during {log_label}.")
            flash('We could not verify your payment right now. Please try again shortly.', 'warning')
            resp = redirect(url_for('apartments.list_apartments'))
            resp.headers.update(_PAYMENT_NO_STORE_HEADERS)
            return resp

        return _redirect_after_payment_verification(
            booking=result.get('booking'),
            success=result.get('success', False),
            outcome=result.get('outcome'),
            msg=result.get('message'),
        )

    @app.route('/payments/paystack/callback', methods=['GET', 'POST'], endpoint='payments.paystack_callback')
    def paystack_callback():
        reference = request.args.get('reference') or request.args.get('trxref') or request.form.get('reference')
        return _handle_payment_verification_request(reference, 'Paystack callback verification')

    @app.route('/payments/webhook/paystack', methods=['POST'], endpoint='payments.paystack_webhook')
    @csrf.exempt
    def paystack_webhook():
        auth_error = _verify_paystack_webhook_request()
        if auth_error is not None:
            return auth_error

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            current_app.logger.warning("Paystack webhook rejected: Malformed or non-JSON payload.")
            return jsonify({'status': 'error', 'message': 'Invalid JSON payload.'}), 400

        event = data.get('event')
        if not isinstance(event, str) or not event.strip():
            current_app.logger.warning("Paystack webhook rejected: Missing or invalid event field.")
            return jsonify({'status': 'error', 'message': 'Missing or invalid webhook event.'}), 400

        event = event.strip()

        if event == 'charge.success':
            event_data = data.get('data')
            if not isinstance(event_data, dict):
                current_app.logger.warning("Paystack webhook rejected: Missing or invalid event data object.")
                return jsonify({'status': 'error', 'message': 'Invalid webhook event data.'}), 400

            tx_ref = str(event_data.get('reference') or '').strip()
            if not tx_ref:
                current_app.logger.warning("Paystack webhook rejected: Missing transaction reference in charge.success.")
                return jsonify({'status': 'error', 'message': 'Missing transaction reference.'}), 400

            try:
                result = payment_service.verify_paystack_payment_detailed(tx_ref)
            except Exception:
                current_app.logger.exception("Paystack webhook error: Unhandled exception during verification.")
                return jsonify({'status': 'error', 'message': 'Temporary error processing webhook event.'}), 500

            outcome = result.get('outcome')
            if outcome in ('verified', 'already_verified'):
                return jsonify({'status': 'success', 'message': 'Webhook processed successfully.'}), 200
            if outcome in ('duplicate_charge', 'inventory_conflict'):
                current_app.logger.warning(f"Paystack webhook flagged ({outcome}) for reference={tx_ref}.")
                return jsonify({'status': 'flagged', 'message': 'Payment recorded and flagged for manual review.'}), 200
            if outcome in ('transient_error', 'pending', 'config_error'):
                current_app.logger.warning(f"Paystack webhook retryable failure ({outcome}) for reference={tx_ref}.")
                return jsonify({'status': 'error', 'message': 'Temporary verification failure. Please retry.'}), 503
            if outcome == 'db_error':
                current_app.logger.error(f"Paystack webhook database failure for reference={tx_ref}.")
                return jsonify({'status': 'error', 'message': 'Internal error processing webhook event.'}), 500

            current_app.logger.warning(f"Paystack webhook verification failed ({outcome}) for reference={tx_ref}.")
            return jsonify({'status': 'error', 'message': 'Payment verification failed.'}), 422

        current_app.logger.info(f"Paystack webhook event safely ignored: {event}")
        return jsonify({'status': 'ignored', 'message': 'Event type ignored.'}), 200

    @app.route('/payments/verify/<transaction_ref>', endpoint='payments.verify_transaction')
    def verify_transaction(transaction_ref):
        return _handle_payment_verification_request(transaction_ref, 'verify_transaction route')

    @app.route('/payments/<int:payment_id>/proof', methods=['GET'], endpoint='payments.view_payment_proof')
    def view_payment_proof_customer_or_admin(payment_id):
        if not current_user.is_authenticated:
            AuditService.record_durable_audit_event(
                user_id=None,
                action='PAYMENT_PROOF_ACCESS_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied unauthenticated payment proof access attempt on '{request.path}'.",
                ip_address=request.remote_addr
            )
            return deny_unauthenticated_access(message='Please log in to view payment evidence.')

        payment_obj = Payment.query.get(payment_id)
        is_admin = is_authorized_admin_for_records(current_user, require_manage_payments=True)
        booking = payment_obj.booking if payment_obj else None

        if is_admin:
            if not payment_obj or not payment_obj.payment_proof_path:
                return Response(
                    'Payment proof not found.',
                    status=404,
                    mimetype='text/plain',
                    headers={'Cache-Control': 'private, no-store, no-cache, must-revalidate'}
                )
            corp_ok, linked_enq = check_corporate_assignment_access(current_user, booking)
            if not corp_ok and not user_owns_booking(current_user, booking):
                AuditService.record_durable_audit_event(
                    user_id=current_user.user_id,
                    action='PAYMENT_PROOF_ACCESS_DENIED',
                    activity_type='SECURITY_RBAC_DENIAL',
                    module='SECURITY',
                    description=(
                        f"Denied cross-admin corporate payment proof retrieval via '{request.path}' "
                        f"for Payment #{payment_id} (CORP-{linked_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                    ),
                    ip_address=request.remote_addr,
                    corporate_enquiry_id=linked_enq.enquiry_id,
                    old_status=linked_enq.status,
                    new_status=linked_enq.status
                )
                return deny_protected_record_access('payment proof')
        else:
            if not payment_obj or not payment_obj.payment_proof_path or not booking or not user_owns_booking(current_user, booking):
                AuditService.record_durable_audit_event(
                    user_id=current_user.user_id,
                    action='PAYMENT_PROOF_ACCESS_DENIED',
                    activity_type='SECURITY_IDOR_DENIAL',
                    module='SECURITY',
                    description=(
                        f"Denied unauthorised payment proof access attempt on '{request.path}' "
                        f"by user #{current_user.user_id}."
                    ),
                    ip_address=request.remote_addr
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

        if is_admin:
            from app.decorators import audit_failure_response

            booking_ref = booking.booking_ref if booking else 'N/A'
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
