from datetime import datetime
from flask import render_template, request, flash, redirect, url_for, jsonify, current_app, make_response
from flask_login import current_user
from app.decorators import (
    audit_failure_response,
    can_access_booking,
    deny_unauthenticated_access,
    deny_protected_record_access,
    is_authorized_admin_for_records,
    user_owns_booking,
)
from app.services import ApartmentService, BookingService, PaymentService, AuditService
from app.utils import get_booking_session, update_booking_session

apt_service = ApartmentService()
booking_service = BookingService()
payment_service = PaymentService()

def init_booking_routes(app):
    @app.route('/api/apartments/<int:apartment_id>/check-availability', endpoint='apartments.api_check_availability')
    def api_check_availability(apartment_id):
        apartment = apt_service.get_apartment_by_id(apartment_id)
        if not apt_service.is_apartment_bookable(apartment):
            return jsonify({
                "success": False,
                "available": False,
                "message": "This apartment is not available. Please check other available apartments. Thank you."
            }), 409

        check_in_str = (request.args.get('check_in') or '').strip()
        check_out_str = (request.args.get('check_out') or '').strip()
        if check_in_str or check_out_str:
            try:
                check_in = datetime.strptime(check_in_str, '%Y-%m-%d').date()
                check_out = datetime.strptime(check_out_str, '%Y-%m-%d').date()
            except (ValueError, TypeError):
                return jsonify({
                    "success": False,
                    "available": False,
                    "message": "Invalid check-in or check-out date format."
                }), 400
            if check_in < datetime.utcnow().date():
                return jsonify({
                    "success": False,
                    "available": False,
                    "message": "Check-in date cannot be in the past."
                }), 400
            if check_in >= check_out:
                return jsonify({
                    "success": False,
                    "available": False,
                    "message": "Check-out date must be after check-in date."
                }), 400
            avail_count, _ = apt_service.get_category_availability(apartment.category_id, check_in, check_out)
            if avail_count <= 0:
                return jsonify({
                    "success": False,
                    "available": False,
                    "message": "All units in this apartment category are fully booked for your selected dates. Please choose different dates."
                }), 409

        return jsonify({
            "success": True,
            "available": True,
            "message": "Apartment is available."
        }), 200

    @app.route('/bookings/create/<int:apartment_id>', methods=['GET', 'POST'], endpoint='bookings.create')
    def create_booking_route(apartment_id):
        apartment = apt_service.get_apartment_by_id(apartment_id)
        if not apartment:
            if request.is_json or request.headers.get('Accept') == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                return jsonify({
                    "success": False,
                    "available": False,
                    "message": "Apartment not found."
                }), 404
            flash('Apartment not found.', 'danger')
            return redirect(url_for('apartments.list_apartments'))

        # Single Source of Truth DB Availability & Category Inventory Enforcement
        if not apt_service.is_apartment_bookable(apartment):
            if request.is_json or request.headers.get('Accept') == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                return jsonify({
                    "success": False,
                    "available": False,
                    "message": "This apartment is currently unavailable. Please check our available apartments. Thank you."
                }), 409
            
            flash("This apartment is currently unavailable. Please check our available apartments. Thank you.", 'danger')
            return redirect(url_for('apartments.list_apartments'))

        b_session = update_booking_session(apartment=apartment)

        if request.method == 'POST':
            check_in_str = request.form.get('check_in') or b_session.get('check_in')
            check_out_str = request.form.get('check_out') or b_session.get('check_out')
            guest_name = request.form.get('guest_name', '').strip()
            guest_email = request.form.get('guest_email', '').strip()
            guest_phone = request.form.get('guest_phone', '').strip()
            guest_count = request.form.get('guest_count', b_session.get('number_of_guests', 1))
            special_requests = request.form.get('special_requests', '').strip()
            manual_ref = request.form.get('referral_code', '').strip()

            # Update session state with typed guest info and selected dates
            b_session = update_booking_session(
                check_in=check_in_str,
                check_out=check_out_str,
                guests=guest_count,
                apartment=apartment,
                manual_referral_code=manual_ref if manual_ref else None,
                guest_info={
                    'guest_name': guest_name,
                    'guest_email': guest_email,
                    'guest_phone': guest_phone,
                    'special_requests': special_requests
                }
            )

            # Server-Side Registration & Date Validation
            errors = []
            if not guest_name or len(guest_name) < 2:
                errors.append("Please enter your valid Full Name.")
            if not guest_email or '@' not in guest_email:
                errors.append("Please enter a valid Email Address.")
            if not guest_phone or len(guest_phone) < 7:
                errors.append("Please enter a valid Phone Number.")

            try:
                check_in = datetime.strptime(check_in_str, '%Y-%m-%d').date()
                check_out = datetime.strptime(check_out_str, '%Y-%m-%d').date()
                if check_in < datetime.utcnow().date():
                    errors.append("Check-in date cannot be in the past.")
                if check_in >= check_out:
                    errors.append("Check-out date must be after check-in date.")
            except (ValueError, TypeError):
                errors.append("Invalid check-in or check-out date format.")

            # If validation fails: stay on page, preserve values, show errors, do NOT clear form
            if errors:
                for err in errors:
                    flash(err, 'danger')
                return redirect(url_for('apartments.detail', apartment_id=apartment_id))

            user_id = current_user.user_id if current_user.is_authenticated else None
            booking, msg = booking_service.create_booking(
                apartment_id=apartment_id,
                check_in_date=check_in,
                check_out_date=check_out,
                guest_name=guest_name,
                guest_email=guest_email,
                guest_phone=guest_phone,
                guest_count=b_session.get('number_of_guests', 1),
                user_id=user_id,
                referral_code=manual_ref if manual_ref else None,
                special_requests=special_requests,
                booking_token=b_session.get('booking_token')
            )

            if booking:
                b_session['booking_ref'] = booking.booking_ref
                flash(msg, 'success')
                return redirect(url_for('bookings.detail', booking_ref=booking.booking_ref))
            else:
                flash(msg, 'danger')
                return redirect(url_for('apartments.detail', apartment_id=apartment_id))

        return redirect(url_for('apartments.detail', apartment_id=apartment_id))

    @app.route('/bookings/detail/<booking_ref>', methods=['GET', 'POST'], endpoint='bookings.detail')
    def booking_detail(booking_ref):
        # 1. Fail-closed: unauthenticated callers must never access or probe bookings
        if not current_user.is_authenticated:
            AuditService.record_durable_audit_event(
                user_id=None,
                action='BOOKING_ACCESS_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied unauthenticated {request.method} access attempt on '{request.path}'.",
                ip_address=request.remote_addr
            )
            return deny_unauthenticated_access(message='Please log in to view your reservation.')

        booking_service.expire_stale_pending_bookings()
        booking = booking_service.get_booking_by_ref(booking_ref)

        allowed, is_admin_access, denied_enq = can_access_booking(current_user, booking, require_manage_bookings=True)
        if not booking:
            if is_admin_access:
                flash('Booking reference not found.', 'danger')
                return redirect(url_for('admin_panel.manage_bookings'))
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='BOOKING_ACCESS_DENIED',
                activity_type='SECURITY_IDOR_DENIAL',
                module='SECURITY',
                description=f"Denied booking detail request on '{request.path}' by user #{current_user.user_id}.",
                ip_address=request.remote_addr
            )
            return deny_protected_record_access('booking')

        if not allowed:
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='BOOKING_ACCESS_DENIED',
                activity_type='SECURITY_RBAC_DENIAL' if denied_enq else 'SECURITY_IDOR_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate booking detail access on '{request.path}' "
                    f"(CORP-{denied_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                    if denied_enq else
                    f"Denied unauthorised {request.method} booking detail access on '{request.path}' "
                    f"by user #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=(denied_enq.enquiry_id if denied_enq else None),
                old_status=(denied_enq.status if denied_enq else None),
                new_status=(denied_enq.status if denied_enq else None)
            )
            return deny_protected_record_access('booking')

        if request.method == 'POST' and is_admin_access and not user_owns_booking(current_user, booking):
            if not is_authorized_admin_for_records(current_user, require_manage_payments=True):
                AuditService.record_durable_audit_event(
                    user_id=current_user.user_id,
                    action='BOOKING_PAYMENT_ACTION_DENIED',
                    activity_type='SECURITY_RBAC_DENIAL',
                    module='SECURITY',
                    description=(
                        f"Denied payment action on '{request.path}' by acting Admin #{current_user.user_id} "
                        f"without can_manage_payments permission."
                    ),
                    ip_address=request.remote_addr
                )
                return deny_protected_record_access('booking payment')

        if is_admin_access:
            perm_context = (
                'role=SuperAdmin'
                if getattr(current_user, 'is_superadmin', False)
                else ('permission=can_manage_bookings,can_manage_payments' if request.method == 'POST' else 'permission=can_manage_bookings')
            )
            audit_recorded = AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='VIEW_BOOKING_DETAIL',
                activity_type='BOOKING_ACCESS',
                module='BOOKINGS',
                description=(
                    f"Acting officer #{current_user.user_id} ({current_user.full_name}) accessed Booking "
                    f"#{booking.booking_ref} ({request.method}) under {perm_context}."
                ),
                ip_address=request.remote_addr
            )
            if not audit_recorded:
                return audit_failure_response('booking detail', 'VIEW_BOOKING_DETAIL')

        # Single Source of Truth DB Availability Protection
        if booking.apartment and booking.apartment.status != 'available':
            if request.is_json or request.headers.get('Accept') == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                return jsonify({
                    "success": False,
                    "available": False,
                    "message": "This apartment is currently unavailable. Please check our available apartments. Thank you."
                }), 409

            flash("This apartment is currently unavailable. Please check our available apartments. Thank you.", 'danger')
            return redirect(url_for('apartments.list_apartments'))

        b_session = get_booking_session()
        b_session['booking_ref'] = booking_ref

        # Dynamic Server-Side Pricing Calculations
        apt_booking_amount = float(booking.final_amount or booking.total_price)
        caution_fee = float(booking.caution_fee or 50000.00)
        total_payable_online = round(apt_booking_amount + caution_fee, 2)
        booking.total_amount = total_payable_online

        if request.method == 'POST':
            payment_method = request.form.get('payment_method', 'paystack')
            user_id = current_user.user_id if current_user.is_authenticated else None

            if payment_method == 'paystack':
                res, msg = payment_service.initialize_paystack_payment(booking_ref, user_id=user_id)
                if res and res.get('success'):
                    return redirect(res.get('authorization_url'))
                else:
                    flash(msg or "Failed to initialize Paystack checkout. Please try again.", 'danger')
                    return redirect(url_for('bookings.detail', booking_ref=booking_ref))
            else:
                # Server-side authoritative amount: never trust client-submitted deposit_amount
                proof_file = request.files.get('payment_proof')
                payment, msg = payment_service.process_bank_transfer_deposit(
                    booking_id=booking.booking_id,
                    amount=total_payable_online,
                    proof_file=proof_file,
                    upload_folder=current_app.config['UPLOAD_FOLDER'],
                    user_id=user_id
                )

                if payment:
                    flash('Bank transfer proof uploaded successfully! Our Finance Officer will inspect and verify receipt of funds.', 'success')
                    return redirect(url_for('bookings.detail', booking_ref=booking_ref))
                else:
                    flash(msg, 'danger')

        from app.models import Payment, Receipt
        verified_payment = (
            Payment.query.filter_by(
                booking_id=booking.booking_id,
                status='verified',
                verification_status='verified'
            )
            .order_by(Payment.created_at.desc()).first()
        )
        latest_payment = (
            verified_payment
            or Payment.query.filter_by(booking_id=booking.booking_id)
            .order_by(Payment.created_at.desc()).first()
        )
        receipt = Receipt.query.filter_by(payment_id=verified_payment.payment_id).first() if verified_payment else None

        resp = make_response(render_template(
            'bookings/detail.html',
            booking=booking,
            apt_booking_amount=apt_booking_amount,
            caution_fee=caution_fee,
            total_payable_online=total_payable_online,
            latest_payment=latest_payment,
            receipt=receipt
        ))
        resp.headers['Cache-Control'] = 'private, no-store, no-cache, must-revalidate'
        resp.headers['Pragma'] = 'no-cache'
        resp.headers['Expires'] = '0'
        return resp

    @app.route('/bookings/api/summary/<booking_ref>', endpoint='bookings.api_summary')
    def api_summary(booking_ref):
        if not current_user.is_authenticated:
            AuditService.record_durable_audit_event(
                user_id=None,
                action='BOOKING_SUMMARY_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied unauthenticated booking summary API request on '{request.path}'.",
                ip_address=request.remote_addr
            )
            return deny_unauthenticated_access(is_ajax=True)

        booking = booking_service.get_booking_by_ref(booking_ref)
        allowed, is_admin_access, denied_enq = can_access_booking(current_user, booking, require_manage_bookings=True)
        if not booking:
            if is_admin_access:
                return jsonify({"success": False, "message": "Booking reference not found."}), 404
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='BOOKING_SUMMARY_DENIED',
                activity_type='SECURITY_IDOR_DENIAL',
                module='SECURITY',
                description=f"Denied booking summary API request on '{request.path}' by user #{current_user.user_id}.",
                ip_address=request.remote_addr
            )
            return deny_protected_record_access('booking', is_ajax=True)

        if not allowed:
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='BOOKING_SUMMARY_DENIED',
                activity_type='SECURITY_RBAC_DENIAL' if denied_enq else 'SECURITY_IDOR_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate booking summary API access on '{request.path}' "
                    f"(CORP-{denied_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                    if denied_enq else
                    f"Denied unauthorised booking summary API access on '{request.path}' "
                    f"by user #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=(denied_enq.enquiry_id if denied_enq else None),
                old_status=(denied_enq.status if denied_enq else None),
                new_status=(denied_enq.status if denied_enq else None)
            )
            return deny_protected_record_access('booking', is_ajax=True)

        if is_admin_access:
            perm_context = 'role=SuperAdmin' if getattr(current_user, 'is_superadmin', False) else 'permission=can_manage_bookings'
            audit_recorded = AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='VIEW_BOOKING_SUMMARY',
                activity_type='BOOKING_ACCESS',
                module='BOOKINGS',
                description=(
                    f"Acting officer #{current_user.user_id} ({current_user.full_name}) accessed Booking summary "
                    f"#{booking.booking_ref} under {perm_context}."
                ),
                ip_address=request.remote_addr
            )
            if not audit_recorded:
                return audit_failure_response('booking summary', 'VIEW_BOOKING_SUMMARY', is_ajax=True)

        if booking.apartment and booking.apartment.status != 'available':
            return jsonify({
                "success": False,
                "available": False,
                "message": "This apartment is currently unavailable. Please check our available apartments. Thank you."
            }), 409

        original_amount = float(booking.total_price)
        discount_amount = float(booking.discount_amount or 0.0)
        amount_payable = float(booking.final_amount)
        caution_fee = float(booking.caution_fee or 50000.00)
        total_payable_online = round(amount_payable + caution_fee, 2)

        payload = {
            "booking_amount": original_amount,
            "customer_discount": discount_amount,
            "amount_payable": amount_payable,
            "caution_fee": caution_fee,
            "total_payable_online": total_payable_online,
            "referral_applied": bool(booking.agent_id),
        }
        if is_admin_access:
            payload["agent_commission"] = round(original_amount * 0.07, 2) if booking.agent_id else 0.0
            payload["agent_id"] = booking.agent_id

        resp = jsonify(payload)
        resp.headers['Cache-Control'] = 'private, no-store, no-cache, must-revalidate'
        return resp

    @app.route('/bookings/success/<booking_ref>', endpoint='bookings.success')
    def booking_success(booking_ref):
        from app.models import Payment, Receipt

        if not current_user.is_authenticated:
            AuditService.record_durable_audit_event(
                user_id=None,
                action='BOOKING_SUCCESS_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied unauthenticated booking confirmation page access on '{request.path}'.",
                ip_address=request.remote_addr
            )
            return deny_unauthenticated_access(message='Please log in to view your booking confirmation.')

        booking = booking_service.get_booking_by_ref(booking_ref)
        allowed, is_admin_access, denied_enq = can_access_booking(current_user, booking, require_manage_bookings=True)
        if not booking:
            if is_admin_access:
                flash('Booking reference not found.', 'danger')
                return redirect(url_for('admin_panel.manage_bookings'))
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='BOOKING_SUCCESS_DENIED',
                activity_type='SECURITY_IDOR_DENIAL',
                module='SECURITY',
                description=f"Denied booking confirmation page access on '{request.path}' by user #{current_user.user_id}.",
                ip_address=request.remote_addr
            )
            return deny_protected_record_access('booking')

        if not allowed:
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='BOOKING_SUCCESS_DENIED',
                activity_type='SECURITY_RBAC_DENIAL' if denied_enq else 'SECURITY_IDOR_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate booking confirmation access on '{request.path}' "
                    f"(CORP-{denied_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                    if denied_enq else
                    f"Denied unauthorised booking confirmation page access on '{request.path}' "
                    f"by user #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=(denied_enq.enquiry_id if denied_enq else None),
                old_status=(denied_enq.status if denied_enq else None),
                new_status=(denied_enq.status if denied_enq else None)
            )
            return deny_protected_record_access('booking')

        if is_admin_access:
            perm_context = 'role=SuperAdmin' if getattr(current_user, 'is_superadmin', False) else 'permission=can_manage_bookings'
            audit_recorded = AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='VIEW_BOOKING_SUCCESS',
                activity_type='BOOKING_ACCESS',
                module='BOOKINGS',
                description=(
                    f"Acting officer #{current_user.user_id} ({current_user.full_name}) viewed Booking confirmation "
                    f"#{booking.booking_ref} under {perm_context}."
                ),
                ip_address=request.remote_addr
            )
            if not audit_recorded:
                return audit_failure_response('booking confirmation', 'VIEW_BOOKING_SUCCESS')

        # Mandatory Security Guard: Block access to success page if payment is not verified!
        is_verified = (
            (booking.payment_status and booking.payment_status.upper() in ['VERIFIED', 'PAID', 'SUCCESS']) and
            (booking.status and booking.status.upper() in ['CONFIRMED', 'ACTIVE', 'CHECKED_IN', 'COMPLETED'])
        )
        if not is_verified:
            flash('Payment verification pending or incomplete. Please complete payment to view receipt.', 'warning')
            return redirect(url_for('bookings.detail', booking_ref=booking_ref))

        verified_payment = (
            Payment.query.filter_by(
                booking_id=booking.booking_id,
                status='verified',
                verification_status='verified'
            )
            .order_by(Payment.created_at.desc()).first()
        )
        latest_payment = (
            verified_payment
            or Payment.query.filter_by(booking_id=booking.booking_id)
            .order_by(Payment.created_at.desc()).first()
        )
        receipt = None
        if verified_payment:
            receipt = Receipt.query.filter_by(payment_id=verified_payment.payment_id).first()

        apt_booking_amount = float(booking.final_amount or booking.total_price)
        caution_fee = float(booking.caution_fee or 50000.00)
        total_paid = float(latest_payment.amount) if latest_payment else round(apt_booking_amount + caution_fee, 2)
        num_nights = (booking.check_out - booking.check_in).days if booking.check_in and booking.check_out else 1

        # Clear temporary referral & booking session data upon viewing success page
        from app.utils import clear_booking_session
        clear_booking_session()

        resp = make_response(render_template(
            'bookings/success.html',
            booking=booking,
            payment=latest_payment,
            receipt=receipt,
            apt_booking_amount=apt_booking_amount,
            caution_fee=caution_fee,
            total_paid=total_paid,
            num_nights=num_nights
        ))
        resp.headers['Cache-Control'] = 'private, no-store, no-cache, must-revalidate'
        resp.headers['Pragma'] = 'no-cache'
        resp.headers['Expires'] = '0'
        return resp
