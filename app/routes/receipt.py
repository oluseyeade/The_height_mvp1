from flask import render_template, flash, redirect, url_for, request, make_response
from flask_login import current_user
from app.decorators import (
    audit_failure_response,
    is_authorized_admin_for_records,
    check_corporate_assignment_access,
    user_owns_booking,
    deny_unauthenticated_access,
    deny_protected_record_access,
)
from app.models import Receipt
from app.services import AuditService


def init_receipt_routes(app):
    @app.route('/receipts/<receipt_number>', endpoint='receipts.view_receipt')
    def view_receipt(receipt_number):
        # 1. Fail-closed: unauthenticated callers must never access receipts or probe existence
        if not current_user.is_authenticated:
            AuditService.record_durable_audit_event(
                user_id=None,
                action='RECEIPT_ACCESS_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied unauthenticated access attempt to receipt endpoint '{request.path}'.",
                ip_address=request.remote_addr
            )
            return deny_unauthenticated_access(message='Please log in to view your receipt.')

        can_pay = is_authorized_admin_for_records(current_user, require_manage_payments=True)
        can_book = is_authorized_admin_for_records(current_user, require_manage_bookings=True)
        is_admin = can_pay or can_book

        receipt = Receipt.query.filter_by(receipt_number=receipt_number).first()
        booking = receipt.payment.booking if (receipt and receipt.payment) else None

        if is_admin:
            if not receipt:
                flash('Receipt not found.', 'danger')
                return redirect(url_for('admin_panel.manage_bookings'))
            corp_ok, linked_enq = check_corporate_assignment_access(current_user, booking)
            if not corp_ok and not user_owns_booking(current_user, booking):
                AuditService.record_durable_audit_event(
                    user_id=current_user.user_id,
                    action='RECEIPT_ACCESS_DENIED',
                    activity_type='SECURITY_RBAC_DENIAL',
                    module='SECURITY',
                    description=(
                        f"Denied cross-admin corporate receipt access on '{request.path}' "
                        f"(CORP-{linked_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                    ),
                    ip_address=request.remote_addr,
                    corporate_enquiry_id=linked_enq.enquiry_id,
                    old_status=linked_enq.status,
                    new_status=linked_enq.status
                )
                return deny_protected_record_access('receipt')

            perm_context = (
                'role=SuperAdmin'
                if getattr(current_user, 'is_superadmin', False)
                else f"permission={'can_manage_payments' if can_pay else 'can_manage_bookings'}"
            )
            booking_ref = booking.booking_ref if booking else 'N/A'
            audit_recorded = AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='VIEW_RECEIPT',
                activity_type='RECEIPT_ACCESS',
                module='PAYMENTS',
                description=(
                    f"Acting officer #{current_user.user_id} ({current_user.full_name}) viewed Receipt "
                    f"#{receipt.receipt_number} (Booking {booking_ref}) under {perm_context}."
                ),
                ip_address=request.remote_addr
            )
            if not audit_recorded:
                return audit_failure_response('receipt', 'VIEW_RECEIPT')
        else:
            if not receipt or not booking or not user_owns_booking(current_user, booking):
                AuditService.record_durable_audit_event(
                    user_id=current_user.user_id,
                    action='RECEIPT_ACCESS_DENIED',
                    activity_type='SECURITY_IDOR_DENIAL',
                    module='SECURITY',
                    description=(
                        f"Denied unauthorised receipt access attempt on '{request.path}' "
                        f"by user #{current_user.user_id}."
                    ),
                    ip_address=request.remote_addr
                )
                return deny_protected_record_access('receipt')

        resp = make_response(render_template('receipts/receipt_template.html', receipt=receipt))
        resp.headers['Cache-Control'] = 'private, no-store, no-cache, must-revalidate'
        resp.headers['Pragma'] = 'no-cache'
        resp.headers['Expires'] = '0'
        return resp
