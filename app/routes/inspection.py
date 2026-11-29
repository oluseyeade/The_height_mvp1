from flask import render_template, request, flash, redirect, url_for
from flask_login import current_user
from app.decorators import (
    ADMIN_PERM_BOOKINGS,
    admin_permission_required,
    check_corporate_assignment_access,
    deny_protected_record_access,
)
from app.services import AuditService, InspectionService, BookingService

booking_service = BookingService()
inspection_service = InspectionService()

def init_inspection_routes(app):
    @app.route('/inspections/new/<booking_ref>', methods=['GET', 'POST'], endpoint='inspections.new_inspection')
    @admin_permission_required(ADMIN_PERM_BOOKINGS)
    def new_inspection(booking_ref):
        booking = booking_service.get_booking_by_ref(booking_ref)
        if not booking:
            flash('Booking reference not found.', 'danger')
            return redirect(url_for('admin_panel.dashboard'))

        corp_ok, linked_enq = check_corporate_assignment_access(current_user, booking)
        if not corp_ok:
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='INSPECTION_ACCESS_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied cross-admin corporate inspection access on '{request.path}' "
                    f"(CORP-{linked_enq.enquiry_id}) by acting Admin #{current_user.user_id}."
                ),
                ip_address=request.remote_addr,
                corporate_enquiry_id=linked_enq.enquiry_id,
                old_status=linked_enq.status,
                new_status=linked_enq.status,
            )
            return deny_protected_record_access('booking')

        if request.method == 'POST':
            damage_found = request.form.get('damage_found') == 'yes'
            est_cost = float(request.form.get('estimated_repair_cost', 0.00))
            data = {
                'property_condition': request.form.get('property_condition', 'excellent'),
                'furniture_status': request.form.get('furniture_status', 'good'),
                'electronics_status': request.form.get('electronics_status', 'good'),
                'kitchen_status': request.form.get('kitchen_status', 'good'),
                'bathroom_status': request.form.get('bathroom_status', 'good'),
                'keys_status': request.form.get('keys_status', 'returned'),
                'remotes_status': request.form.get('remotes_status', 'returned'),
                'damage_found': damage_found,
                'damage_description': request.form.get('damage_description', '').strip(),
                'estimated_repair_cost': est_cost,
                'recommendation': request.form.get('recommendation', 'full_refund' if not damage_found else 'partial_refund')
            }

            inspection, msg = inspection_service.create_inspection(booking.booking_id, current_user.user_id, data)
            if inspection:
                flash(msg, 'success')
            else:
                flash(msg, 'danger')
            return redirect(url_for('admin_panel.dashboard'))

        return render_template('admin_panel/inspection_form.html', booking=booking)
