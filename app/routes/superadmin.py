import csv
import io
from flask import render_template, request, flash, redirect, url_for, jsonify, Response
from flask_login import current_user
from app.decorators import superadmin_only
from app.services import ApartmentService
from app.models import Booking, Payment, AgentCommission, Refund, Apartment
from app.extensions import db

apt_service = ApartmentService()

def init_superadmin_routes(app):
    @app.route('/superadmin/', endpoint='superadmin_panel.dashboard')
    @app.route('/superadmin/dashboard')
    @superadmin_only
    def superadmin_dashboard_route():
        apartments = apt_service.get_all_active_apartments()
        pricing_categories = apt_service.get_category_showcase()

        # Compute Financial & Operational Metrics
        # Earned booking revenue includes ONLY cleanly verified payments (status='verified' AND
        # verification_status='verified'). Conflicted payments (inventory_conflict / cancelled_conflict)
        # and duplicate charges remain visible in dedicated reconciliation metrics without inflating revenue.
        all_bookings = Booking.query.all()
        verified_payments = Payment.query.filter_by(
            status='verified',
            verification_status='verified'
        ).all()
        total_revenue = sum(float(p.amount or 0) for p in verified_payments)

        conflict_payments = Payment.query.filter(
            Payment.verification_status.in_(['inventory_conflict', 'cancelled_conflict'])
        ).all()
        conflict_payments_amount = sum(float(p.amount or 0) for p in conflict_payments)
        conflict_payments_count = len(conflict_payments)

        duplicate_payments = Payment.query.filter(
            (Payment.status == 'duplicate_charge') | (Payment.verification_status == 'duplicate_review')
        ).all()
        duplicate_payments_amount = sum(float(p.amount or 0) for p in duplicate_payments)
        duplicate_payments_count = len(duplicate_payments)

        # Accommodation revenue excludes refundable caution fees and unpaid corporate bookings.
        verified_accommodation_revenue = sum(
            float(b.final_amount if b.final_amount is not None else (b.total_price or 0.0))
            for b in all_bookings
            if b.status in ['confirmed', 'CONFIRMED', 'checked_in', 'CHECKED_IN', 'checked_out', 'CHECKED_OUT', 'completed', 'COMPLETED']
            and (b.payment_status or '').strip().upper() in ('VERIFIED', 'PAID', 'SUCCESS')
        )
        pending_corporate_amount = sum(
            float(b.total_amount if b.total_amount is not None else ((b.final_amount or b.total_price or 0.0) + (b.caution_fee or 50000.00)))
            for b in all_bookings
            if (b.source or '').strip().lower() == 'corporate'
            and (b.status or '').strip().lower() not in ('cancelled', 'canceled', 'expired')
            and (b.payment_status or '').strip().upper() not in ('VERIFIED', 'PAID', 'SUCCESS')
        )

        # Caution-fee liability includes ONLY bookings with verified payments so unpaid
        # corporate bookings are never treated as collected caution money.
        caution_fee_liability = sum(
            float(b.caution_fee_amount or b.caution_fee or 50000.00)
            for b in all_bookings
            if b.status in ['confirmed', 'CONFIRMED', 'checked_in', 'CHECKED_IN']
            and (b.payment_status or '').strip().upper() in ('VERIFIED', 'PAID', 'SUCCESS')
        )
        
        all_refunds = Refund.query.all()
        pending_refunds_cnt = len([r for r in all_refunds if r.refund_status == 'pending_approval'])
        completed_refunds_val = sum(float(r.refund_amount) for r in all_refunds if r.refund_status == 'processed')

        all_commissions = AgentCommission.query.all()
        total_agent_commissions = sum(float(c.commission_amount) for c in all_commissions)

        total_apts = len(Apartment.query.all()) or 1
        available_apts = len(Apartment.query.filter_by(status='available').all())
        occupancy_rate = round(((total_apts - available_apts) / total_apts) * 100, 1)

        metrics = {
            'total_revenue': total_revenue,
            'verified_accommodation_revenue': verified_accommodation_revenue,
            'pending_corporate_amount': pending_corporate_amount,
            'conflict_payments_amount': conflict_payments_amount,
            'conflict_payments_count': conflict_payments_count,
            'duplicate_payments_amount': duplicate_payments_amount,
            'duplicate_payments_count': duplicate_payments_count,
            'caution_fee_liability': caution_fee_liability,
            'pending_refunds_count': pending_refunds_cnt,
            'completed_refunds_amount': completed_refunds_val,
            'total_agent_commissions': total_agent_commissions,
            'occupancy_rate': occupancy_rate,
            'total_bookings': len(all_bookings),
            'confirmed_bookings': len([b for b in all_bookings if b.status in ['confirmed', 'CONFIRMED']])
        }

        return render_template('dashboard/superadmin_dashboard.html', apartments=apartments, pricing_categories=pricing_categories, metrics=metrics, refunds=all_refunds, bookings=all_bookings)

    @app.route('/superadmin/add-property', methods=['GET', 'POST'], endpoint='superadmin_panel.add_property')
    @superadmin_only
    def add_property():
        import os
        from flask import current_app
        from app.models import Category, Amenity, Apartment, ApartmentImage, ApartmentAmenity
        from app.services import NotificationService

        # Mandatory Server-Side SuperAdmin Authorization Check
        if not current_user.is_authenticated or not getattr(current_user, 'is_superadmin', False):
            flash('Unauthorized access: SuperAdmin privileges required for Property Onboarding.', 'danger')
            return redirect(url_for('public.index'))

        # Seed standard amenities if empty
        standard_amenities = [
            ("Wi-Fi", "fas fa-wifi", "Connectivity"),
            ("24-Hour Power Generator", "fas fa-bolt", "Utilities"),
            ("Air Conditioning", "fas fa-snowflake", "Comfort"),
            ("Swimming Pool", "fas fa-swimmer", "Leisure"),
            ("Fitness Gym", "fas fa-dumbbell", "Leisure"),
            ("Fully Equipped Kitchen", "fas fa-utensils", "Dining"),
            ("Smart TV & Netflix", "fas fa-tv", "Entertainment"),
            ("Security & CCTV", "fas fa-shield-alt", "Safety"),
            ("Washing Machine", "fas fa-soap", "Laundry"),
            ("Dedicated Workspace", "fas fa-laptop-house", "Work"),
            ("Elevator Access", "fas fa-elevator", "Accessibility"),
            ("Private Balcony", "fas fa-store-alt", "Outdoors"),
            ("Private Parking", "fas fa-parking", "Parking"),
            ("Water Supply & Treatment", "fas fa-faucet", "Utilities")
        ]

        for a_name, a_icon, a_cat in standard_amenities:
            if not Amenity.query.filter_by(name=a_name).first():
                db.session.add(Amenity(name=a_name, icon=a_icon, category=a_cat, is_active=True))
        db.session.commit()

        categories = Category.query.filter_by(is_active=True).all()
        amenities = Amenity.query.filter_by(is_active=True).all()

        if request.method == 'POST':
            title = request.form.get('title', '').strip()
            description = request.form.get('description', '').strip()
            category_id = request.form.get('category_id', type=int)
            price_per_night = request.form.get('price_per_night', type=float)
            bedrooms = request.form.get('bedrooms', 1, type=int)
            bathrooms = request.form.get('bathrooms', 1, type=int)
            capacity = request.form.get('capacity', 2, type=int)
            square_feet = request.form.get('square_feet', type=int)
            status = request.form.get('status', 'available').strip()
            is_featured = True if request.form.get('is_featured') == '1' else False
            
            # Address & Location Fields
            address = request.form.get('address', '').strip()
            neighborhood = request.form.get('neighborhood', '').strip()
            city = request.form.get('city', 'Ikeja').strip()
            state = request.form.get('state', 'Lagos State').strip()
            latitude = request.form.get('latitude', '').strip()
            longitude = request.form.get('longitude', '').strip()

            if not title or not description or not category_id or not price_per_night:
                flash("Title, description, category, and price per night are required.", "danger")
                return render_template('dashboard/add_property.html', categories=categories, amenities=amenities)

            # Combine full description with location & address details
            full_desc = f"{description}\n\n📍 Address: {address}, {neighborhood}, {city}, {state}\n🌍 Location: Lat {latitude}, Long {longitude}"

            # Step 1: Create Apartment Entity (Policy 1: enforce >=5 valid published images for 'available')
            saved_disk_paths = []
            committed = False
            apartment = None
            saved_images = []
            effective_status = 'draft'
            auto_drafted = False
            try:
                from datetime import datetime
                from app.services import ApartmentService, AuditService

                requested_status = (status or 'draft').strip().lower()
                if requested_status not in ('available', 'unavailable', 'draft'):
                    requested_status = 'draft'

                # Validate & stage uploaded images first in secure private storage
                uploaded_files = request.files.getlist('images')
                non_empty_files = [f for f in uploaded_files if f and f.filename]
                if len(non_empty_files) > ApartmentService.MAX_IMAGES_PER_APARTMENT:
                    flash(
                        f"You can upload at most {ApartmentService.MAX_IMAGES_PER_APARTMENT} images per apartment.",
                        "danger"
                    )
                    return render_template('dashboard/add_property.html', categories=categories, amenities=amenities)

                cover_index = request.form.get('cover_image_index', 0, type=int)
                staged_entries = []
                rejected_upload_count = 0

                for idx, file in enumerate(uploaded_files):
                    if not file or not file.filename:
                        continue
                    rel_url, abs_path, val_err = ApartmentService.validate_and_save_private_image(file)
                    if val_err:
                        rejected_upload_count += 1
                        continue
                    saved_disk_paths.append((rel_url, abs_path))
                    raw_cat = request.form.get(f'category_{idx}', 'other')
                    clean_cat, cat_err = ApartmentService.normalize_image_category(raw_cat, allow_default=True)
                    if cat_err:
                        clean_cat = 'other'
                    staged_entries.append({
                        'rel_url': rel_url,
                        'is_cover': (idx == cover_index),
                        'caption': (request.form.get(f'caption_{idx}', f"{title} Photo") or '').strip()[:150] or None,
                        'category': clean_cat,
                    })

                effective_status = requested_status
                if requested_status == 'available' and len(staged_entries) < ApartmentService.MIN_PUBLISHED_IMAGES:
                    effective_status = 'draft'
                    auto_drafted = True

                apartment = Apartment(
                    title=title,
                    description=full_desc,
                    category_id=category_id,
                    price_per_night=price_per_night,
                    bedrooms=bedrooms,
                    bathrooms=bathrooms,
                    capacity=capacity,
                    square_feet=square_feet,
                    status=effective_status,
                    is_featured=is_featured,
                    created_by=current_user.user_id
                )
                db.session.add(apartment)
                db.session.flush()

                # Step 2: Associate Selected Amenities
                selected_amenity_ids = request.form.getlist('amenities')
                for am_id in selected_amenity_ids:
                    try:
                        db.session.add(ApartmentAmenity(apartment_id=apartment.apartment_id, amenity_id=int(am_id)))
                    except ValueError:
                        pass

                # Step 3: Persist validated ApartmentImage rows
                now_utc = datetime.utcnow()
                for sort_idx, entry in enumerate(staged_entries, start=1):
                    img_obj = ApartmentImage(
                        apartment_id=apartment.apartment_id,
                        uploaded_by=current_user.user_id,
                        image_url=entry['rel_url'],
                        is_cover=entry['is_cover'],
                        caption=entry['caption'],
                        category=entry['category'],
                        is_published=True,
                        sort_order=sort_idx,
                        upload_date=now_utc,
                        updated_at=now_utc
                    )
                    db.session.add(img_obj)
                    saved_images.append(img_obj)

                # Ensure at least one image is marked as cover when images exist
                if saved_images and not any(i.is_cover for i in saved_images):
                    saved_images[0].is_cover = True

                # Step 4: Audit Log (atomic with DB transaction)
                draft_note = (
                    f" [AUTO-DRAFT: requested 'available' with {len(saved_images)}/{ApartmentService.MIN_PUBLISHED_IMAGES} valid images]"
                    if auto_drafted else ""
                )
                AuditService.add_audit_log(
                    user_id=current_user.user_id,
                    action='CREATE_PROPERTY',
                    activity_type='PROPERTY_ONBOARDING',
                    module='PROPERTIES',
                    ip_address=request.remote_addr,
                    description=(
                        f"Superadmin {current_user.full_name} created property '{title}' (#{apartment.apartment_id}) "
                        f"with status='{effective_status}' and {len(saved_images)} validated image(s){draft_note}."
                    )
                )

                db.session.commit()
                committed = True

            except Exception as e:
                if not committed:
                    db.session.rollback()
                    from app.services import ApartmentService
                    for staged_item in saved_disk_paths:
                        if isinstance(staged_item, tuple):
                            ApartmentService.cleanup_staged_private_object(staged_item[0], staged_item[1])
                        else:
                            ApartmentService.cleanup_staged_private_object(None, staged_item)
                flash(f"Failed to create property: {str(e)}", "danger")
                return render_template('dashboard/add_property.html', categories=categories, amenities=amenities)

            # FAIL-2: Post-commit notification is strictly isolated so failures NEVER delete committed files
            try:
                NotificationService.create_notification(
                    title=f"New Property Listed: {title}",
                    message=f"Superadmin {current_user.full_name} onboarded property '{title}' ({effective_status}) with {len(saved_images)} images.",
                    notification_type='PROPERTY',
                    related_type='PROPERTY',
                    related_id=str(apartment.apartment_id)
                )
            except Exception as notif_err:
                current_app.logger.warning(
                    f"[PROPERTY] Post-commit notification failed for Apartment #{apartment.apartment_id}: {type(notif_err).__name__}"
                )

            if auto_drafted:
                gallery_url = url_for('admin_panel.manage_gallery', apartment_id=apartment.apartment_id)
                flash(
                    f"Property '{title}' was saved as DRAFT because at least {ApartmentService.MIN_PUBLISHED_IMAGES} "
                    f"valid published photographs are required before publishing (currently {len(saved_images)}). "
                    f"Upload the remaining photographs in the Room Gallery ({gallery_url}) and then publish.",
                    "warning"
                )
                return redirect(gallery_url)

            flash(f"Property '{title}' created successfully!", "success")
            return redirect(url_for('superadmin_panel.dashboard'))

        return render_template('dashboard/add_property.html', categories=categories, amenities=amenities)

    @app.route('/superadmin/apartments/<int:apartment_id>/availability', methods=['POST'], endpoint='superadmin_panel.update_apartment_availability')
    @superadmin_only
    def update_availability_route(apartment_id):
        from app.services import ApartmentService, AuditService

        # Mandatory Server-Side SuperAdmin Authorization Check
        if not current_user.is_authenticated or not getattr(current_user, 'is_superadmin', False):
            if request.is_json or request.headers.get('Accept') == 'application/json':
                return jsonify({'success': False, 'error': 'Unauthorized. Only Super Admin can modify apartment availability.'}), 403
            flash('Unauthorized. Only Super Admin can modify apartment availability.', 'danger')
            return redirect(url_for('public.index'))

        from app.models import Apartment as ApartmentModel
        apartment = ApartmentModel.query.filter_by(apartment_id=apartment_id).with_for_update().first()
        if not apartment:
            if request.is_json or request.headers.get('Accept') == 'application/json':
                return jsonify({'success': False, 'error': 'Apartment not found.'}), 404
            flash('Apartment not found.', 'danger')
            return redirect(url_for('superadmin_panel.dashboard'))

        new_status = (request.form.get('status') or (request.json.get('status') if request.is_json else '') or '').strip().lower()
        if new_status not in ['available', 'unavailable', 'draft']:
            if request.is_json or request.headers.get('Accept') == 'application/json':
                return jsonify({'success': False, 'error': 'Invalid status. Must be "available", "unavailable", or "draft".'}), 400
            flash('Invalid status provided.', 'danger')
            return redirect(url_for('superadmin_panel.dashboard'))

        old_status = (apartment.status or '').strip().lower()

        # Five-photograph publication policy when transitioning a room to 'available'
        if new_status == 'available' and old_status != 'available':
            readiness = ApartmentService.get_room_publication_readiness(apartment)
            if readiness and not readiness['meets_minimum']:
                _record_superadmin_rejection_audit(
                    user_id=current_user.user_id,
                    action='PUBLISH_APARTMENT_REJECTED',
                    activity_type='PROPERTY_PUBLICATION_REJECTED',
                    module='PROPERTIES',
                    description=(
                        f"Rejected publishing Apartment #{apartment_id} ('{apartment.display_title}') "
                        f"from '{old_status}' -> 'available': only {readiness['published_count']} of "
                        f"{readiness['min_required']} required published photographs present."
                    ),
                    ip_address=request.remote_addr
                )
                err_msg = (
                    f"Cannot publish '{apartment.display_title}': at least {readiness['min_required']} "
                    f"published photographs are required (currently {readiness['published_count']})."
                )
                if request.is_json or request.headers.get('Accept') == 'application/json':
                    return jsonify({'success': False, 'error': err_msg, 'readiness': readiness}), 400
                flash(err_msg, 'danger')
                return redirect(url_for('admin_panel.manage_gallery', apartment_id=apartment_id))

        apartment.status = new_status
        AuditService.add_audit_log(
            user_id=current_user.user_id,
            action='UPDATE_APARTMENT_STATUS',
            activity_type='PROPERTY_STATUS_CHANGE',
            module='PROPERTIES',
            ip_address=request.remote_addr,
            description=(
                f"Updated Apartment #{apartment_id} ('{apartment.display_title}') status "
                f"'{old_status}' -> '{new_status}'."
            )
        )
        db.session.commit()

        msg = f"Apartment '{apartment.title}' availability updated to '{new_status}' successfully."
        if request.is_json or request.headers.get('Accept') == 'application/json':
            return jsonify({'success': True, 'apartment_id': apartment_id, 'status': new_status, 'message': msg}), 200

        flash(msg, 'success')
        return redirect(request.referrer or url_for('superadmin_panel.dashboard'))

    def _record_superadmin_rejection_audit(**kwargs):
        from flask import current_app
        from app.services import AuditService

        audit_recorded = AuditService.record_durable_audit_event(**kwargs)
        if not audit_recorded:
            current_app.logger.warning(
                f"[AUDIT] Security rejection '{kwargs.get('action', 'UNKNOWN')}' proceeded without persisted durable audit record."
            )
        return audit_recorded

    def _enforce_superadmin_export_access(export_name, reject_action):
        from app.decorators import is_active_superadmin, is_ajax_request

        is_ajax = is_ajax_request()
        if not current_user.is_authenticated:
            _record_superadmin_rejection_audit(
                user_id=None,
                action=reject_action,
                activity_type='EXPORT_REJECTED',
                module='SECURITY',
                description=f"Rejected unauthenticated SuperAdmin export attempt on '{export_name}'.",
                ip_address=request.remote_addr
            )
            if is_ajax:
                return jsonify({
                    'success': False,
                    'message': 'Session expired or authentication required. Please log in.',
                    'redirect': url_for('auth.login')
                }), 401
            flash('Please log in to access this section.', 'warning')
            return redirect(url_for('auth.login'))

        if (getattr(current_user, 'status', None) or '').strip().lower() != 'active':
            _record_superadmin_rejection_audit(
                user_id=current_user.user_id,
                action=reject_action,
                activity_type='EXPORT_REJECTED',
                module='SECURITY',
                description=f"Rejected SuperAdmin export attempt on '{export_name}' by inactive user #{current_user.user_id}.",
                ip_address=request.remote_addr
            )
            if is_ajax:
                return jsonify({'success': False, 'message': 'Unauthorized access: Your account is suspended or deactivated.'}), 403
            flash('Unauthorized access: Your account is suspended or deactivated.', 'danger')
            return redirect(url_for('public.index'))

        if not is_active_superadmin(current_user):
            user_role = getattr(current_user, 'role', None)
            user_level = user_role.hierarchy_level if (user_role and hasattr(user_role, 'hierarchy_level')) else 1
            _record_superadmin_rejection_audit(
                user_id=current_user.user_id,
                action=reject_action,
                activity_type='EXPORT_REJECTED',
                module='SECURITY',
                description=(
                    f"Rejected unauthorised SuperAdmin export attempt on '{export_name}' by user #{current_user.user_id} "
                    f"(role='{user_role.role_name if user_role else 'Unknown'}', level={user_level})."
                ),
                ip_address=request.remote_addr
            )
            if is_ajax:
                return jsonify({'success': False, 'message': 'Unauthorized access: Insufficient hierarchy level.'}), 403
            flash('Unauthorized access: Insufficient hierarchy level.', 'danger')
            return redirect(url_for('public.index'))

        return None

    @app.route('/admin/reports/export', endpoint='admin_panel.export_report')
    def export_report():
        from app.services import AuditService

        denied_resp = _enforce_superadmin_export_access('/admin/reports/export', 'SUPERADMIN_REPORT_EXPORT_REJECTED')
        if denied_resp is not None:
            return denied_resp

        report_type = (request.args.get('type', 'revenue') or 'revenue').strip().lower()
        allowed_report_types = {'revenue', 'refunds', 'commissions', 'bookings'}
        if report_type not in allowed_report_types:
            _record_superadmin_rejection_audit(
                user_id=current_user.user_id,
                action='SUPERADMIN_REPORT_EXPORT_REJECTED',
                activity_type='EXPORT_REJECTED',
                module='SECURITY',
                description=f"Rejected SuperAdmin report export with unsupported type='{report_type}' by user #{current_user.user_id}.",
                ip_address=request.remote_addr
            )
            flash('Invalid report export type requested.', 'danger')
            return redirect(url_for('superadmin_panel.dashboard'))

        output = io.StringIO()
        writer = csv.writer(output)
        row_count = 0

        if report_type == 'revenue':
            writer.writerow([
                'Payment ID', 'Booking Ref', 'Amount (NGN)', 'Net Accommodation (NGN)',
                'Refundable Caution Fee (NGN)', 'Payment Method', 'Payment Source',
                'Status', 'Verification Status', 'Revenue Classification', 'Date'
            ])
            payments = Payment.query.all()
            row_count = len(payments)
            for p in payments:
                b = p.booking
                ref = b.booking_ref if b else 'N/A'
                p_status = (p.status or '').strip().lower()
                v_status = (p.verification_status or '').strip().lower()
                if p_status == 'verified' and v_status == 'verified':
                    classification = 'Earned Booking Revenue'
                elif v_status in ('inventory_conflict', 'cancelled_conflict'):
                    classification = 'Conflict Review (Excluded from Earned Revenue)'
                elif p_status == 'duplicate_charge' or v_status == 'duplicate_review':
                    classification = 'Duplicate Charge Review (Excluded from Earned Revenue)'
                else:
                    classification = 'Not Verified'
                if b is None:
                    caution_val = 0.00
                elif b.caution_fee is not None:
                    caution_val = float(b.caution_fee)
                elif b.caution_fee_amount is not None:
                    caution_val = float(b.caution_fee_amount)
                else:
                    caution_val = 0.00
                net_accomm = float(b.final_amount if (b and b.final_amount is not None) else (b.total_price if b else 0.00))
                pay_source = (p.payment_source or (b.source if b else 'website') or 'website')
                writer.writerow([
                    p.payment_id,
                    AuditService.sanitize_csv_cell(ref),
                    p.amount,
                    f"{net_accomm:.2f}",
                    f"{caution_val:.2f}",
                    AuditService.sanitize_csv_cell(p.payment_method),
                    AuditService.sanitize_csv_cell(pay_source),
                    AuditService.sanitize_csv_cell(p.status),
                    AuditService.sanitize_csv_cell(p.verification_status or 'N/A'),
                    AuditService.sanitize_csv_cell(classification),
                    p.created_at
                ])
        elif report_type == 'refunds':
            writer.writerow(['Refund ID', 'Booking Ref', 'Refund Type', 'Amount (NGN)', 'Reason', 'Status', 'Date'])
            refunds = Refund.query.all()
            row_count = len(refunds)
            for r in refunds:
                ref = r.booking.booking_ref if r.booking else 'N/A'
                writer.writerow([
                    r.refund_id,
                    AuditService.sanitize_csv_cell(ref),
                    AuditService.sanitize_csv_cell(r.refund_type),
                    r.refund_amount,
                    AuditService.sanitize_csv_cell(r.refund_reason),
                    AuditService.sanitize_csv_cell(r.refund_status),
                    r.created_at
                ])
        elif report_type == 'commissions':
            writer.writerow(['Commission ID', 'Agent ID', 'Booking Ref', 'Commission Amount (NGN)', 'Status', 'Date'])
            commissions = AgentCommission.query.all()
            row_count = len(commissions)
            for c in commissions:
                ref = c.booking.booking_ref if c.booking else 'N/A'
                writer.writerow([
                    c.commission_id,
                    c.agent_id,
                    AuditService.sanitize_csv_cell(ref),
                    c.commission_amount,
                    AuditService.sanitize_csv_cell(c.payment_status),
                    c.created_at
                ])
        else:
            writer.writerow(['Booking Ref', 'Guest Name', 'Check In', 'Check Out', 'Total (NGN)', 'Status'])
            bookings = Booking.query.all()
            row_count = len(bookings)
            for b in bookings:
                writer.writerow([
                    AuditService.sanitize_csv_cell(b.booking_ref),
                    AuditService.sanitize_csv_cell(b.guest_name),
                    b.check_in,
                    b.check_out,
                    b.final_amount,
                    AuditService.sanitize_csv_cell(b.status)
                ])

        audit_recorded = AuditService.record_durable_audit_event(
            user_id=current_user.user_id,
            action='EXPORT_FINANCIAL_REPORT',
            activity_type='REPORT_EXPORT',
            module='SUPERADMIN',
            description=f"SuperAdmin {current_user.full_name} exported '{report_type}' CSV report ({row_count} record(s)).",
            ip_address=request.remote_addr
        )
        if not audit_recorded:
            from app.decorators import audit_failure_response
            return audit_failure_response('financial report export', 'EXPORT_FINANCIAL_REPORT')

        output.seek(0)
        return Response(output.getvalue(), mimetype='text/csv', headers={'Content-Disposition': f'attachment; filename={report_type}_report.csv'})

    # -------------------------------------------------------------------------
    # ENTERPRISE SUPERADMIN ADMIN MANAGEMENT MODULE
    # -------------------------------------------------------------------------
    @app.route('/superadmin/admins', methods=['GET'], endpoint='superadmin_panel.manage_admins')
    @superadmin_only
    def manage_admins_route():
        from sqlalchemy import or_
        from app.models import User, Role, Admin, AuditLog

        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 10, type=int)
        status_filter = request.args.get('status', '').strip().lower()
        search_query = request.args.get('search', '').strip()

        # Query all users with Admin or SuperAdmin role
        query = User.query.join(Role).filter(Role.hierarchy_level >= 3)

        if status_filter and status_filter != 'all':
            query = query.filter(User.status == status_filter)

        if search_query:
            query = query.filter(
                or_(
                    User.full_name.ilike(f"%{search_query}%"),
                    User.email.ilike(f"%{search_query}%"),
                    User.phone.ilike(f"%{search_query}%")
                )
            )

        pagination = query.order_by(User.created_at.desc()).paginate(page=page, per_page=per_page, error_out=False)
        admins = pagination.items

        # Real-time Admin Metrics
        all_admin_users = User.query.join(Role).filter(Role.hierarchy_level >= 3).all()
        total_admins = len(all_admin_users)
        active_admins = len([u for u in all_admin_users if u.status == 'active'])
        suspended_admins = len([u for u in all_admin_users if u.status in ['suspended', 'deactivated']])
        recent_logins = len([u for u in all_admin_users if u.last_login])

        metrics = {
            'total_admins': total_admins,
            'active_admins': active_admins,
            'suspended_admins': suspended_admins,
            'recent_logins': recent_logins
        }

        roles = Role.query.filter(Role.hierarchy_level >= 3).all()

        return render_template(
            'superadmin/manage_admins.html',
            admins=admins,
            pagination=pagination,
            metrics=metrics,
            roles=roles,
            status_filter=status_filter,
            search_query=search_query
        )

    @app.route('/superadmin/admins/create', methods=['POST'], endpoint='superadmin_panel.create_admin')
    @superadmin_only
    def create_admin_route():
        from app.models import User, Role, Admin
        from app.services import UserService

        full_name = request.form.get('full_name', '').strip()
        email = request.form.get('email', '').strip().lower()
        phone = request.form.get('phone', '').strip()
        password = request.form.get('password', '').strip()
        role_id = request.form.get('role_id', type=int)

        if not full_name or not email or not password or not role_id:
            flash('All fields are required to create an Admin account.', 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        existing = User.query.filter_by(email=email).first()
        if existing:
            flash(f"User with email '{email}' already exists.", 'warning')
            return redirect(url_for('superadmin_panel.manage_admins'))

        target_role = Role.query.get(role_id)
        role_name = target_role.role_name if target_role else 'Admin'

        u_service = UserService()
        new_user, reg_msg = u_service.register_user(full_name, email, phone, password, role_name)
        if not new_user:
            flash(f"Error creating Admin: {reg_msg}", 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        from app.services import AdminPermissionService, NotificationService
        profile_provisioned = True
        prov_msg = ''
        if role_name == 'Admin':
            profile, _, prov_msg = AdminPermissionService.provision_admin_profile(
                target_user_id=new_user.user_id,
                authorising_user=current_user,
                reason=f"Initial zero-permission profile created during Admin provisioning for '{full_name}'.",
                ip_address=request.remote_addr
            )
            profile_provisioned = profile is not None

        if role_name == 'Admin' and not profile_provisioned:
            NotificationService.create_notification(
                notification_type='ADMIN_PROVISIONING_INCOMPLETE',
                portal='ADMIN',
                title='Admin Profile Provisioning Incomplete',
                message=(
                    f"Admin account '{full_name}' was created without an Admin profile ({prov_msg}). "
                    f"Operational access remains blocked until profile provisioning succeeds."
                ),
                priority='CRITICAL',
                requires_action=True,
                related_type='User',
                related_id=new_user.user_id,
                action_url=url_for('superadmin_panel.manage_admins')
            )
            flash(
                f"Account for '{full_name}' was created, but Admin profile provisioning failed ({prov_msg}). "
                f"Operational access remains blocked until you click 'Provision Profile' below.",
                'danger'
            )
            return redirect(url_for('superadmin_panel.manage_admins'))

        # Trigger SuperAdmin Notification
        NotificationService.create_notification(
            notification_type='ADMIN_ACCOUNT_CREATED',
            portal='ADMIN',
            title='New Admin Provisioned',
            message=f"New admin account '{full_name}' ({role_name}) created with zero operational permissions pending SuperAdmin grant.",
            priority='HIGH',
            requires_action=True,
            related_type='User',
            related_id=new_user.user_id,
            action_url=url_for('superadmin_panel.manage_admins')
        )

        flash(f"Admin account for '{full_name}' ({role_name}) created with no operational permissions enabled by default. Grant permissions explicitly below.", 'success')
        return redirect(url_for('superadmin_panel.manage_admins'))

    @app.route('/superadmin/admins/<int:user_id>/provision-profile', methods=['POST'], endpoint='superadmin_panel.provision_admin_profile')
    def provision_admin_profile_route(user_id):
        from app.decorators import (
            is_active_superadmin,
            is_ajax_request,
            deny_unauthenticated_access,
            deny_protected_record_access,
        )
        from app.services import AdminPermissionService, AuditService

        is_ajax = is_ajax_request()
        if not current_user.is_authenticated:
            AuditService.record_durable_audit_event(
                user_id=None,
                action='ADMIN_PERMISSION_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied unauthenticated Admin profile provisioning request on '{request.path}'.",
                ip_address=request.remote_addr
            )
            return deny_unauthenticated_access(is_ajax=is_ajax, message='SuperAdmin authentication required.')

        if not is_active_superadmin(current_user):
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='ADMIN_PERMISSION_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied Admin profile provisioning attempt on '{request.path}' by non-SuperAdmin user #{current_user.user_id}."
                ),
                ip_address=request.remote_addr
            )
            return deny_protected_record_access('admin permission control', is_ajax=is_ajax)

        reason = (request.form.get('reason') or (request.get_json(silent=True) or {}).get('reason') or '').strip() or None
        profile, created, msg = AdminPermissionService.provision_admin_profile(
            target_user_id=user_id,
            authorising_user=current_user,
            reason=reason,
            ip_address=request.remote_addr
        )
        if is_ajax:
            status_code = 201 if created else (200 if profile is not None else 400)
            return jsonify({
                'success': profile is not None,
                'created': created,
                'message': msg,
                'permissions': AdminPermissionService.snapshot_permissions(profile)
            }), status_code

        flash(msg, 'success' if profile is not None else 'danger')
        return redirect(url_for('superadmin_panel.manage_admins'))

    @app.route('/superadmin/admins/<int:user_id>/permissions', methods=['POST'], endpoint='superadmin_panel.update_admin_permissions')
    def update_admin_permissions_route(user_id):
        from app.decorators import (
            is_active_superadmin,
            is_ajax_request,
            deny_unauthenticated_access,
            deny_protected_record_access,
        )
        from app.services import AdminPermissionService, AuditService

        is_ajax = is_ajax_request()
        if not current_user.is_authenticated:
            AuditService.record_durable_audit_event(
                user_id=None,
                action='ADMIN_PERMISSION_DENIED',
                activity_type='SECURITY_AUTH_DENIAL',
                module='SECURITY',
                description=f"Denied unauthenticated Admin permission change request on '{request.path}'.",
                ip_address=request.remote_addr
            )
            return deny_unauthenticated_access(is_ajax=is_ajax, message='SuperAdmin authentication required.')

        if not is_active_superadmin(current_user):
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='ADMIN_PERMISSION_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Denied Admin permission delegation attempt on '{request.path}' by non-SuperAdmin user #{current_user.user_id}."
                ),
                ip_address=request.remote_addr
            )
            return deny_protected_record_access('admin permission control', is_ajax=is_ajax)

        def _parse_bool(val):
            if isinstance(val, bool):
                return val
            return str(val or '').strip().lower() in ('1', 'true', 'yes', 'on')

        payload = request.get_json(silent=True) if request.is_json else None
        perms = {}
        is_active_param = None
        reason = None

        if isinstance(payload, dict):
            raw_perms = payload.get('permissions') if isinstance(payload.get('permissions'), dict) else payload
            for key in AdminPermissionService.PERMISSION_FIELDS:
                if key in raw_perms:
                    perms[key] = _parse_bool(raw_perms.get(key))
            if 'is_active' in payload:
                is_active_param = _parse_bool(payload.get('is_active'))
            reason = (payload.get('reason') or '').strip() or None
        else:
            for key in AdminPermissionService.PERMISSION_FIELDS:
                if request.form.get('full_permissions_submit') == '1' or key in request.form:
                    perms[key] = _parse_bool(request.form.get(key))
            if 'is_active' in request.form:
                is_active_param = _parse_bool(request.form.get('is_active'))
            reason = (request.form.get('reason') or '').strip() or None

        profile, ok, msg = AdminPermissionService.update_admin_permissions(
            target_user_id=user_id,
            authorising_user=current_user,
            permissions_map=perms if perms else None,
            is_active=is_active_param,
            reason=reason,
            ip_address=request.remote_addr
        )

        if is_ajax:
            return jsonify({
                'success': ok,
                'message': msg,
                'permissions': AdminPermissionService.snapshot_permissions(profile)
            }), (200 if ok else 400)

        flash(msg, 'success' if ok else 'danger')
        return redirect(url_for('superadmin_panel.manage_admins'))

    @app.route('/superadmin/admins/<int:user_id>/status', methods=['POST'], endpoint='superadmin_panel.update_admin_status')
    @superadmin_only
    def update_admin_status_route(user_id):
        from datetime import datetime
        from app.decorators import audit_failure_response, is_ajax_request
        from app.models import Admin, SuperAdminActionLog, User
        from app.services import AuditService, NotificationService

        is_ajax = is_ajax_request()
        if user_id == current_user.user_id:
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='ADMIN_STATUS_CHANGE_DENIED',
                activity_type='SECURITY_SELF_APPROVAL_DENIED',
                module='SECURITY',
                description=f"Rejected self account-status modification attempt by SuperAdmin #{current_user.user_id}.",
                ip_address=request.remote_addr
            )
            msg = 'You cannot modify your own SuperAdmin status.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 403
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        target_admin = User.query.get(user_id)
        if not target_admin:
            msg = 'Admin account not found.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 404
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        target_role = getattr(target_admin, 'role', None)
        target_is_super = bool(
            getattr(target_admin, 'is_superadmin', False)
            and target_role is not None
            and getattr(target_role, 'hierarchy_level', 0) == 4
        )
        if target_is_super:
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='ADMIN_STATUS_CHANGE_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Rejected attempt by SuperAdmin #{current_user.user_id} to modify protected "
                    f"SuperAdmin account #{target_admin.user_id} via account-status route."
                ),
                ip_address=request.remote_addr
            )
            msg = 'SuperAdmin accounts cannot be suspended or modified through the ordinary Admin status route.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 403
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        new_status = request.form.get('status', '').strip().lower()
        if new_status not in ['active', 'suspended', 'deactivated']:
            msg = 'Invalid status specified.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        old_status = target_admin.status
        target_admin.status = new_status
        admin_prof = Admin.query.filter_by(user_id=target_admin.user_id).first()

        # Keep account status and Admin profile status cleanly separated:
        # - Suspending/deactivating the user account also disables the Admin profile.
        # - Reactivating the user account NEVER automatically reactivates a suspended
        #   Admin profile or restores operational permissions; profile reactivation
        #   requires an explicit SuperAdmin permission action.
        profile_note = ''
        if admin_prof is not None:
            if new_status != 'active':
                admin_prof.is_active = False
                admin_prof.deactivated_by = current_user.user_id
                admin_prof.deactivated_at = datetime.utcnow()
                profile_note = ' Admin operational profile suspended.'
            elif admin_prof.is_active is not True:
                profile_note = ' Admin operational profile remains suspended until explicitly reactivated by a SuperAdmin.'

        reason_text = (request.form.get('reason') or f"Status updated from {old_status} to {new_status}").strip()[:500]
        now_utc = datetime.utcnow()

        try:
            db.session.add(SuperAdminActionLog(
                superadmin_id=current_user.user_id,
                target_admin_id=target_admin.user_id,
                action_type=f'ADMIN_STATUS_{new_status.upper()}',
                previous_role=f'status={old_status}',
                new_role=f'status={new_status}',
                reason=(
                    f"Target Admin #{target_admin.user_id} ({target_admin.full_name}, {target_admin.email}) | "
                    f"Reason: {reason_text}"
                ),
                ip_address=request.remote_addr,
                created_at=now_utc
            ))
            AuditService.add_audit_log(
                user_id=current_user.user_id,
                action=f'ADMIN_STATUS_{new_status.upper()}',
                activity_type='ADMIN_PERMISSION_CHANGE',
                module='SECURITY',
                description=(
                    f"Authorising SuperAdmin #{current_user.user_id} ({current_user.full_name}) changed Admin "
                    f"#{target_admin.user_id} ({target_admin.full_name}) account status from '{old_status}' to '{new_status}'."
                    f"{profile_note} Reason: {reason_text}"
                ),
                ip_address=request.remote_addr
            )
            db.session.commit()
        except Exception:
            db.session.rollback()
            return audit_failure_response('admin status update', f'ADMIN_STATUS_{new_status.upper()}', is_ajax=is_ajax)

        NotificationService.create_notification(
            notification_type='ADMIN_STATUS_CHANGED',
            portal='ADMIN',
            title='Admin Status Updated',
            message=f"Admin '{target_admin.full_name}' account status changed from '{old_status}' to '{new_status}'.{profile_note}",
            priority='HIGH' if new_status == 'suspended' else 'MEDIUM',
            requires_action=(new_status == 'suspended'),
            related_type='User',
            related_id=user_id,
            action_url=url_for('superadmin_panel.manage_admins')
        )

        success_msg = f"Admin '{target_admin.full_name}' account status updated from '{old_status}' to '{new_status}'.{profile_note}"
        if is_ajax:
            return jsonify({
                'success': True,
                'message': success_msg,
                'account_status': target_admin.status,
                'profile_active': bool(admin_prof.is_active) if admin_prof is not None else False,
            }), 200
        flash(success_msg, 'success')
        return redirect(url_for('superadmin_panel.manage_admins'))

    @app.route('/superadmin/admins/<int:user_id>/reset_password', methods=['POST'], endpoint='superadmin_panel.reset_admin_password')
    @superadmin_only
    def reset_admin_password_route(user_id):
        from datetime import datetime
        from app.decorators import audit_failure_response, is_ajax_request
        from app.models import SuperAdminActionLog, User
        from app.services import AuditService, NotificationService

        is_ajax = is_ajax_request()
        if user_id == current_user.user_id:
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='ADMIN_PASSWORD_RESET_DENIED',
                activity_type='SECURITY_SELF_APPROVAL_DENIED',
                module='SECURITY',
                description=f"Rejected self password-reset attempt via Admin management route by SuperAdmin #{current_user.user_id}.",
                ip_address=request.remote_addr
            )
            msg = 'You cannot reset your own SuperAdmin password through the ordinary Admin management route.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 403
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        target_admin = User.query.get(user_id)
        if not target_admin:
            msg = 'Admin account not found.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 404
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        target_role = getattr(target_admin, 'role', None)
        if getattr(target_admin, 'is_superadmin', False) and target_role is not None and getattr(target_role, 'hierarchy_level', 0) == 4:
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='ADMIN_PASSWORD_RESET_DENIED',
                activity_type='SECURITY_RBAC_DENIAL',
                module='SECURITY',
                description=(
                    f"Rejected attempt by SuperAdmin #{current_user.user_id} to reset password of protected "
                    f"SuperAdmin account #{target_admin.user_id}."
                ),
                ip_address=request.remote_addr
            )
            msg = 'SuperAdmin passwords cannot be reset through the ordinary Admin management route.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 403
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        new_password = request.form.get('password', '').strip()
        if not new_password or len(new_password) < 6:
            msg = 'Password must be at least 6 characters long.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 400
            flash(msg, 'warning')
            return redirect(url_for('superadmin_panel.manage_admins'))

        role_label = target_role.role_name if target_role else 'Admin'
        reason_text = (request.form.get('reason') or f"Administrative password reset for '{target_admin.full_name}'").strip()[:500]
        now_utc = datetime.utcnow()

        try:
            target_admin.set_password(new_password)
            db.session.add(SuperAdminActionLog(
                superadmin_id=current_user.user_id,
                target_admin_id=target_admin.user_id,
                action_type='ADMIN_PASSWORD_RESET',
                previous_role=f'role={role_label},status={target_admin.status}'[:50],
                new_role='password=RESET',
                reason=reason_text,
                ip_address=(str(request.remote_addr)[:45] if request.remote_addr else None),
                created_at=now_utc
            ))
            AuditService.add_audit_log(
                user_id=current_user.user_id,
                action='ADMIN_PASSWORD_RESET',
                activity_type='ADMIN_SECURITY_CHANGE',
                module='SECURITY',
                description=(
                    f"Authorising SuperAdmin #{current_user.user_id} ({current_user.full_name}) reset password "
                    f"for Target Admin #{target_admin.user_id} ({target_admin.full_name}, {target_admin.email}). "
                    f"Reason: {reason_text}"
                ),
                ip_address=request.remote_addr
            )
            db.session.commit()
        except Exception:
            db.session.rollback()
            return audit_failure_response('admin password reset', 'ADMIN_PASSWORD_RESET', is_ajax=is_ajax)

        NotificationService.create_notification(
            notification_type='ADMIN_PASSWORD_RESET',
            portal='ADMIN',
            title='Admin Password Reset',
            message=f"Password reset executed for Admin '{target_admin.full_name}'.",
            priority='MEDIUM',
            requires_action=False,
            related_type='User',
            related_id=user_id,
            action_url=url_for('superadmin_panel.manage_admins')
        )

        msg = f"Password reset for Admin '{target_admin.full_name}' successfully."
        if is_ajax:
            return jsonify({'success': True, 'message': msg}), 200
        flash(msg, 'success')
        return redirect(url_for('superadmin_panel.manage_admins'))

    @app.route('/superadmin/admins/<int:user_id>/delete', methods=['POST'], endpoint='superadmin_panel.delete_admin')
    @superadmin_only
    def delete_admin_route(user_id):
        from datetime import datetime
        from sqlalchemy import or_
        from sqlalchemy.exc import IntegrityError
        from app.decorators import audit_failure_response, is_ajax_request
        from app.models import (
            Admin,
            AdminActionLog,
            Agent,
            Apartment,
            ApartmentImage,
            AuditLog,
            Booking,
            Commission,
            CommissionAuditLog,
            CorporateAuditLog,
            CorporateEnquiry,
            CorporateQuote,
            Inspection,
            Notification,
            Payment,
            ReferralHistory,
            Refund,
            Review,
            ReviewResponse,
            SuperAdmin,
            SuperAdminActionLog,
            SuperadminOTP,
            SuperadminRecoveryCode,
            SuperadminTOTPCredential,
            User,
            UserEmailOTP,
        )
        from app.services import AdminPermissionService, AuditService, NotificationService

        is_ajax = is_ajax_request()

        def _record_delete_denial(target_obj, activity_type, reason_detail, target_id_val=None, target_name_val=None, target_email_val=None):
            tid = target_id_val if target_id_val is not None else (target_obj.user_id if target_obj is not None else user_id)
            tname = target_name_val if target_name_val is not None else (target_obj.full_name if target_obj is not None else 'Unknown')
            temail = target_email_val if target_email_val is not None else (target_obj.email if target_obj is not None else 'N/A')
            trole = getattr(getattr(target_obj, 'role', None), 'role_name', None) if target_obj is not None else None
            now_denial = datetime.utcnow()
            try:
                db.session.add(SuperAdminActionLog(
                    superadmin_id=current_user.user_id,
                    target_admin_id=(tid if target_obj is not None else None),
                    action_type='ADMIN_DELETE_DENIED',
                    previous_role=(str(trole)[:50] if trole else None),
                    new_role='DENIED',
                    reason=f"Target Account #{tid} ({tname}, {temail}) | Reason: {reason_detail} | Outcome: DENIED",
                    ip_address=(str(request.remote_addr)[:45] if request.remote_addr else None),
                    created_at=now_denial
                ))
                db.session.commit()
            except Exception:
                db.session.rollback()
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='ADMIN_DELETE_DENIED',
                activity_type=activity_type,
                module='SECURITY',
                description=(
                    f"Authorising SuperAdmin #{current_user.user_id} ({current_user.full_name}) denied deletion of "
                    f"Target Account #{tid} ({tname}, {temail}). Reason: {reason_detail}. Outcome: DENIED."
                ),
                ip_address=request.remote_addr
            )

        if user_id == current_user.user_id:
            _record_delete_denial(
                current_user,
                activity_type='SECURITY_SELF_APPROVAL_DENIED',
                reason_detail='Self-deletion of SuperAdmin account is prohibited'
            )
            msg = 'You cannot delete your own SuperAdmin account.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 403
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        target_admin = User.query.get(user_id)
        if not target_admin:
            msg = 'Admin account not found.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 404
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        target_role = getattr(target_admin, 'role', None)
        if getattr(target_admin, 'is_superadmin', False) and target_role is not None and getattr(target_role, 'hierarchy_level', 0) == 4:
            _record_delete_denial(
                target_admin,
                activity_type='SECURITY_RBAC_DENIAL',
                reason_detail='Protected SuperAdmin account cannot be deleted via ordinary Admin management route'
            )
            msg = 'SuperAdmin accounts cannot be deleted through the ordinary Admin management route.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 403
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        # Validate target account is genuinely an ordinary Admin (confirmed role + Admin profile).
        # Never rely on a URL user_id or generic User record as proof of ordinary Admin status.
        admin_prof = Admin.query.filter_by(user_id=user_id).first()
        target_role_name = (getattr(target_role, 'role_name', None) or '').strip()
        target_role_level = getattr(target_role, 'hierarchy_level', 0) if target_role is not None else 0
        if target_role is None or target_role_level != 3 or target_role_name != 'Admin' or admin_prof is None:
            denial_detail = (
                f"Target account is not a provisioned ordinary Admin "
                f"(role='{target_role_name or 'None'}', level={target_role_level}, has_admin_profile={admin_prof is not None})"
            )
            _record_delete_denial(
                target_admin,
                activity_type='SECURITY_RBAC_DENIAL',
                reason_detail=denial_detail
            )
            msg = 'Only provisioned ordinary Admin accounts can be deleted through this route.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 403
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        # Hard deletion is permitted ONLY for a genuinely unused ordinary Admin account with ZERO
        # operational, financial, security, SuperAdmin-profile, or audit-history foreign-key references
        # (both non-nullable and nullable). Never null, rewrite, or detach history.
        historical_ref_checks = (
            SuperAdmin.query.filter_by(user_id=user_id).first(),
            Admin.query.filter_by(deactivated_by=user_id).first(),
            Agent.query.filter(or_(Agent.user_id == user_id, Agent.deactivated_by == user_id, Agent.deleted_by == user_id)).first(),
            Commission.query.filter(or_(Commission.customer_id == user_id, Commission.approved_by == user_id)).first(),
            CommissionAuditLog.query.filter_by(performed_by=user_id).first(),
            ReferralHistory.query.filter_by(customer_id=user_id).first(),
            Apartment.query.filter_by(created_by=user_id).first(),
            ApartmentImage.query.filter_by(uploaded_by=user_id).first(),
            Booking.query.filter_by(user_id=user_id).first(),
            Payment.query.filter(or_(Payment.user_id == user_id, Payment.verified_by == user_id)).first(),
            Inspection.query.filter_by(inspector_id=user_id).first(),
            Refund.query.filter_by(approved_by=user_id).first(),
            CorporateEnquiry.query.filter(or_(
                CorporateEnquiry.assigned_to == user_id,
                CorporateEnquiry.approved_by == user_id,
                CorporateEnquiry.rejected_by == user_id,
            )).first(),
            CorporateAuditLog.query.filter_by(performed_by=user_id).first(),
            CorporateQuote.query.filter_by(created_by=user_id).first(),
            Review.query.filter(or_(Review.user_id == user_id, Review.approved_by == user_id)).first(),
            ReviewResponse.query.filter_by(admin_id=user_id).first(),
            AuditLog.query.filter_by(user_id=user_id).first(),
            AdminActionLog.query.filter(or_(AdminActionLog.admin_id == user_id, AdminActionLog.target_user_id == user_id)).first(),
            SuperAdminActionLog.query.filter(or_(
                SuperAdminActionLog.superadmin_id == user_id,
                SuperAdminActionLog.target_admin_id == user_id,
            )).first(),
            SuperadminTOTPCredential.query.filter_by(user_id=user_id).first(),
            SuperadminRecoveryCode.query.filter_by(user_id=user_id).first(),
            Notification.query.filter_by(recipient_id=user_id).first(),
        )
        if any(ref is not None for ref in historical_ref_checks):
            _record_delete_denial(
                target_admin,
                activity_type='ADMIN_LIFECYCLE_GUARD',
                reason_detail='Operational, SuperAdmin-profile, or audit-history records reference this account; deactivate instead'
            )
            msg = (
                f"Cannot permanently delete '{target_admin.full_name}' because operational or audit-history records "
                f"reference this account. Suspend or deactivate the account instead."
            )
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 409
            flash(msg, 'warning')
            return redirect(url_for('superadmin_panel.manage_admins'))

        target_id = target_admin.user_id
        admin_name = target_admin.full_name
        admin_email = target_admin.email
        prev_status = target_admin.status
        prev_snap = AdminPermissionService.snapshot_permissions(admin_prof)
        prev_compact = AdminPermissionService._compact_snapshot(prev_snap)
        reason_text = (request.form.get('reason') or f"Permanent deletion of unused Admin account '{admin_name}'").strip()[:500]
        now_utc = datetime.utcnow()

        audit_stage = False
        try:
            UserEmailOTP.query.filter_by(user_id=target_id).delete(synchronize_session=False)
            SuperadminOTP.query.filter_by(user_id=target_id).delete(synchronize_session=False)
            db.session.delete(admin_prof)

            target_admin.status = 'deactivated'
            db.session.delete(target_admin)
            db.session.flush()

            # Write durable SuperAdminActionLog (target_admin_id=None so no FK points to deleted
            # user, while retaining full target ID/name/email in reason and AuditLog.description).
            audit_stage = True
            db.session.add(SuperAdminActionLog(
                superadmin_id=current_user.user_id,
                target_admin_id=None,
                action_type='ADMIN_ACCOUNT_DELETED',
                previous_role=f'st={prev_status},{prev_compact}'[:50],
                new_role='DELETED',
                reason=f"Target Admin #{target_id} ({admin_name}, {admin_email}) | Reason: {reason_text}",
                ip_address=(str(request.remote_addr)[:45] if request.remote_addr else None),
                created_at=now_utc
            ))
            AuditService.add_audit_log(
                user_id=current_user.user_id,
                action='ADMIN_ACCOUNT_DELETED',
                activity_type='ADMIN_PERMISSION_CHANGE',
                module='SECURITY',
                description=(
                    f"Authorising SuperAdmin #{current_user.user_id} ({current_user.full_name}) permanently deleted "
                    f"Target Admin #{target_id} ({admin_name}, {admin_email}). "
                    f"Before=(status={prev_status}, {AdminPermissionService._format_snapshot(prev_snap)}); "
                    f"After=(DELETED). Reason: {reason_text}"
                ),
                ip_address=request.remote_addr
            )
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            refreshed_target = User.query.get(target_id)
            _record_delete_denial(
                refreshed_target,
                activity_type='ADMIN_LIFECYCLE_GUARD',
                reason_detail='Database foreign-key IntegrityError prevented permanent deletion; deactivate instead',
                target_id_val=target_id,
                target_name_val=admin_name,
                target_email_val=admin_email
            )
            msg = (
                f"Cannot permanently delete '{admin_name}' due to existing database references. "
                f"Deactivate the account instead."
            )
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 409
            flash(msg, 'warning')
            return redirect(url_for('superadmin_panel.manage_admins'))
        except Exception:
            db.session.rollback()
            if audit_stage:
                return audit_failure_response('admin account deletion', 'ADMIN_ACCOUNT_DELETED', is_ajax=is_ajax)
            msg = 'Unable to delete the administrator account right now. Please try again or deactivate the account instead.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 500
            flash(msg, 'danger')
            return redirect(url_for('superadmin_panel.manage_admins'))

        NotificationService.create_notification(
            notification_type='ADMIN_ACCOUNT_DELETED',
            portal='ADMIN',
            title='Admin Account Deleted',
            message=f"Admin account '{admin_name}' (#{target_id}) was deleted permanently by SuperAdmin.",
            priority='CRITICAL',
            requires_action=True,
            related_type='User',
            related_id=target_id,
            action_url=url_for('superadmin_panel.manage_admins')
        )

        msg = f"Admin account '{admin_name}' deleted permanently by SuperAdmin."
        if is_ajax:
            return jsonify({'success': True, 'message': msg}), 200
        flash(msg, 'warning')
        return redirect(url_for('superadmin_panel.manage_admins'))

    @app.route('/superadmin/admins/export', methods=['GET'], endpoint='superadmin_panel.export_admins')
    @superadmin_only
    def export_admins_route():
        from app.decorators import audit_failure_response
        from app.models import User, Role
        from app.services import AuditService

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['Admin ID', 'Full Name', 'Email', 'Phone', 'Role', 'Status', 'Last Login', 'Created Date'])

        admins = User.query.join(Role).filter(Role.hierarchy_level >= 3).all()
        for a in admins:
            role_name = a.role.role_name if a.role else 'Admin'
            writer.writerow([
                f"ADM-{a.user_id}",
                AuditService.sanitize_csv_cell(a.full_name),
                AuditService.sanitize_csv_cell(a.email),
                AuditService.sanitize_csv_cell(a.phone or 'N/A'),
                AuditService.sanitize_csv_cell(role_name),
                AuditService.sanitize_csv_cell(a.status),
                a.last_login or 'Never',
                a.created_at
            ])

        audit_recorded = AuditService.record_durable_audit_event(
            user_id=current_user.user_id,
            action='EXPORT_ADMINS_CSV',
            activity_type='ADMINS_EXPORT',
            module='SUPERADMIN',
            description=(
                f"SuperAdmin #{current_user.user_id} ({current_user.full_name}) exported administrator accounts CSV "
                f"({len(admins)} record(s))."
            ),
            ip_address=request.remote_addr
        )
        if not audit_recorded:
            return audit_failure_response('admins export', 'EXPORT_ADMINS_CSV')

        output.seek(0)
        return Response(output.getvalue(), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename=admin_users_report.csv'})

    # -------------------------------------------------------------------------
    # ENTERPRISE SUPERADMIN NOTIFICATION CENTER
    # -------------------------------------------------------------------------
    @app.route('/superadmin/notifications', methods=['GET'], endpoint='superadmin_panel.view_notifications')
    @superadmin_only
    def view_notifications_route():
        from sqlalchemy import or_
        from app.models import Notification
        from app.services import NotificationService

        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 12, type=int)
        portal_filter = request.args.get('portal', '').strip().upper()
        priority_filter = request.args.get('priority', '').strip().upper()
        status_filter = request.args.get('status', '').strip().upper()
        search_query = request.args.get('search', '').strip()

        query = Notification.query

        if portal_filter and portal_filter != 'ALL':
            query = query.filter(Notification.portal == portal_filter)

        if priority_filter and priority_filter != 'ALL':
            query = query.filter(Notification.priority == priority_filter)

        if status_filter and status_filter != 'ALL':
            query = query.filter(Notification.status == status_filter)

        if search_query:
            query = query.filter(
                or_(
                    Notification.title.ilike(f"%{search_query}%"),
                    Notification.message.ilike(f"%{search_query}%"),
                    Notification.notification_type.ilike(f"%{search_query}%")
                )
            )

        pagination = query.order_by(Notification.created_at.desc()).paginate(page=page, per_page=per_page, error_out=False)
        notifications = pagination.items

        all_notifs = Notification.query.all()
        metrics = {
            'total_notifications': len(all_notifs),
            'unread_count': len([n for n in all_notifs if not n.is_read]),
            'action_required_count': len([n for n in all_notifs if n.requires_action and n.status != 'RESOLVED']),
            'critical_count': len([n for n in all_notifs if n.priority == 'CRITICAL'])
        }

        return render_template(
            'superadmin/notifications.html',
            notifications=notifications,
            pagination=pagination,
            metrics=metrics,
            portal_filter=portal_filter,
            priority_filter=priority_filter,
            status_filter=status_filter,
            search_query=search_query
        )

    @app.route('/superadmin/notifications/<int:notification_id>/read', methods=['POST', 'GET'], endpoint='superadmin_panel.mark_notification_read')
    @superadmin_only
    def mark_notification_read_route(notification_id):
        from app.services import NotificationService
        from app.models import Notification

        notif = Notification.query.get(notification_id)
        success, msg = NotificationService.mark_as_read(notification_id)
        
        if request.args.get('redirect_to_action') and notif and notif.action_url:
            return redirect(notif.action_url)

        flash(msg, 'success' if success else 'warning')
        return redirect(url_for('superadmin_panel.view_notifications'))

    @app.route('/superadmin/notifications/<int:notification_id>/unread', methods=['POST'], endpoint='superadmin_panel.mark_notification_unread')
    @superadmin_only
    def mark_notification_unread_route(notification_id):
        from app.services import NotificationService
        success, msg = NotificationService.mark_as_unread(notification_id)
        flash(msg, 'success' if success else 'warning')
        return redirect(url_for('superadmin_panel.view_notifications'))

    @app.route('/superadmin/notifications/<int:notification_id>/resolve', methods=['POST'], endpoint='superadmin_panel.resolve_notification')
    @superadmin_only
    def resolve_notification_route(notification_id):
        from app.services import NotificationService
        success, msg = NotificationService.resolve_notification(notification_id)
        flash(msg, 'success' if success else 'warning')
        return redirect(url_for('superadmin_panel.view_notifications'))

    # -------------------------------------------------------------------------
    # ENTERPRISE SUPERADMIN AUDIT LOGS PORTAL
    # -------------------------------------------------------------------------
    @app.route('/superadmin/audit_logs', methods=['GET'], endpoint='superadmin_panel.view_audit_logs')
    @superadmin_only
    def view_audit_logs_route():
        from app.services import AuditService

        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 15, type=int)
        module_filter = request.args.get('module', '').strip()
        search_query = request.args.get('search', '').strip()

        logs, pagination, metrics = AuditService.get_unified_audit_logs(
            module_filter=module_filter,
            search_query=search_query,
            page=page,
            per_page=per_page
        )

        return render_template(
            'superadmin/audit_logs.html',
            logs=logs,
            pagination=pagination,
            metrics=metrics,
            module_filter=module_filter,
            search_query=search_query
        )

    @app.route('/superadmin/audit_logs/export', methods=['GET'], endpoint='superadmin_panel.export_audit_logs')
    def export_audit_logs_route():
        from app.services import AuditService

        denied_resp = _enforce_superadmin_export_access('/superadmin/audit_logs/export', 'AUDIT_LOG_EXPORT_REJECTED')
        if denied_resp is not None:
            return denied_resp

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['Log ID', 'Performer ID', 'Activity Type', 'Module', 'Action', 'Description', 'IP Address', 'Timestamp'])

        logs, _, _ = AuditService.get_unified_audit_logs()
        for l in logs:
            writer.writerow([
                AuditService.sanitize_csv_cell(l.log_id),
                l.user_id or 'System',
                AuditService.sanitize_csv_cell(l.activity_type),
                AuditService.sanitize_csv_cell(l.module),
                AuditService.sanitize_csv_cell(l.action),
                AuditService.sanitize_csv_cell(l.description),
                AuditService.sanitize_csv_cell(l.ip_address or '127.0.0.1'),
                l.created_at
            ])

        audit_recorded = AuditService.record_durable_audit_event(
            user_id=current_user.user_id,
            action='EXPORT_AUDIT_LOGS_CSV',
            activity_type='AUDIT_EXPORT',
            module='SECURITY',
            description=f"SuperAdmin {current_user.full_name} exported system audit logs CSV ({len(logs)} record(s)).",
            ip_address=request.remote_addr
        )
        if not audit_recorded:
            from app.decorators import audit_failure_response
            return audit_failure_response('audit logs export', 'EXPORT_AUDIT_LOGS_CSV')

        output.seek(0)
        return Response(output.getvalue(), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename=system_audit_logs.csv'})

    def _mfa_no_store(resp):
        resp.headers['Cache-Control'] = 'private, no-store, no-cache, must-revalidate'
        resp.headers['Pragma'] = 'no-cache'
        resp.headers['Expires'] = '0'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        return resp

    def _verify_fresh_superadmin_reauth(password, email_otp, current_totp, current_recovery):
        from flask import session
        from app.services import Superadmin2FAService, SuperadminTOTPService, AuditService

        if not password or not current_user.check_password(password):
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='SUPERADMIN_PASSWORD_FAILED',
                activity_type='SECURITY_MFA_REAUTH_FAILED',
                module='SECURITY',
                description=f"SuperAdmin #{current_user.user_id} failed fresh password reauthentication during MFA management.",
                ip_address=request.remote_addr,
            )
            return False, 'Current password verification failed.'

        if not current_totp and not current_recovery:
            return False, 'Provide either your current 6-digit Google Authenticator code or an unused recovery code.'

        mgmt_nonce = session.get('sa_mfa_mgmt_nonce')
        if not mgmt_nonce:
            return False, 'Please request a fresh email verification code first.'

        otp_ok, otp_msg = Superadmin2FAService.verify_otp(
            current_user.user_id,
            email_otp,
            session_nonce=mgmt_nonce,
            client_ip=request.remote_addr,
        )
        if not otp_ok:
            return False, otp_msg

        session.pop('sa_mfa_mgmt_nonce', None)

        if current_totp:
            totp_ok, totp_msg = SuperadminTOTPService.verify_totp(
                current_user.user_id,
                current_totp,
                ip_address=request.remote_addr,
                consume_challenge=False,
            )
            if not totp_ok:
                return False, totp_msg
        else:
            rec_ok, rec_msg = SuperadminTOTPService.verify_recovery_code(
                current_user.user_id,
                current_recovery,
                ip_address=request.remote_addr,
                consume_challenge=False,
            )
            if not rec_ok:
                return False, rec_msg

        return True, 'Fresh three-factor reauthentication verified.'

    @app.route('/superadmin/security/mfa', methods=['GET'], endpoint='superadmin_panel.mfa_settings')
    @superadmin_only
    def superadmin_mfa_settings():
        from flask import make_response
        from app.services import Superadmin2FAService, SuperadminTOTPService

        summary = SuperadminTOTPService.get_credential_summary(current_user.user_id)
        approved_email, _ = Superadmin2FAService.get_approved_recipient_email()
        masked_email = Superadmin2FAService.mask_email(approved_email) if approved_email else 'not configured'
        return _mfa_no_store(make_response(render_template(
            'superadmin/mfa_settings.html',
            summary=summary,
            masked_email=masked_email,
            replace_setup=None,
        )))

    @app.route('/superadmin/security/mfa/request-otp', methods=['POST'], endpoint='superadmin_panel.mfa_request_otp')
    @superadmin_only
    def superadmin_mfa_request_otp():
        import secrets
        from flask import session, make_response
        from app.services import Superadmin2FAService, AuditService

        password = request.form.get('current_password', '')
        if not password or not current_user.check_password(password):
            AuditService.record_durable_audit_event(
                user_id=current_user.user_id,
                action='SUPERADMIN_PASSWORD_FAILED',
                activity_type='SECURITY_MFA_REAUTH_FAILED',
                module='SECURITY',
                description=f"SuperAdmin #{current_user.user_id} failed password check when requesting MFA management email OTP.",
                ip_address=request.remote_addr,
            )
            flash('Invalid current password.', 'danger')
            return _mfa_no_store(make_response(redirect(url_for('superadmin_panel.mfa_settings'))))

        nonce = secrets.token_urlsafe(32)[:64]
        otp_rec, sent_ok, msg = Superadmin2FAService.generate_otp(
            current_user.user_id,
            client_ip=request.remote_addr,
            session_nonce=nonce,
            purpose='mfa_management',
        )
        if not sent_ok or otp_rec is None:
            session.pop('sa_mfa_mgmt_nonce', None)
            flash(msg or 'Unable to deliver verification code.', 'danger')
            return _mfa_no_store(make_response(redirect(url_for('superadmin_panel.mfa_settings'))))

        session['sa_mfa_mgmt_nonce'] = otp_rec.session_nonce or nonce
        approved_email, _ = Superadmin2FAService.get_approved_recipient_email()
        masked_email = Superadmin2FAService.mask_email(approved_email) if approved_email else 'your authorised mailbox'
        flash(f'Fresh 6-digit security code sent to {masked_email}. Complete your authenticator action within 5 minutes.', 'info')
        return _mfa_no_store(make_response(redirect(url_for('superadmin_panel.mfa_settings'))))

    @app.route('/superadmin/security/mfa/replace/start', methods=['POST'], endpoint='superadmin_panel.mfa_replace_start')
    @superadmin_only
    def superadmin_mfa_replace_start():
        from flask import session, make_response
        from app.services import Superadmin2FAService, SuperadminTOTPService

        ok, msg = _verify_fresh_superadmin_reauth(
            request.form.get('current_password', ''),
            request.form.get('email_otp', '').strip(),
            request.form.get('current_totp', '').strip(),
            request.form.get('current_recovery_code', '').strip(),
        )
        if not ok:
            flash(msg, 'danger')
            return _mfa_no_store(make_response(redirect(url_for('superadmin_panel.mfa_settings'))))

        challenge = SuperadminTOTPService.issue_mfa_challenge(current_user.user_id, purpose='replace')
        if not challenge:
            flash('Unable to initialize authenticator replacement challenge.', 'danger')
            return _mfa_no_store(make_response(redirect(url_for('superadmin_panel.mfa_settings'))))

        enrol_ok, setup_data, enrol_msg = SuperadminTOTPService.start_enrolment(
            current_user.user_id,
            account_label=current_user.email,
            ip_address=request.remote_addr,
            force_new=True,
        )
        if not enrol_ok or not setup_data:
            SuperadminTOTPService.consume_mfa_challenge(current_user.user_id)
            flash(enrol_msg or 'Unable to start authenticator replacement.', 'danger')
            return _mfa_no_store(make_response(redirect(url_for('superadmin_panel.mfa_settings'))))

        session['sa_mfa_replace_challenge'] = challenge
        summary = SuperadminTOTPService.get_credential_summary(current_user.user_id)
        approved_email, _ = Superadmin2FAService.get_approved_recipient_email()
        masked_email = Superadmin2FAService.mask_email(approved_email) if approved_email else 'not configured'
        flash('Scan the new QR code in Google Authenticator and enter the 6-digit code to activate the replacement.', 'info')
        return _mfa_no_store(make_response(render_template(
            'superadmin/mfa_settings.html',
            summary=summary,
            masked_email=masked_email,
            replace_setup=setup_data,
        )))

    @app.route('/superadmin/security/mfa/replace/confirm', methods=['POST'], endpoint='superadmin_panel.mfa_replace_confirm')
    @superadmin_only
    def superadmin_mfa_replace_confirm():
        from flask import session, make_response
        from app.services import SuperadminTOTPService

        raw_challenge = session.get('sa_mfa_replace_challenge')
        if not SuperadminTOTPService.validate_mfa_challenge(current_user.user_id, raw_challenge, purpose='replace'):
            session.pop('sa_mfa_replace_challenge', None)
            SuperadminTOTPService.consume_mfa_challenge(current_user.user_id)
            flash('Authenticator replacement session expired or invalid. Please re-authenticate and start again.', 'warning')
            return _mfa_no_store(make_response(redirect(url_for('superadmin_panel.mfa_settings'))))

        new_totp = request.form.get('new_totp_code', '').strip()
        ok, msg, recovery_codes = SuperadminTOTPService.confirm_enrolment(
            current_user.user_id,
            new_totp,
            ip_address=request.remote_addr,
            is_replacement=True,
            raw_challenge=raw_challenge,
            challenge_purpose='replace',
            require_challenge=True,
        )
        if not ok:
            flash(msg, 'danger')
            return _mfa_no_store(make_response(redirect(url_for('superadmin_panel.mfa_settings'))))

        session.pop('sa_mfa_replace_challenge', None)
        flash('Google Authenticator replaced successfully. Save your 8 new single-use recovery codes now — previous codes have been invalidated.', 'success')
        return _mfa_no_store(make_response(render_template(
            'admin_panel/superadmin_totp_recovery_codes.html',
            recovery_codes=recovery_codes or [],
            context_title='Authenticator Replaced & New Recovery Codes Issued',
            return_url=url_for('superadmin_panel.mfa_settings'),
            return_label='Return to Authenticator Settings',
        )))

    @app.route('/superadmin/security/mfa/recovery-codes/regenerate', methods=['POST'], endpoint='superadmin_panel.mfa_regenerate_recovery_codes')
    @superadmin_only
    def superadmin_mfa_regenerate_recovery_codes():
        from flask import make_response
        from app.services import SuperadminTOTPService

        ok, msg = _verify_fresh_superadmin_reauth(
            request.form.get('current_password', ''),
            request.form.get('email_otp', '').strip(),
            request.form.get('current_totp', '').strip(),
            request.form.get('current_recovery_code', '').strip(),
        )
        if not ok:
            flash(msg, 'danger')
            return _mfa_no_store(make_response(redirect(url_for('superadmin_panel.mfa_settings'))))

        regen_ok, regen_msg, recovery_codes = SuperadminTOTPService.regenerate_recovery_codes(
            current_user.user_id,
            ip_address=request.remote_addr,
        )
        if not regen_ok:
            flash(regen_msg, 'danger')
            return _mfa_no_store(make_response(redirect(url_for('superadmin_panel.mfa_settings'))))

        flash('8 new single-use recovery codes generated. Previous unused codes have been permanently invalidated.', 'success')
        return _mfa_no_store(make_response(render_template(
            'admin_panel/superadmin_totp_recovery_codes.html',
            recovery_codes=recovery_codes or [],
            context_title='New Recovery Codes Generated',
            return_url=url_for('superadmin_panel.mfa_settings'),
            return_label='Return to Authenticator Settings',
        )))
