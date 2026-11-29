import re
from datetime import datetime
from flask import render_template, request, flash, redirect, url_for, jsonify, current_app
from app.extensions import db
from app.models import CorporateEnquiry
from app.services import ApartmentService, BookingService, EmailService, NotificationService

_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')


def _parse_and_validate_stay_dates(check_in_str, check_out_str):
    """
    Validates YYYY-MM-DD stay dates strictly without mutating any database state.
    Returns (check_in, check_out, error_message).
    """
    cin_raw = (check_in_str or '').strip()
    cout_raw = (check_out_str or '').strip()
    if not cin_raw or not cout_raw:
        return None, None, "Please provide both check-in and check-out dates."
    try:
        check_in = datetime.strptime(cin_raw, '%Y-%m-%d').date()
        check_out = datetime.strptime(cout_raw, '%Y-%m-%d').date()
    except ValueError:
        return None, None, "Invalid date format. Please use YYYY-MM-DD dates."

    today = datetime.utcnow().date()
    if check_in < today:
        return None, None, "Check-in date cannot be in the past."
    if check_in >= check_out:
        return None, None, "Check-out date must be after check-in date."
    return check_in, check_out, None


def init_corporate_routes(app):
    @app.route('/corporate/', endpoint='corporate.corporate_stays')
    def corporate_stays():
        """
        Corporate stays landing page with optional strictly read-only availability
        check via query parameters (?check_in=YYYY-MM-DD&check_out=YYYY-MM-DD).
        Never creates bookings, expires bookings, or mutates database state.
        """
        apt_service = ApartmentService()
        check_in_q = (request.args.get('check_in') or '').strip()
        check_out_q = (request.args.get('check_out') or '').strip()
        availability_results = None
        availability_error = None
        checked_nights = None

        if check_in_q or check_out_q:
            cin_dt, cout_dt, err = _parse_and_validate_stay_dates(check_in_q, check_out_q)
            if err:
                availability_error = err
            else:
                availability_results = apt_service.get_category_showcase(cin_dt, cout_dt)
                checked_nights = (cout_dt - cin_dt).days

        return render_template(
            'corporate/corporate_stays.html',
            check_in_q=check_in_q,
            check_out_q=check_out_q,
            checked_nights=checked_nights,
            availability_results=availability_results,
            availability_error=availability_error,
            mandatory_caution_fee=BookingService.resolve_mandatory_caution_fee()
        )

    @app.route('/corporate/availability', methods=['GET'], endpoint='corporate.check_availability')
    def check_corporate_availability():
        """
        Strictly read-only corporate availability endpoint.
        Reuses ApartmentService.get_category_showcase() without calling
        expire_stale_pending_bookings() or performing any database writes.
        """
        cin_dt, cout_dt, err = _parse_and_validate_stay_dates(
            request.args.get('check_in'),
            request.args.get('check_out')
        )
        if err:
            return jsonify({'success': False, 'message': err, 'categories': []}), 400

        apt_service = ApartmentService()
        showcase = apt_service.get_category_showcase(cin_dt, cout_dt)
        nights = (cout_dt - cin_dt).days
        categories = [
            {
                'category_id': item['category_id'],
                'name': item['name'],
                'price_per_night': float(item['price_per_night'] or 0.0),
                'bedrooms': item['bedrooms'],
                'capacity': item['capacity'],
                'total_units': item['total_units'],
                'available_units_count': item['available_units_count'],
                'is_available': item['is_available']
            }
            for item in showcase
        ]
        return jsonify({
            'success': True,
            'check_in': cin_dt.isoformat(),
            'check_out': cout_dt.isoformat(),
            'nights': nights,
            'note': 'Read-only availability check. Checking availability does not reserve inventory.',
            'categories': categories
        }), 200

    @app.route('/corporate/enquire', methods=['POST'], endpoint='corporate.submit_enquiry')
    def submit_enquiry():
        company_name = (request.form.get('company_name') or '').strip()
        contact_person = (request.form.get('contact_person') or '').strip()
        email = (request.form.get('email') or '').strip()
        phone = (request.form.get('phone') or '').strip()
        check_in_str = (request.form.get('check_in') or '').strip()
        check_out_str = (request.form.get('check_out') or '').strip()
        budget_range = (request.form.get('budget_range') or '').strip()[:50] or None
        special_requests = (request.form.get('special_requests') or '').strip() or None

        errors = []
        if not company_name or len(company_name) < 2:
            errors.append('Please provide a valid company name.')
        if not contact_person or len(contact_person) < 2:
            errors.append('Please provide a valid contact person name.')
        if not email or not _EMAIL_RE.match(email):
            errors.append('Please provide a valid official email address.')
        if not phone or len(phone) < 7:
            errors.append('Please provide a valid phone number.')

        try:
            guest_count = int(request.form.get('guest_count', 1))
            if guest_count < 1:
                errors.append('Guest count must be at least 1.')
        except (TypeError, ValueError):
            guest_count = 1
            errors.append('Invalid guest count provided.')

        try:
            suite_count = int(request.form.get('suite_count', 1))
            if suite_count < 1:
                errors.append('Suite count must be at least 1.')
        except (TypeError, ValueError):
            suite_count = 1
            errors.append('Invalid suite count provided.')

        check_in, check_out, date_err = _parse_and_validate_stay_dates(check_in_str, check_out_str)
        if date_err:
            errors.append(date_err)

        if errors:
            for err in errors:
                flash(err, 'danger')
            return redirect(url_for('corporate.corporate_stays'))

        try:
            mandatory_caution = BookingService.resolve_mandatory_caution_fee()
            enquiry = CorporateEnquiry(
                company_name=company_name[:150],
                contact_person=contact_person[:120],
                email=email[:120],
                phone=phone[:30],
                check_in=check_in,
                check_out=check_out,
                length_of_stay=(check_out - check_in).days,
                guest_count=guest_count,
                suite_count=suite_count,
                budget_range=budget_range,
                special_requests=special_requests,
                caution_fee=mandatory_caution,
                payment_status='PENDING',
                status='new'
            )
            db.session.add(enquiry)
            db.session.commit()
            created_enquiry_id = enquiry.enquiry_id
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"[CORPORATE] Failed to save corporate enquiry: {type(e).__name__}")
            flash('Unable to submit your corporate enquiry right now. Please try again or contact our Corporate Desk directly.', 'danger')
            return redirect(url_for('corporate.corporate_stays'))

        # Trigger Admin/SuperAdmin Notification for Corporate Request (non-blocking)
        try:
            NotificationService.create_notification(
                notification_type='CORPORATE_REQUEST_SUBMITTED',
                portal='CORPORATE',
                title='New Corporate Booking Request',
                message=f"New corporate booking request submitted by '{company_name}' ({contact_person}). Review & availability check required.",
                priority='HIGH',
                requires_action=True,
                related_type='CorporateEnquiry',
                related_id=created_enquiry_id,
                action_url='/admin/corporate'
            )
        except Exception as notif_err:
            current_app.logger.warning(f"[CORPORATE] Notification error for CORP-{created_enquiry_id}: {type(notif_err).__name__}")

        # Post-commit non-confirming acknowledgement email (isolated so SMTP failures never alter enquiry persistence)
        try:
            persisted_enquiry = CorporateEnquiry.query.get(created_enquiry_id)
            EmailService.send_corporate_enquiry_acknowledgement_email(persisted_enquiry)
        except Exception as email_err:
            current_app.logger.warning(
                f"[EMAIL] Post-commit corporate enquiry acknowledgement error for CORP-{created_enquiry_id}: "
                f"{EmailService._sanitize_error(email_err)}"
            )

        flash(
            f'Corporate enquiry (CORP-{created_enquiry_id}) received for {company_name}. '
            f'Our Corporate Desk will check availability and reach out directly to discuss rates and bank-transfer settlement.',
            'success'
        )
        return redirect(url_for('corporate.corporate_stays'))
