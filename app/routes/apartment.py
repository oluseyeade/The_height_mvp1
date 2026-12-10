from flask import render_template, request, flash, redirect, url_for, Response
from app.services import ApartmentService, BookingService
from app.utils import update_booking_session, get_booking_session

apt_service = ApartmentService()
booking_service = BookingService()

def init_apartment_routes(app):
    @app.route('/apartments/', endpoint='apartments.list_apartments')
    def list_apartments():
        booking_service.expire_stale_pending_bookings()
        check_in = request.args.get('check_in')
        check_out = request.args.get('check_out')
        guests = request.args.get('guests')
        category_filter = request.args.get('category')

        # Update booking session if search widget parameters submitted
        if check_in or check_out or guests:
            update_booking_session(check_in=check_in, check_out=check_out, guests=guests)
        else:
            get_booking_session()

        showcase = apt_service.get_category_showcase(
            check_in_date=check_in,
            check_out_date=check_out,
            category_filter=category_filter
        )
        return render_template('apartments/list.html', showcase=showcase)

    @app.route('/apartments/<int:apartment_id>', endpoint='apartments.detail')
    def detail(apartment_id):
        booking_service.expire_stale_pending_bookings()
        apartment = apt_service.get_apartment_by_id(apartment_id)
        if not apartment:
            flash('Apartment not found.', 'danger')
            return redirect(url_for('apartments.list_apartments'))

        # FAIL-3: Never expose draft rooms or draft-room photographs publicly
        if (apartment.status or '').strip().lower() == 'draft':
            return Response(
                'Not Found',
                status=404,
                mimetype='text/plain',
                headers={
                    'Cache-Control': 'private, no-store, no-cache, must-revalidate',
                    'Pragma': 'no-cache',
                    'Expires': '0',
                }
            )

        # Check for query overrides
        check_in = request.args.get('check_in')
        check_out = request.args.get('check_out')
        guests = request.args.get('guests')

        is_bookable = apt_service.is_apartment_bookable(apartment)
        if is_bookable:
            update_booking_session(check_in=check_in, check_out=check_out, guests=guests, apartment=apartment)
        avail_count, free_units = apt_service.get_category_availability(apartment.category_id, check_in, check_out)
        published_images = apartment.published_images if apartment.is_publicly_visible else []
        cat_spec = ApartmentService.get_bookable_category_spec(apartment.category)
        display_title = cat_spec['display_name'] if cat_spec else apartment.display_title
        display_address = cat_spec['address'] if cat_spec else '6 Olorunadaba Street, Off Hassan Oyo Street, Dopemu, Ikeja, Lagos.'
        display_description = cat_spec['description'] if cat_spec else apartment.description

        return render_template(
            'apartments/detail.html',
            apartment=apartment,
            published_images=published_images,
            available_units_count=avail_count,
            is_bookable=is_bookable,
            display_title=display_title,
            display_address=display_address,
            display_description=display_description,
            mandatory_caution_fee=BookingService.resolve_mandatory_caution_fee()
        )

    @app.route('/apartments/images/<int:image_id>', methods=['GET'], endpoint='apartments.serve_image')
    def serve_published_apartment_image(image_id):
        """
        Controlled public delivery endpoint for published apartment photographs.
        Verifies BOTH the image publication state AND the parent room's public availability
        (FAIL-3). Returns non-disclosing 404 (no-store) for nonexistent, unpublished, or
        draft/non-available room images. Fails closed with 503 if required persistent
        volume storage is unmounted or unusable.
        """
        from app.models import ApartmentImage

        img = ApartmentImage.query.get(image_id)
        if not img or not img.is_published or not img.apartment or not img.apartment.is_publicly_visible:
            return Response(
                '',
                status=404,
                headers={
                    'Cache-Control': 'private, no-store, no-cache, must-revalidate',
                    'Pragma': 'no-cache',
                    'Expires': '0',
                }
            )

        from app.storage import PrivateStorageError, get_storage_backend_name

        backend_name = get_storage_backend_name(app)
        if img.is_private_storage and (
            (backend_name == 'local' and app.config.get('REQUIRE_PERSISTENT_MEDIA_VOLUME', False))
            or backend_name not in ('local', 's3')
        ):
            storage_read_ok, _ = ApartmentService.verify_persistent_media_storage(
                create_dirs=False,
                require_writable=False
            )
            if not storage_read_ok:
                return Response(
                    '',
                    status=503,
                    headers={
                        'Cache-Control': 'private, no-store, no-cache, must-revalidate',
                        'Pragma': 'no-cache',
                        'Expires': '0',
                    }
                )

        try:
            img_bytes, mime_type, etag_hint = ApartmentService.read_image_bytes(img.image_url)
        except PrivateStorageError:
            return Response(
                '',
                status=503,
                headers={
                    'Cache-Control': 'private, no-store, no-cache, must-revalidate',
                    'Pragma': 'no-cache',
                    'Expires': '0',
                }
            )
        except OSError:
            return Response(
                '',
                status=404,
                headers={'Cache-Control': 'private, no-store, no-cache, must-revalidate'}
            )

        if img_bytes is None:
            return Response(
                '',
                status=404,
                headers={'Cache-Control': 'private, no-store, no-cache, must-revalidate'}
            )

        etag_val = (
            f"aptimg-{img.image_id}-{img.version_token}-{etag_hint}"
            if etag_hint
            else f"aptimg-{img.image_id}-{img.version_token}"
        )

        if request.if_none_match.contains(etag_val):
            resp_304 = Response('', status=304)
            resp_304.set_etag(etag_val)
            resp_304.headers['Cache-Control'] = 'public, no-cache, must-revalidate'
            resp_304.headers['X-Content-Type-Options'] = 'nosniff'
            return resp_304

        resp = Response(img_bytes, status=200, mimetype=mime_type or 'application/octet-stream')
        resp.set_etag(etag_val)
        resp.headers['Cache-Control'] = 'public, no-cache, must-revalidate'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        return resp
