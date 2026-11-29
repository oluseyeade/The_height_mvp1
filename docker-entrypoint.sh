#!/bin/sh
set -eu

PUBLIC_UPLOAD_DIR="/app/app/static/uploads"
CANON_TOOL=""
CANON_STATIC_APP=""
CANON_STATIC_ALT=""
CANON_EXPECTED_MOUNT=""
CANON_PRIVATE_MOUNT=""
CANON_PRIVATE_DIR=""
CANON_PROPS_DIR=""
CANON_PROOFS_DIR=""
CANON_RECOVERY_DIR=""

trim_ws() {
    printf '%s' "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

has_dotdot_segment() {
    case "/$1/" in
        */../*) return 0 ;;
        *) return 1 ;;
    esac
}

require_canonicalizer() {
    if command -v realpath >/dev/null 2>&1 && realpath -m -- / >/dev/null 2>&1; then
        CANON_TOOL="realpath"
        return 0
    fi
    if command -v python3 >/dev/null 2>&1 && python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' / >/dev/null 2>&1; then
        CANON_TOOL="python3"
        return 0
    fi
    echo "[ENTRYPOINT] ERROR: required path canonicalization utility (realpath or python3) is unavailable; failing safely." >&2
    return 1
}

canonicalize_path() {
    if [ "${CANON_TOOL}" = "realpath" ]; then
        realpath -m -- "$1"
    else
        python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"
    fi
}

is_inside_static_tree() {
    _cand="$1"
    case "${_cand}" in
        /app/app/static|/app/app/static/*|/app/static|/app/static/*)
            return 0
            ;;
    esac
    if [ -n "${CANON_STATIC_APP}" ]; then
        case "${_cand}" in
            "${CANON_STATIC_APP}"|"${CANON_STATIC_APP}"/*)
                return 0
                ;;
        esac
    fi
    if [ -n "${CANON_STATIC_ALT}" ]; then
        case "${_cand}" in
            "${CANON_STATIC_ALT}"|"${CANON_STATIC_ALT}"/*)
                return 0
                ;;
        esac
    fi
    return 1
}

validate_private_media_paths() {
    if [ "${EXPECTED_RAILWAY_VOLUME_MOUNT_PATH+x}" = "x" ]; then
        EXPECTED_MOUNT_RAW=$(trim_ws "${EXPECTED_RAILWAY_VOLUME_MOUNT_PATH}")
    else
        EXPECTED_MOUNT_RAW="/app/instance"
    fi

    if [ -z "${EXPECTED_MOUNT_RAW}" ]; then
        echo "[ENTRYPOINT] REJECTED: expected private mount path is empty." >&2
        return 1
    fi

    if [ "${PRIVATE_VOLUME_MOUNT_PATH+x}" = "x" ]; then
        PRIVATE_MOUNT_RAW=$(trim_ws "${PRIVATE_VOLUME_MOUNT_PATH}")
    else
        PRIVATE_MOUNT_RAW="${EXPECTED_MOUNT_RAW}"
    fi

    if [ -z "${PRIVATE_MOUNT_RAW}" ]; then
        echo "[ENTRYPOINT] REJECTED: private mount path is empty." >&2
        return 1
    fi

    if [ "${PRIVATE_MEDIA_ROOT+x}" = "x" ]; then
        _trimmed_root=$(trim_ws "${PRIVATE_MEDIA_ROOT}")
        if [ -n "${_trimmed_root}" ]; then
            PRIVATE_DIR_RAW="${_trimmed_root}"
        else
            PRIVATE_DIR_RAW="${PRIVATE_MOUNT_RAW}/private_uploads"
        fi
    else
        PRIVATE_DIR_RAW="${PRIVATE_MOUNT_RAW}/private_uploads"
    fi

    case "${EXPECTED_MOUNT_RAW}" in
        /*) ;;
        *)
            echo "[ENTRYPOINT] REJECTED: expected mount path must be absolute." >&2
            return 1
            ;;
    esac
    case "${PRIVATE_MOUNT_RAW}" in
        /*) ;;
        *)
            echo "[ENTRYPOINT] REJECTED: private mount path must be absolute." >&2
            return 1
            ;;
    esac
    case "${PRIVATE_DIR_RAW}" in
        /*) ;;
        *)
            echo "[ENTRYPOINT] REJECTED: private media root must be absolute." >&2
            return 1
            ;;
    esac

    if has_dotdot_segment "${EXPECTED_MOUNT_RAW}" || has_dotdot_segment "${PRIVATE_MOUNT_RAW}" || has_dotdot_segment "${PRIVATE_DIR_RAW}"; then
        echo "[ENTRYPOINT] REJECTED: traversal segment ('..') is forbidden in private media paths." >&2
        return 1
    fi

    if [ -L "${EXPECTED_MOUNT_RAW}" ] || [ -L "${PRIVATE_MOUNT_RAW}" ] || [ -L "${PRIVATE_DIR_RAW}" ]; then
        echo "[ENTRYPOINT] REJECTED: symlink path is forbidden for private mount or media root." >&2
        return 1
    fi

    CANON_STATIC_APP=$(canonicalize_path "/app/app/static")
    CANON_STATIC_ALT=$(canonicalize_path "/app/static")
    CANON_EXPECTED_MOUNT=$(canonicalize_path "${EXPECTED_MOUNT_RAW}")
    CANON_PRIVATE_MOUNT=$(canonicalize_path "${PRIVATE_MOUNT_RAW}")
    CANON_PRIVATE_DIR=$(canonicalize_path "${PRIVATE_DIR_RAW}")

    if [ -z "${CANON_EXPECTED_MOUNT}" ] || [ "${CANON_EXPECTED_MOUNT}" = "/" ] || \
       [ -z "${CANON_PRIVATE_MOUNT}" ] || [ "${CANON_PRIVATE_MOUNT}" = "/" ] || \
       [ -z "${CANON_PRIVATE_DIR}" ] || [ "${CANON_PRIVATE_DIR}" = "/" ]; then
        echo "[ENTRYPOINT] REJECTED: private mount and media root cannot be empty or filesystem root." >&2
        return 1
    fi

    if is_inside_static_tree "${CANON_EXPECTED_MOUNT}" || \
       is_inside_static_tree "${CANON_PRIVATE_MOUNT}" || \
       is_inside_static_tree "${CANON_PRIVATE_DIR}"; then
        echo "[ENTRYPOINT] REJECTED: private media mount or root resolves inside Flask static directory." >&2
        return 1
    fi

    if [ "${CANON_PRIVATE_MOUNT}" != "${CANON_EXPECTED_MOUNT}" ]; then
        echo "[ENTRYPOINT] REJECTED: private mount path does not match expected mount path." >&2
        return 1
    fi

    case "${CANON_PRIVATE_DIR}" in
        "${CANON_PRIVATE_MOUNT}/"*)
            ;;
        *)
            echo "[ENTRYPOINT] REJECTED: private media root must be a strict child directory inside private mount." >&2
            return 1
            ;;
    esac

    if [ -L "${CANON_PRIVATE_MOUNT}" ] || [ -L "${CANON_PRIVATE_DIR}" ]; then
        echo "[ENTRYPOINT] REJECTED: canonical private mount or root is a symlink." >&2
        return 1
    fi

    for _sub in properties payment_proofs legacy_recovery; do
        _raw_sub="${CANON_PRIVATE_DIR}/${_sub}"
        if [ -L "${_raw_sub}" ]; then
            echo "[ENTRYPOINT] REJECTED: private subdirectory '${_sub}' is a symlink." >&2
            return 1
        fi
        _canon_sub=$(canonicalize_path "${_raw_sub}")
        if is_inside_static_tree "${_canon_sub}" || [ "${_canon_sub}" != "${CANON_PRIVATE_DIR}/${_sub}" ]; then
            echo "[ENTRYPOINT] REJECTED: private subdirectory '${_sub}' escaped private media root." >&2
            return 1
        fi
    done

    CANON_PROPS_DIR="${CANON_PRIVATE_DIR}/properties"
    CANON_PROOFS_DIR="${CANON_PRIVATE_DIR}/payment_proofs"
    CANON_RECOVERY_DIR="${CANON_PRIVATE_DIR}/legacy_recovery"
    return 0
}

if [ "${1:-}" = "--validate-private-paths" ]; then
    require_canonicalizer || exit 1
    validate_private_media_paths
    exit $?
fi

if [ "$(id -u)" = "0" ]; then
    STORAGE_BACKEND_LOWER=$(printf '%s' "${STORAGE_BACKEND:-local}" | tr '[:upper:]' '[:lower:]')
    if [ "${STORAGE_BACKEND_LOWER}" = "local" ]; then
        require_canonicalizer || exit 1

        if validate_private_media_paths && [ -d "${CANON_PRIVATE_MOUNT}" ] && [ ! -L "${CANON_PRIVATE_MOUNT}" ]; then
            if mountpoint -q "${CANON_PRIVATE_MOUNT}" 2>/dev/null; then
                # Mounted private persistent volume: initialize ONLY validated private child directories
                # (never recursively chown /app, never touch lost+found or public static uploads).
                mkdir -p "${CANON_PROPS_DIR}" "${CANON_PROOFS_DIR}" "${CANON_RECOVERY_DIR}"
                chown 10001:10001 "${CANON_PRIVATE_MOUNT}"
                chown -hRP 10001:10001 "${CANON_PRIVATE_DIR}"
                chmod 0750 "${CANON_PRIVATE_MOUNT}" "${CANON_PRIVATE_DIR}" "${CANON_PROPS_DIR}" "${CANON_PROOFS_DIR}" "${CANON_RECOVERY_DIR}"
            elif [ -z "${RAILWAY_ENVIRONMENT:-}${RAILWAY_ENVIRONMENT_NAME:-}${RAILWAY_SERVICE_ID:-}" ]; then
                # Local non-Railway container run without volume mount
                mkdir -p "${CANON_PROPS_DIR}" "${CANON_PROOFS_DIR}" "${CANON_RECOVERY_DIR}"
                chown 10001:10001 "${CANON_PRIVATE_MOUNT}"
                chown -hRP 10001:10001 "${CANON_PRIVATE_DIR}"
                chmod 0750 "${CANON_PRIVATE_MOUNT}" "${CANON_PRIVATE_DIR}" "${CANON_PROPS_DIR}" "${CANON_PROOFS_DIR}" "${CANON_RECOVERY_DIR}"
            fi
        fi
    fi

    # Public media volume (room-photos) stays strictly separate from private media.
    # Only adjust permissions on the mount directory itself (non-recursive) when mounted.
    if [ -d "${PUBLIC_UPLOAD_DIR}" ] && [ ! -L "${PUBLIC_UPLOAD_DIR}" ] && mountpoint -q "${PUBLIC_UPLOAD_DIR}" 2>/dev/null; then
        chown 10001:10001 "${PUBLIC_UPLOAD_DIR}"
        chmod 0750 "${PUBLIC_UPLOAD_DIR}"
    fi
    exec gosu 10001:10001 "$@"
fi

exec "$@"
