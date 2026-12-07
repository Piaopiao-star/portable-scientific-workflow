#!/bin/sh
# Sourced by every entry point before importing the controller.
project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

select_runtime() {
    portable_root=${PORTABLE_RUNTIME_ROOT:-"$project_root/.runtime"}
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --runtime-root)
                if [ "$#" -lt 2 ] || [ -z "$2" ] || [ "${2#--}" != "$2" ]; then
                    printf '%s\n' '--runtime-root requires a path' >&2
                    exit 2
                fi
                portable_root=$2
                shift ;;
            --runtime-root=*)
                portable_root=${1#--runtime-root=}
                if [ -z "$portable_root" ]; then
                    printf '%s\n' '--runtime-root requires a path' >&2
                    exit 2
                fi ;;
            --) break ;;
        esac
        shift
    done
    case "$portable_root" in
        /*) ;;
        *) portable_root="$PWD/$portable_root" ;;
    esac
    PORTABLE_RUNTIME_ROOT=$portable_root
    export PORTABLE_RUNTIME_ROOT
}

supports_controller() {
    "$1" -I -B -c 'import sys; raise SystemExit(sys.version_info < (3, 12))' >/dev/null 2>&1
}

select_python() {
    if [ -n "${PORTABLE_BOOTSTRAP_PYTHON-}" ]; then
        controller_python=$PORTABLE_BOOTSTRAP_PYTHON
        if supports_controller "$controller_python"; then return 0; fi
        printf '%s\n' 'PORTABLE_BOOTSTRAP_PYTHON must name an executable Python 3.12 or newer.' >&2
        exit 2
    fi
    if [ "${1-}" != bootstrap ] && { [ -e "$portable_root/bootstrap.json" ] || [ -e "$portable_root/venv" ]; }; then
        controller_python="$portable_root/venv/bin/python"
        if supports_controller "$controller_python"; then return 0; fi
        printf '%s\n' "The installed controller virtual environment is missing or invalid. Run scripts/bootstrap for $portable_root." >&2
        exit 2
    fi
    controller_python="$portable_root/python/bin/python3.12"
    if supports_controller "$controller_python"; then return 0; fi
    controller_python=python3
    supports_controller "$controller_python"
}

controller_entry='import sys; sys.path.insert(0, sys.argv.pop(1)); from portable.cli import main; raise SystemExit(main())'

launch_controller() {
    select_runtime "$@"
    if ! select_python "$1"; then
        printf '%s\n' "Python 3.12 or newer is required before loading the controller. Run scripts/bootstrap for $portable_root or set PORTABLE_BOOTSTRAP_PYTHON to an existing interpreter." >&2
        exit 2
    fi
    exec "$controller_python" -I -B -c "$controller_entry" "$project_root" "$@"
}
