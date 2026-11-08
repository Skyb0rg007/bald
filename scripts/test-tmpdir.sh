#!/usr/bin/env bash
# Select executable fixture storage. The caller cleans TEST_TMPDIR_BASE.
select_test_tmpdir() {
    # An explicit override belongs to the caller, including an empty value.
    [ "${TMPDIR+x}" = x ] && return 0
    [ "$(uname -s)" = Linux ] || return 0

    local filesystem
    filesystem=$(stat -f -c %T /tmp) || {
        echo 'test-all: cannot identify /tmp filesystem; set TMPDIR explicitly' >&2
        return 1
    }
    case "$filesystem" in overlay|overlayfs) ;; *) return 0 ;; esac

    # Optional arguments restrict candidate mounts for other callers/smokes.
    local candidates=("$@")
    if [ "${#candidates[@]}" -eq 0 ]; then
        candidates=("${XDG_RUNTIME_DIR:-}" /dev/shm "/run/user/$(id -u)")
    fi
    local candidate directory
    for candidate in "${candidates[@]}"; do
        [ -d "$candidate" ] && [ -w "$candidate" ] && [ -x "$candidate" ] || continue
        candidate=$(cd -- "$candidate" && pwd -P) || continue
        [ "$(stat -f -c %T "$candidate" 2>/dev/null)" = tmpfs ] || continue
        directory=$(mktemp -d "$candidate/bald-tests.XXXXXXXX") || continue
        # Execute a real native program: tmpfs commonly has a noexec mount.
        if (cp /bin/sh "$directory/probe" && "$directory/probe" -c :) >/dev/null 2>&1; then
            rm -f -- "$directory/probe"
            TEST_TMPDIR_BASE=$directory
            export TMPDIR=$directory
            echo "test-all: using executable tmpfs fixtures: $TMPDIR (/tmp is OverlayFS)"
            return 0
        fi
        rm -rf -- "$directory"
    done
    echo 'test-all: /tmp is OverlayFS and no writable executable tmpfs was found.' >&2
    echo 'Set TMPDIR to a writable, executable non-OverlayFS directory, or provide an exec-mounted tmpfs.' >&2
    return 1
}
