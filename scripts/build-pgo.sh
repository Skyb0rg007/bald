#!/bin/sh
# Release build with the committed PGO profile. Its acceptance measurements
# reduced instructions on both small static links and the mold self-link and
# improved wall-clock minimums at one and four threads.
# A profile is valid only for the source and toolchain recorded beside it.
# Refuse stale counters: LLVM's partial fallback has caused double-digit
# instruction regressions after otherwise small control-flow changes.
set -e
cd "$(dirname "$0")/.."
. "$PWD/scripts/pgo-profile-paths.sh"
PROFILE=$PGO_PROFILE
SOURCE_KEY_FILE=$PGO_SOURCE_KEY_FILE
STAMP=target/release/bald.pgo-stamp

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

ALLOW_STALE=0
# Candidate builds during selection: an uninstalled profile, its own target
# directory, no stamp. Such a build is never the tree's PGO binary.
CUSTOM_PROFILE=
CUSTOM_TARGET=
while :; do
    case ${1:-} in
        --allow-stale-profile) ALLOW_STALE=1; shift ;;
        --profile) CUSTOM_PROFILE=${2:?--profile needs a file}; shift 2 ;;
        --target-dir) CUSTOM_TARGET=${2:?--target-dir needs a directory}; shift 2 ;;
        -h|--help)
            echo "usage: scripts/build-pgo.sh [--allow-stale-profile] [--profile FILE --target-dir DIR] [cargo build arguments...]"
            exit 0
            ;;
        *) break ;;
    esac
done
if [ -n "$CUSTOM_PROFILE" ] && [ -z "$CUSTOM_TARGET" ]; then
    echo "build-pgo: --profile needs --target-dir" >&2
    exit 2
fi

if [ -n "$CUSTOM_PROFILE" ]; then
    PROFILE=$CUSTOM_PROFILE
else
    if [ ! -f "$PGO_PROFILE_ARCHIVE" ] || [ ! -f "$SOURCE_KEY_FILE" ]; then
        echo "build-pgo: no committed profile for $PGO_HOST" >&2
        echo "  expected: $PGO_PROFILE_ARCHIVE" >&2
        echo "train it with scripts/pgo-train.sh and a host-native corpus" >&2
        exit 1
    fi
    pgo_unpack_profile
fi
PROFILE_HASH=$(sha256_file "$PROFILE")
if [ -z "$CUSTOM_PROFILE" ]; then
    CURRENT_SOURCE_KEY=$(./scripts/pgo-source-key.py)
    TRAINED_SOURCE_KEY=$(cat "$SOURCE_KEY_FILE" 2>/dev/null || true)
    if [ "$CURRENT_SOURCE_KEY" != "$TRAINED_SOURCE_KEY" ]; then
        echo "build-pgo: PGO profile for $PGO_HOST is stale for this source/toolchain" >&2
        echo "  trained: ${TRAINED_SOURCE_KEY:-<missing>}" >&2
        echo "  current: $CURRENT_SOURCE_KEY" >&2
        if [ "$ALLOW_STALE" != 1 ]; then
            case $PGO_HOST in
                x86_64-unknown-linux-gnu)
                    echo "retrain with scripts/pgo-select.sh, or use --allow-stale-profile only for an explicit comparison" >&2
                    ;;
                *)
                    echo "retrain with scripts/pgo-train.sh and accept it through a host-native comparison" >&2
                    echo "or use --allow-stale-profile only for an explicit comparison" >&2
                    ;;
            esac
            exit 1
        fi
        echo "build-pgo: WARNING: explicitly building with stale counters" >&2
    fi
fi
# Artifact identity must not depend on a caller's Cargo profile overrides or
# encoded rustflags (which take precedence over RUSTFLAGS below).
for name in $(env | sed 's/=.*//' | LC_ALL=C sort); do
    case "$name" in
        BALD_*|WILD_*|RELD_*|RAYON_*|OMP_*|GOMP_*|MALLOC_*|MIMALLOC_*|JEMALLOC_*|KMP_*|MOLD_*|DYLD_*|Malloc*|CARGO_BUILD_*|CARGO_PROFILE_*)
            unset "$name"
            ;;
    esac
done
unset CARGO_ENCODED_RUSTFLAGS CARGO_MAKEFLAGS CARGO_TARGET_DIR MAKEFLAGS MFLAGS \
    NUM_JOBS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTFLAGS RUST_BACKTRACE \
    RUST_LIB_BACKTRACE RUST_MIN_STACK
export LANG=C LC_ALL=C TZ=UTC
# Bald already requires the host glibc used to build it (currently 2.39), so
# GNU's compact RELR encoding does not raise its runtime floor. It replaces
# roughly nineteen thousand startup relocations with a 4 KiB bitmap and cuts
# deterministic loader work on every invocation. Other hosts keep their
# native linker defaults.
SELF_LINK_FLAGS=
case $(rustc -vV | sed -n 's/^host: //p') in
    *-linux-gnu) SELF_LINK_FLAGS=' -Clink-arg=-Wl,-z,pack-relative-relocs' ;;
esac
# Cargo fingerprints the -Cprofile-use path, not the bytes stored there.
# Retraining in place therefore used to reuse release objects carrying the old
# LLVM ProfileSummary; ThinLTO could either consume stale optimization data or
# fail when old/new summaries met in one link. Invalidate the release profile
# exactly when the profile content changes. Normal repeated PGO builds stay
# incremental, and plain release/test builds are still detected by the stamp's
# mtime below.
if [ -n "$CUSTOM_PROFILE" ]; then
    # A candidate directory is built once from a profile file that is never
    # rewritten in place, so there is no stale release object to clean.
    mkdir -p "$CUSTOM_TARGET"
    RUSTFLAGS="-Cprofile-use=$PROFILE$SELF_LINK_FLAGS" \
        cargo build --release --locked --target-dir "$CUSTOM_TARGET" "$@"
    exit 0
fi
if [ ! -f "$STAMP" ] || [ "$(cat "$STAMP" 2>/dev/null)" != "$PROFILE_HASH" ]; then
    cargo clean --release
fi
RUSTFLAGS="-Cprofile-use=$PROFILE$SELF_LINK_FLAGS" cargo build --release --locked "$@"
# Stamp the PGO build so measurement tooling can detect when a plain
# rebuild (e.g. cargo test --release) has clobbered the binary since.
printf '%s\n' "$PROFILE_HASH" > "$STAMP"
