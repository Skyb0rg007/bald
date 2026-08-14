#!/bin/sh
# Release build with the committed PGO profile (see BENCHMARKS.md round 52:
# -13% instructions on small static links, -1.6% on the mold self-link,
# wall-clock minimums improved on every workload at 1 and 4 threads).
# The profile degrades gracefully as code evolves (rustc uses what still
# matches and warns about the rest); regenerate with pgo-train.sh.
set -e
cd "$(dirname "$0")/.."
PROFILE="$PWD/pgo/bald.profdata"
STAMP=target/release/bald.pgo-stamp
PROFILE_HASH=$(sha256sum "$PROFILE" | awk '{print $1}')
# Artifact identity must not depend on a caller's Cargo profile overrides or
# encoded rustflags (which take precedence over RUSTFLAGS below).
for name in $(env | sed 's/=.*//' | LC_ALL=C sort); do
    case "$name" in
        BALD_*|WILD_*|RAYON_*|OMP_*|GOMP_*|MALLOC_*|MIMALLOC_*|JEMALLOC_*|KMP_*|MOLD_*|DYLD_*|Malloc*|CARGO_BUILD_*|CARGO_PROFILE_*)
            unset "$name"
            ;;
    esac
done
unset CARGO_ENCODED_RUSTFLAGS CARGO_MAKEFLAGS CARGO_TARGET_DIR MAKEFLAGS MFLAGS \
    NUM_JOBS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTFLAGS RUST_BACKTRACE \
    RUST_LIB_BACKTRACE RUST_MIN_STACK
export LANG=C LC_ALL=C TZ=UTC
# Cargo fingerprints the -Cprofile-use path, not the bytes stored there.
# Retraining in place therefore used to reuse release objects carrying the old
# LLVM ProfileSummary; ThinLTO could either consume stale optimization data or
# fail when old/new summaries met in one link. Invalidate the release profile
# exactly when the profile content changes. Normal repeated PGO builds stay
# incremental, and plain release/test builds are still detected by the stamp's
# mtime below.
if [ ! -f "$STAMP" ] || [ "$(cat "$STAMP" 2>/dev/null)" != "$PROFILE_HASH" ]; then
    cargo clean --release
fi
RUSTFLAGS="-Cprofile-use=$PROFILE" cargo build --release --locked "$@"
# Stamp the PGO build so measurement tooling can detect when a plain
# rebuild (e.g. cargo test --release) has clobbered the binary since.
printf '%s\n' "$PROFILE_HASH" > "$STAMP"
