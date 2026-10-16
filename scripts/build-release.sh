#!/bin/sh
# Plain release build: the build that benchmarks and the performance gate
# measure. PGO is switched off for now (see pgo/README.md); scripts/build-pgo.sh
# still builds with the committed profile on request, but nothing here depends
# on it.
set -e
cd "$(dirname "$0")/.."
STAMP=target/release/bald.release-stamp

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
# The bald package's build.rs owns static PIE and compact relocations, so
# cargo install and this reproducible build use the same runtime policy.
# Explicit frontend selections must also ship their plugin hosts.
select_bin=
for argument in "$@"; do
    if [ "$select_bin" = yes ]; then
        case "$argument" in
            bald) set -- "$@" --bin bald-dynamic ;;
            bald-wasm) set -- "$@" --bin bald-wasm-lto ;;
        esac
        select_bin=
    fi
    case "$argument" in
        --bin) select_bin=yes ;;
        --bin=bald) set -- "$@" --bin bald-dynamic ;;
        --bin=bald-wasm) set -- "$@" --bin bald-wasm-lto ;;
    esac
done
# Preserve compact relocations for standalone frontend packages too. The
# bald package also supplies this per bin for ordinary Cargo installations.
SELF_LINK_FLAGS=
case $(rustc -vV | sed -n 's/^host: //p') in
    *-linux-gnu) SELF_LINK_FLAGS='-Clink-arg=-Wl,-z,pack-relative-relocs' ;;
esac
RUSTFLAGS="$SELF_LINK_FLAGS" cargo build --release --locked "$@"
# Stamp the build so measurement tooling can detect when a different build
# (e.g. cargo test --release) has replaced the binary since.
printf '%s\n' plain > "$STAMP"
