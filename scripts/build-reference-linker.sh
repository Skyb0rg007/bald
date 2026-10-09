#!/bin/sh
# Plain release build of a reference linker for benchmarks, so Bald is
# compared against the others without profile-guided optimisation on either
# side. Prints the path of the built executable.
#
#   scripts/build-reference-linker.sh wild|reld|mold
#
# Repositories come from BALD_WILD_REPO / BALD_RELD_REPO / BALD_MOLD_REPO
# (default /home/user/reference/<name>). Wild and Reld build with the Rust
# version their workspace declares; Mold builds with the Rust toolchain
# BALD_MOLD_TOOLCHAIN (default stable) or, for a C++ checkout, with CMake.
set -eu

NAME=${1:?usage: build-reference-linker.sh wild|reld|mold}

for name in $(env | sed 's/=.*//' | LC_ALL=C sort); do
    case "$name" in
        BALD_WILD_REPO|BALD_RELD_REPO|BALD_MOLD_REPO|BALD_MOLD_TOOLCHAIN|BALD_MOLD_BUILD_JOBS|BALD_MOLD_CC|BALD_MOLD_CXX) ;;
        BALD_*|WILD_*|RELD_*|RAYON_*|OMP_*|GOMP_*|MALLOC_*|MIMALLOC_*|JEMALLOC_*|KMP_*|MOLD_*|DYLD_*|Malloc*|CARGO_BUILD_*|CARGO_PROFILE_*)
            unset "$name"
            ;;
    esac
done
unset AR CFLAGS CXXFLAGS LDFLAGS
unset CARGO_ENCODED_RUSTFLAGS CARGO_MAKEFLAGS CARGO_TARGET_DIR MAKEFLAGS MFLAGS \
    NUM_JOBS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTFLAGS RUST_BACKTRACE \
    RUST_LIB_BACKTRACE RUST_MIN_STACK
export LANG=C LC_ALL=C TZ=UTC

declared_rust_version() {
    uv run --managed-python --no-project python -c \
        'import sys,tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["rust-version"])' \
        "$1/Cargo.toml"
}

case $NAME in
    wild)
        REPO=${BALD_WILD_REPO:-/home/user/reference/wild}
        [ -f "$REPO/Cargo.toml" ] || { echo "build-reference-linker: no Wild checkout at $REPO" >&2; exit 1; }
        (cd "$REPO" && rustup run "$(declared_rust_version "$REPO")" \
            cargo build --release --locked --bin wild) >&2
        echo "$REPO/target/release/wild"
        ;;
    reld)
        REPO=${BALD_RELD_REPO:-/home/user/reference/reld}
        [ -f "$REPO/Cargo.toml" ] || { echo "build-reference-linker: no Reld checkout at $REPO" >&2; exit 1; }
        (cd "$REPO" && rustup run "$(declared_rust_version "$REPO")" \
            cargo build --release --locked --package reld --bin reld) >&2
        echo "$REPO/target/release/reld"
        ;;
    mold)
        REPO=${BALD_MOLD_REPO:-/home/user/reference/mold}
        JOBS=${BALD_MOLD_BUILD_JOBS:-$(nproc)}
        if [ -f "$REPO/Cargo.toml" ]; then
            (cd "$REPO" && rustup run "${BALD_MOLD_TOOLCHAIN:-stable}" \
                cargo build --release --locked --bin mold -j "$JOBS") >&2
            echo "$REPO/target/release/mold"
        elif [ -f "$REPO/CMakeLists.txt" ]; then
            BUILD=$REPO/build-release
            cmake -S "$REPO" -B "$BUILD" -G Ninja \
                -DCMAKE_BUILD_TYPE=Release \
                -DCMAKE_C_COMPILER="${BALD_MOLD_CC:-clang}" \
                -DCMAKE_CXX_COMPILER="${BALD_MOLD_CXX:-clang++}" \
                -DMOLD_LTO=OFF \
                -DMOLD_USE_MIMALLOC=ON >&2
            cmake --build "$BUILD" --target mold -j "$JOBS" >&2
            echo "$BUILD/mold"
        else
            echo "build-reference-linker: no Mold checkout at $REPO" >&2
            exit 1
        fi
        ;;
    *)
        echo "build-reference-linker: unknown linker '$NAME' (wild, reld or mold)" >&2
        exit 2
        ;;
esac
