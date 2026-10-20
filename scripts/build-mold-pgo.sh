#!/bin/sh
# Build Mold with source-matched PGO on the common six full-link workloads.
# Support both the current Rust implementation and historical CMake checkouts.
set -eu

MOLD_REPO=${BALD_MOLD_REPO:-/home/user/reference/mold}
BENCH=${BALD_BENCH_ROOT:-/home/user/reference/bench}
MOLD_BUILD=${BALD_MOLD_BUILD:-$MOLD_REPO/build}
W10_RSP=${BALD_W10_RSP:-$BENCH/rgd/link.rsp}
MUSL_ROOT=${BALD_MUSL_ROOT:-/usr/lib/x86_64-linux-musl}
PGO_ROOT=${BALD_MOLD_PGO_ROOT:-$MOLD_REPO/target-bald-pgo}
BUILD_JOBS=${BALD_MOLD_BUILD_JOBS:-$(nproc)}
CC_BIN=${BALD_MOLD_CC:-clang}
CXX_BIN=${BALD_MOLD_CXX:-clang++}
PROFDATA=${BALD_MOLD_PROFDATA:-llvm-profdata}
TOOLCHAIN=${BALD_MOLD_TOOLCHAIN:-$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$(dirname "$0")/../rust-toolchain.toml")}
GEN_BUILD=$PGO_ROOT/generate
USE_BUILD=$PGO_ROOT/use
PROFILE=$PGO_ROOT/mold.profdata
STAMP=$PGO_ROOT/use.profile-sha256
TRAINING_STAMP=$PGO_ROOT/training-input.sha256
OUT=$PGO_ROOT/training-output
RAW=$PGO_ROOT/raw

# Resolve configuration before removing ambient compiler, linker, allocator,
# and worker policy from both the build and profile-training invocations.
for name in $(env | sed 's/=.*//' | LC_ALL=C sort); do
    case "$name" in
        BALD_*|WILD_*|RELD_*|RAYON_*|OMP_*|GOMP_*|MALLOC_*|MIMALLOC_*|JEMALLOC_*|KMP_*|MOLD_*|DYLD_*|Malloc*|CARGO_BUILD_*|CARGO_PROFILE_*)
            unset "$name"
            ;;
    esac
done
unset AR CFLAGS CXXFLAGS LDFLAGS MAKEFLAGS MFLAGS NUM_JOBS
unset CARGO_ENCODED_RUSTFLAGS CARGO_MAKEFLAGS CARGO_TARGET_DIR RUSTFLAGS \
    RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
export LANG=C LC_ALL=C TZ=UTC

[ -f "$MOLD_REPO/CMakeLists.txt" ] || [ -f "$MOLD_REPO/Cargo.toml" ] || {
    echo "build-mold-pgo: no Mold checkout at $MOLD_REPO" >&2
    exit 1
}
[ -f "$W10_RSP" ] || {
    echo "build-mold-pgo: missing Rust training response file $W10_RSP" >&2
    exit 1
}
RUST_BUILD=0
if [ -f "$MOLD_REPO/Cargo.toml" ]; then
    RUST_BUILD=1
    COMPILER_VERSION=$(rustup run "$TOOLCHAIN" rustc -Vv)
    SYSROOT=$(rustup run "$TOOLCHAIN" rustc --print sysroot)
    HOST=$(rustup run "$TOOLCHAIN" rustc -vV | sed -n 's/^host: //p')
    PROFDATA=$SYSROOT/lib/rustlib/$HOST/bin/llvm-profdata
    [ -x "$PROFDATA" ] || {
        echo "build-mold-pgo: install llvm-tools for Rust $TOOLCHAIN" >&2
        exit 1
    }
else
    command -v "$CC_BIN" >/dev/null
    command -v "$CXX_BIN" >/dev/null
    command -v "$PROFDATA" >/dev/null
    COMPILER_VERSION=$($CXX_BIN --version)
fi
TRAINING_KEY=$(uv run --managed-python --script "$(dirname "$0")/pgo-training-key.py" \
    --linker-name mold \
    --linker-repo "$MOLD_REPO" \
    --linker-pgo-root "$PGO_ROOT" \
    --bench "$BENCH" \
    --mold-build "$MOLD_BUILD" \
    --w10-rsp "$W10_RSP" \
    --musl-root "$MUSL_ROOT" \
    --recipe "$0" \
    --compiler-version "$COMPILER_VERSION")
if [ -x "$USE_BUILD/mold" ] \
    && [ -f "$PROFILE" ] \
    && [ -f "$STAMP" ] \
    && [ -f "$TRAINING_STAMP" ] \
    && [ "$(cat "$TRAINING_STAMP")" = "$TRAINING_KEY" ]; then
    PROFILE_HASH=$(sha256sum "$PROFILE" | awk '{print $1}')
    if [ "$(cat "$STAMP")" = "$PROFILE_HASH" ] \
        && [ ! "$USE_BUILD/mold" -nt "$STAMP" ]; then
        echo "build-mold-pgo: reusing source/corpus-matched profile $PROFILE_HASH" >&2
        echo "$USE_BUILD/mold"
        exit 0
    fi
fi

mkdir -p "$PGO_ROOT" "$OUT" "$RAW"
if [ "$RUST_BUILD" = 1 ]; then
    (cd "$MOLD_REPO" && RUSTFLAGS="-Cprofile-generate=$RAW" \
        CARGO_TARGET_DIR="$GEN_BUILD" rustup run "$TOOLCHAIN" \
        cargo build --release --locked --bin mold -j "$BUILD_JOBS")
    GEN=$GEN_BUILD/release/mold
else
cmake -S "$MOLD_REPO" -B "$GEN_BUILD" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER="$CC_BIN" \
    -DCMAKE_CXX_COMPILER="$CXX_BIN" \
    -DCMAKE_C_FLAGS=-fprofile-instr-generate \
    -DCMAKE_CXX_FLAGS=-fprofile-instr-generate \
    -DCMAKE_EXE_LINKER_FLAGS=-fprofile-instr-generate \
    -DMOLD_LTO=OFF \
    -DMOLD_USE_MIMALLOC=ON
cmake --build "$GEN_BUILD" --target mold -j "$BUILD_JOBS"
GEN=$GEN_BUILD/mold

fi

# Foreground training prevents Mold's forked link child from racing profile
# collection and matches the other three PGO recipes.
run_mold() {
    # Mold normally calls _exit after a successful link, bypassing LLVM's
    # atexit profile writer. Disable both early-return mechanisms for training.
    "$GEN" --no-fork --no-quick-exit "$@"
}

find "$RAW" -maxdepth 1 -type f -name '*.profraw' -delete
export LLVM_PROFILE_FILE="$RAW/%p-%m.profraw"

cd "$BENCH/w1"
run_mold -e _start -o "$OUT/w1a" s*.o main.o
run_mold -e _start -o "$OUT/w1b" s*.o main.o

cd "$BENCH"
run_mold -e _start cpp-dbg/*.o -o "$OUT/w5a"
run_mold -e _start cpp-dbg/*.o -o "$OUT/w5b"

cd "$MOLD_BUILD"
run_mold @"$BENCH/mold-link.rsp" -o "$OUT/w6a"
run_mold @"$BENCH/mold-link.rsp" -o "$OUT/w6b"
run_mold @"$BENCH/mold-fs-link.rsp" -o "$OUT/w8a"
run_mold @"$BENCH/mold-fs-link.rsp" -o "$OUT/w8b"

cd "$BENCH"
run_mold @"$W10_RSP" -o "$OUT/w10"
if [ -f "$MUSL_ROOT/crt1.o" ] && [ -f "$MUSL_ROOT/libc.a" ]; then
    run_mold -e _start -o "$OUT/musla" \
        "$MUSL_ROOT/crt1.o" "$BENCH/musl/main.o" "$MUSL_ROOT/libc.a"
    run_mold -e _start -o "$OUT/muslb" \
        "$MUSL_ROOT/crt1.o" "$BENCH/musl/main.o" "$MUSL_ROOT/libc.a"
else
    echo "build-mold-pgo: skipping musl training (set BALD_MUSL_ROOT)" >&2
fi

set -- "$RAW"/*.profraw
[ -f "$1" ] || {
    echo "build-mold-pgo: instrumented Mold emitted no profiles" >&2
    exit 1
}
"$PROFDATA" merge -o "$PROFILE" "$@"
PROFILE_HASH=$(sha256sum "$PROFILE" | awk '{print $1}')

if [ "$RUST_BUILD" = 1 ]; then
    # Profile contents affect code generation even when its path is unchanged.
    if [ ! -f "$STAMP" ] || [ "$(cat "$STAMP")" != "$PROFILE_HASH" ]; then
        (cd "$MOLD_REPO" && rustup run "$TOOLCHAIN" cargo clean \
            --release --target-dir "$USE_BUILD")
    fi
    (cd "$MOLD_REPO" && RUSTFLAGS="-Cprofile-use=$PROFILE" \
        CARGO_TARGET_DIR="$USE_BUILD" rustup run "$TOOLCHAIN" \
        cargo build --release --locked --bin mold -j "$BUILD_JOBS")
    # Keep the benchmark executable path stable across implementation changes.
    cp "$USE_BUILD/release/mold" "$USE_BUILD/mold"
else
cmake -S "$MOLD_REPO" -B "$USE_BUILD" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER="$CC_BIN" \
    -DCMAKE_CXX_COMPILER="$CXX_BIN" \
    -DCMAKE_C_FLAGS="-fprofile-instr-use=$PROFILE" \
    -DCMAKE_CXX_FLAGS="-fprofile-instr-use=$PROFILE" \
    -DMOLD_LTO=OFF \
    -DMOLD_USE_MIMALLOC=ON
cmake --build "$USE_BUILD" --target mold -j "$BUILD_JOBS"
fi
printf '%s\n' "$PROFILE_HASH" > "$STAMP"
printf '%s\n' "$TRAINING_KEY" > "$TRAINING_STAMP"
echo "$USE_BUILD/mold"
