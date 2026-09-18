#!/bin/sh
# Build Wild with source-matched PGO trained on Bald's common full-link
# corpus. The content key includes the actual tracked/nonignored source plus
# direct and -l-resolved corpus inputs. The Bald-only incremental ladder has no
# Wild equivalent and is deliberately omitted.
set -eu

WILD_REPO=${BALD_WILD_REPO:-/home/user/reference/wild}
BENCH=${BALD_BENCH_ROOT:-/home/user/reference/bench}
MOLD_BUILD=${BALD_MOLD_BUILD:-/home/user/reference/mold/build}
W10_RSP=${BALD_W10_RSP:-$BENCH/rgd/link.rsp}
MUSL_ROOT=${BALD_MUSL_ROOT:-/usr/lib/x86_64-linux-musl}
PGO_ROOT=${BALD_WILD_PGO_ROOT:-$WILD_REPO/target-bald-pgo}
GEN_TARGET=$PGO_ROOT/generate
USE_TARGET=$PGO_ROOT/use
PROFILE=$PGO_ROOT/wild.profdata
STAMP=$PGO_ROOT/use.profile-sha256
TRAINING_STAMP=$PGO_ROOT/training-input.sha256
OUT=$PGO_ROOT/training-output
RAW=$PGO_ROOT/raw

# Resolve configuration first, then remove caller policy from both Cargo and
# profile training. In particular Wild consumes GNU make's jobserver, while
# Bald does not; inherited MAKEFLAGS would train a different worker policy.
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

[ -f "$WILD_REPO/Cargo.toml" ] || {
    echo "build-wild-pgo: no Wild checkout at $WILD_REPO" >&2
    exit 1
}
[ -f "$W10_RSP" ] || {
    echo "build-wild-pgo: missing Rust training response file $W10_RSP" >&2
    exit 1
}

TOOLCHAIN=$(uv run --managed-python --no-project python -c \
    'import sys,tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["rust-version"])' \
    "$WILD_REPO/Cargo.toml")
RUSTC_VERSION=$(rustup run "$TOOLCHAIN" rustc -Vv)
TRAINING_KEY=$(uv run --managed-python --script "$(dirname "$0")/pgo-training-key.py" \
    --linker-name wild \
    --linker-repo "$WILD_REPO" \
    --linker-pgo-root "$PGO_ROOT" \
    --bench "$BENCH" \
    --mold-build "$MOLD_BUILD" \
    --w10-rsp "$W10_RSP" \
    --musl-root "$MUSL_ROOT" \
    --recipe "$0" \
    --compiler-version "$RUSTC_VERSION")
if [ -x "$USE_TARGET/release/wild" ] \
    && [ -f "$PROFILE" ] \
    && [ -f "$STAMP" ] \
    && [ -f "$TRAINING_STAMP" ] \
    && [ "$(cat "$TRAINING_STAMP")" = "$TRAINING_KEY" ]; then
    PROFILE_HASH=$(sha256sum "$PROFILE" | awk '{print $1}')
    if [ "$(cat "$STAMP")" = "$PROFILE_HASH" ] \
        && [ ! "$USE_TARGET/release/wild" -nt "$STAMP" ]; then
        echo "build-wild-pgo: reusing source/corpus-matched profile $PROFILE_HASH" >&2
        echo "$USE_TARGET/release/wild"
        exit 0
    fi
fi
TOOLCHAIN_SYSROOT=$(rustup run "$TOOLCHAIN" rustc --print sysroot)
PROFDATA=$TOOLCHAIN_SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata
if [ ! -x "$PROFDATA" ]; then
    # rustup aliases may name the same compiler while only one installation
    # has llvm-tools. Reuse it only for an exact rustc/LLVM match.
    ACTIVE_PROFDATA=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata
    if [ -x "$ACTIVE_PROFDATA" ] \
        && [ "$(rustup run "$TOOLCHAIN" rustc -Vv)" = "$(rustc -Vv)" ]; then
        PROFDATA=$ACTIVE_PROFDATA
    else
        echo "build-wild-pgo: llvm-profdata is missing for Rust $TOOLCHAIN" >&2
        echo "run: rustup component add llvm-tools --toolchain $TOOLCHAIN" >&2
        exit 1
    fi
fi

mkdir -p "$PGO_ROOT" "$OUT" "$RAW"
cd "$WILD_REPO"
RUSTFLAGS="-Cprofile-generate=$RAW" CARGO_TARGET_DIR="$GEN_TARGET" \
    rustup run "$TOOLCHAIN" cargo build --release --locked --bin wild
GEN=$GEN_TARGET/release/wild

# Wild's production fork lets the caller return before the link child has
# finished teardown. During profile generation that child also flushes its
# LLVM raw profile. Run training in the foreground so no command can overlap
# the next one and the final merge cannot race the last writer. Bald's PGO
# corpus uses the same no-fork rule.
run_wild() {
    "$GEN" --no-fork "$@"
}

# Instrumented build scripts also emit profiles. They describe Cargo's build
# machinery rather than the linker and must not enter Wild's profile.
find "$RAW" -maxdepth 1 -type f -name '*.profraw' -delete
export LLVM_PROFILE_FILE="$RAW/%p-%m.profraw"

# Bald's first and cache-off passes contribute two full links to its profile;
# its middle warm pass is a near-empty Bald-only null link. Two Wild passes
# match the effective full-link weight rather than overweighting these rows.
cd "$BENCH/w1"
run_wild -e _start -o "$OUT/w1a" s*.o main.o
run_wild -e _start -o "$OUT/w1b" s*.o main.o

cd "$BENCH"
run_wild -e _start cpp-dbg/*.o -o "$OUT/w5a"
run_wild -e _start cpp-dbg/*.o -o "$OUT/w5b"

cd "$MOLD_BUILD"
run_wild @"$BENCH/mold-link.rsp" -o "$OUT/w6a"
run_wild @"$BENCH/mold-link.rsp" -o "$OUT/w6b"
run_wild @"$BENCH/mold-fs-link.rsp" -o "$OUT/w8a"
run_wild @"$BENCH/mold-fs-link.rsp" -o "$OUT/w8b"

cd "$BENCH"
run_wild @"$W10_RSP" -o "$OUT/w10"
if [ -f "$MUSL_ROOT/crt1.o" ] && [ -f "$MUSL_ROOT/libc.a" ]; then
    run_wild -e _start -o "$OUT/musla" \
        "$MUSL_ROOT/crt1.o" "$BENCH/musl/main.o" "$MUSL_ROOT/libc.a"
    run_wild -e _start -o "$OUT/muslb" \
        "$MUSL_ROOT/crt1.o" "$BENCH/musl/main.o" "$MUSL_ROOT/libc.a"
else
    echo "build-wild-pgo: skipping musl training (set BALD_MUSL_ROOT)" >&2
fi

set -- "$RAW"/*.profraw
[ -f "$1" ] || {
    echo "build-wild-pgo: instrumented Wild emitted no profiles" >&2
    exit 1
}
"$PROFDATA" merge -o "$PROFILE" "$@"
PROFILE_HASH=$(sha256sum "$PROFILE" | awk '{print $1}')
cd "$WILD_REPO"
if [ ! -f "$STAMP" ] || [ "$(cat "$STAMP" 2>/dev/null)" != "$PROFILE_HASH" ]; then
    rustup run "$TOOLCHAIN" cargo clean --release --target-dir "$USE_TARGET"
fi
RUSTFLAGS="-Cprofile-use=$PROFILE" CARGO_TARGET_DIR="$USE_TARGET" \
    rustup run "$TOOLCHAIN" cargo build --release --locked --bin wild
printf '%s\n' "$PROFILE_HASH" > "$STAMP"
printf '%s\n' "$TRAINING_KEY" > "$TRAINING_STAMP"
echo "$USE_TARGET/release/wild"
