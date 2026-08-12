#!/bin/sh
# Build Wild with source-matched PGO trained on Bald's common full-link
# corpus. The Bald-only incremental ladder has no Wild equivalent and is
# deliberately omitted.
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
OUT=$PGO_ROOT/training-output
RAW=$PGO_ROOT/raw

[ -f "$WILD_REPO/Cargo.toml" ] || {
    echo "build-wild-pgo: no Wild checkout at $WILD_REPO" >&2
    exit 1
}
[ -f "$W10_RSP" ] || {
    echo "build-wild-pgo: missing Rust training response file $W10_RSP" >&2
    exit 1
}

TOOLCHAIN=$(python3 -c \
    'import sys,tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["rust-version"])' \
    "$WILD_REPO/Cargo.toml")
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

# Instrumented build scripts also emit profiles. They describe Cargo's build
# machinery rather than the linker and must not enter Wild's profile.
find "$RAW" -maxdepth 1 -type f -name '*.profraw' -delete
export LLVM_PROFILE_FILE="$RAW/%p-%m.profraw"

# Bald's first and cache-off passes contribute two full links to its profile;
# its middle warm pass is a near-empty Bald-only null link. Two Wild passes
# match the effective full-link weight rather than overweighting these rows.
cd "$BENCH/w1"
"$GEN" -e _start -o "$OUT/w1a" s*.o main.o
"$GEN" -e _start -o "$OUT/w1b" s*.o main.o

cd "$BENCH"
"$GEN" -e _start cpp-dbg/*.o -o "$OUT/w5a"
"$GEN" -e _start cpp-dbg/*.o -o "$OUT/w5b"

cd "$MOLD_BUILD"
"$GEN" @"$BENCH/mold-link.rsp" -o "$OUT/w6a"
"$GEN" @"$BENCH/mold-link.rsp" -o "$OUT/w6b"
"$GEN" @"$BENCH/mold-fs-link.rsp" -o "$OUT/w8a"
"$GEN" @"$BENCH/mold-fs-link.rsp" -o "$OUT/w8b"

cd "$BENCH"
"$GEN" @"$W10_RSP" -o "$OUT/w10"
if [ -f "$MUSL_ROOT/crt1.o" ] && [ -f "$MUSL_ROOT/libc.a" ]; then
    "$GEN" -e _start -o "$OUT/musla" \
        "$MUSL_ROOT/crt1.o" "$BENCH/musl/main.o" "$MUSL_ROOT/libc.a"
    "$GEN" -e _start -o "$OUT/muslb" \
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
echo "$USE_TARGET/release/wild"
