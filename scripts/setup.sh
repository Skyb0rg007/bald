#!/bin/bash
set -euo pipefail

# Cloud-agent setup scripts often run as a COPY of this file from outside the
# checkout (so $0-relative paths break); locate the repo instead: alongside
# $0 if that works, else the git toplevel of the cwd, else the standard
# clone path.
ROOT=""
for cand in "$(dirname "$0")/.." \
            "$(git rev-parse --show-toplevel 2>/dev/null)" \
            /home/user/bald; do
    [ -n "$cand" ] && [ -f "$cand/scripts/bench-setup.sh" ] \
        && { ROOT="$(cd "$cand" && pwd)"; break; }
done
[ -n "$ROOT" ] || {
    echo "setup: cannot find the bald checkout; run from inside it" >&2
    exit 1
}
command -v uv >/dev/null 2>&1 || {
    echo "setup: uv is required; install it before running this script" >&2
    exit 1
}
uv --directory "$ROOT" python install

REF=${BALD_REFERENCE:-/home/user/reference}
mkdir -p "$REF"

# Run apt/install steps as root only if needed.
SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

log() { echo "==> $*"; }

# --- reference checkouts --------------------------------------------------
BALD_REFERENCE="$REF" "$ROOT/scripts/update-benchmark-linkers.sh"

# --- apt packages ---------------------------------------------------------
# Everything the test suite and benchmarks need beyond the base image:
#   hyperfine        benchmark driver (scripts/bench*.sh)
#   lld              lld-link reference for PE differential tests
#   llvm             llvm-lib / llvm-dlltool for PE archive and import cases
#   llvm-dev         LLVM headers/llvm-config for the native LTO helper below
#   mingw-w64        Windows CRT + headers/import libs, so the PE backend can
#                    link a real CRT program (tests/pe.rs end-to-end test)
#   wine64 / wine    runs the linked PE executables under the same test
#   wine32:i386      runs the PE32 output of the i386 PE tests (installed
#                    separately below, since it needs the i386 architecture)
#   musl-tools       musl-gcc + libc.a for the static-archive benchmark
#                    workload (scripts/bench-scorecard.py)
#   g++-aarch64-linux-gnu / g++-riscv64-linux-gnu
#                    build the cross-architecture ELF runtime tests
#   qemu-user-static  executes those AArch64/RISC-V binaries in the suite
# aarch64 Windows objects are produced by clang (already in the base image)
# targeting aarch64-pc-windows, so no aarch64 mingw cross-gcc is needed.
#   valgrind         callgrind instruction/cache profiles — the perf work's
#                    deterministic judge on noisy containers
#   strace           records the actual files opened by untimed provenance links
APT_PKGS=(hyperfine lld llvm llvm-dev mingw-w64 musl-tools valgrind strace
          g++-aarch64-linux-gnu g++-riscv64-linux-gnu qemu-user-static)
# Wine's package name differs across releases; prefer wine64, fall back to wine.
command -v wine >/dev/null 2>&1 || command -v wine64 >/dev/null 2>&1 || APT_PKGS+=(wine64)

MISSING_APT=()
for pkg in "${APT_PKGS[@]}"; do
    dpkg -s "$pkg" >/dev/null 2>&1 || MISSING_APT+=("$pkg")
done
if [ "${#MISSING_APT[@]}" -gt 0 ]; then
    log "installing apt packages: ${MISSING_APT[*]}"
    $SUDO apt-get update -qq
    # wine64 may be unavailable on some releases; fall back to plain wine.
    $SUDO apt-get install -y "${MISSING_APT[@]}" \
        || { MISSING_APT=("${MISSING_APT[@]/wine64/wine}"); \
             $SUDO apt-get install -y "${MISSING_APT[@]}"; }
else
    log "apt packages already present: ${APT_PKGS[*]}"
fi
# --- wine32 (i386 PE tests) -----------------------------------------------
# Adding wine32 to an existing 64-bit-only ~/.wine can break that prefix
# (every program exits 53); the tests use their own prefixes, so only a
# hand-made default prefix is at risk.
if ! dpkg -s wine32:i386 >/dev/null 2>&1; then
    log "installing wine32:i386"
    { dpkg --print-foreign-architectures | grep -qx i386 \
          || $SUDO dpkg --add-architecture i386; } \
        && $SUDO apt-get update -qq \
        && $SUDO apt-get install -y wine32:i386 \
        || log "could not install wine32:i386 (i386 PE tests will fail)"
fi
command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 \
    && x86_64-w64-mingw32-gcc --version | head -1 || log "mingw-w64 not found"
command -v wine >/dev/null 2>&1 && wine --version 2>/dev/null | head -1 || true
for tool in aarch64-linux-gnu-g++ riscv64-linux-gnu-g++ \
            qemu-aarch64-static qemu-riscv64-static; do
    command -v "$tool" >/dev/null 2>&1 \
        && "$tool" --version | head -1 || log "$tool not found"
done

# --- Rust aarch64 cross target --------------------------------------------
# Lets the crates be built for aarch64 and run under qemu, which is how the
# ARMv8-crypto SHA-256 path in bald-sha256 is validated without ARM hardware:
#   CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
#   CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="qemu-aarch64-static -L /usr/aarch64-linux-gnu" \
#   QEMU_CPU=max \
#   cargo test -p bald-sha256 --target aarch64-unknown-linux-gnu
# QEMU_CPU=max makes the emulated CPU advertise `sha2` so the crypto path (not
# the scalar fallback) is exercised. The cross-linkers and qemu-user-static are
# installed above because the ELF runtime tests depend on them too.
# x86_64-pc-windows-msvc is for `cargo check --target x86_64-pc-windows-msvc
# --workspace`, which catches Unix-only APIs before they break Windows builds.
if command -v rustup >/dev/null 2>&1; then
    for target in aarch64-unknown-linux-gnu x86_64-pc-windows-msvc; do
        (cd "$ROOT" && rustup target add "$target" >/dev/null 2>&1) \
            && log "rust target $target ready" \
            || log "could not add rust target $target"
    done
fi

# --- native LTO helper ----------------------------------------------------
# Cargo does not build libbald-lto; without it native_lto_* fail with
# "missing native LTO helper" and pe_options_debug cannot run LTO links.
# native_lto_* load target/debug/libbald-lto.so; pe_options_debug needs the
# versioned libbald-lto-NN.so beside the bald executable. `cargo clean`
# removes both, so rerun these two commands after it.
LLVM_CONFIG="$(command -v llvm-config-18 || command -v llvm-config || true)"
LTO_DIR="${CARGO_TARGET_DIR:-$ROOT/target}/debug"
if [ -n "$LLVM_CONFIG" ]; then
    log "building native LTO helper with $LLVM_CONFIG"
    { uv run --managed-python --no-project python "$ROOT/scripts/build-lto-adapter.py" \
          --llvm-config "$LLVM_CONFIG" --output "$LTO_DIR/libbald-lto.so" \
      && uv run --managed-python --no-project python "$ROOT/scripts/build-lto-adapter.py" \
          --llvm-config "$LLVM_CONFIG" --install-dir "$LTO_DIR"; } \
        || log "native LTO helper build failed (LTO tests will fail)"
else
    log "llvm-config not found; native LTO tests will fail"
fi

# --- build mold (cmake/ninja, release) ------------------------------------
if [ -f "$REF/mold/Cargo.toml" ]; then
    log "building Rust mold (locked; benchmarks use this plain build)"
    (cd "$REF/mold" && cargo build --release --locked --bin mold)
    "$REF/mold/target/release/mold" --version
    # W6/W8 remain the historical C++ workload, independent of Mold's rewrite.
    if [ ! -x "$REF/mold/build/mold" ]; then
        CORPUS_REV=32626eba5d4d578d2a23f633e811d4d865d813a6
        if [ ! -d "$REF/mold-corpus/.git" ]; then
            git clone --no-checkout https://github.com/rui314/mold.git "$REF/mold-corpus"
            git -C "$REF/mold-corpus" checkout --detach "$CORPUS_REV"
        fi
        cmake -S "$REF/mold-corpus" -B "$REF/mold/build" -G Ninja \
            -DCMAKE_BUILD_TYPE=Release -DMOLD_USE_MIMALLOC=OFF
        cmake --build "$REF/mold/build" -j "$(nproc)"
    fi
elif [ -x "$REF/mold/build/mold" ]; then
    log "mold already built"
else
    log "building mold"
    cmake -S "$REF/mold" -B "$REF/mold/build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release -DMOLD_USE_MIMALLOC=OFF
    cmake --build "$REF/mold/build" -j "$(nproc)"
fi
[ ! -x "$REF/mold/build/mold" ] || "$REF/mold/build/mold" --version | head -1

# --- build wild (cargo, release) ------------------------------------------
# Build the ordinary reference binary with the exact minimum toolchain declared
# by this Wild checkout. Competitive benchmarks use this same plain build
# (scripts/build-reference-linker.sh); there is no PGO on either side.
WILD_TOOLCHAIN=$(uv run --managed-python --no-project python -c \
    'import sys,tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["rust-version"])' \
    "$REF/wild/Cargo.toml")
log "building wild (Rust $WILD_TOOLCHAIN, locked; benchmarks use this plain build)"
( cd "$REF/wild" && rustup run "$WILD_TOOLCHAIN" \
    cargo build --release --locked --bin wild )
"$REF/wild/target/release/wild" --version | head -1

# --- build reld (cargo, release) ------------------------------------------
RELD_TOOLCHAIN=$(uv run --managed-python --no-project python -c \
    'import sys,tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["rust-version"])' \
    "$REF/reld/Cargo.toml")
log "building reld (Rust $RELD_TOOLCHAIN, locked)"
( cd "$REF/reld" && rustup run "$RELD_TOOLCHAIN" \
    cargo build --release --locked --package reld --bin reld )
"$REF/reld/target/release/reld" --version | head -1

# --- ld64.lld symlink (Mach-O flavor of LLD) ------------------------------
# lld is a multiplexer selected by argv[0]; Ubuntu ships lld-NN but not the
# ld64.lld alias, so the Mach-O differential test in tests/macho_core.rs
# (dylib_is_consumable_by_ld64) silently skips without it. Symlink it so that
# test runs. The ELF/binutils/clang/musl/static-glibc toolchains the rest of
# the test suite and benchmarks use are already provided by the base image.
if ! command -v ld64.lld >/dev/null 2>&1; then
    LLD_BIN="$(command -v lld-18 || command -v lld || true)"
    if [ -n "$LLD_BIN" ]; then
        log "symlinking ld64.lld -> $LLD_BIN"
        $SUDO ln -sf "$LLD_BIN" /usr/local/bin/ld64.lld
        $SUDO ln -sf "$LLD_BIN" /usr/local/bin/ld64.lld-18
    else
        log "lld not found; Mach-O differential tests will skip"
    fi
fi
command -v ld64.lld >/dev/null 2>&1 && ld64.lld --version | head -1 || true

# --- benchmark workloads + byte-identity references ------------------------
# Everything the perf harness needs (workload objects, the mold self-link
# response files, reference outputs) regenerates from scripts/bench-setup.sh.
bash "$ROOT/scripts/bench-setup.sh" \
    || log "bench-setup failed (benchmarks unavailable; tests unaffected)"

log "environment ready"
