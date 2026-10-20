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
# Read the pin without uv/Python: an older uv rejects the repo configuration
# before it can install Python. Ignore that configuration while updating.
UV_VERSION=$(sed -n 's/^required-version = "==\([^"]*\)"$/\1/p' "$ROOT/uv.toml")
[ -n "$UV_VERSION" ] || {
    echo "setup: cannot read the exact uv version from $ROOT/uv.toml" >&2
    exit 1
}
if [ "$(uv --no-config --version | awk '{print $2}')" != "$UV_VERSION" ]; then
    echo "==> updating uv to $UV_VERSION"
    # `self update` only works for uv from the standalone installer; a uv
    # from pip or an image is replaced in place by the pinned installer.
    if ! UV_NO_MODIFY_PATH=1 uv --no-config self update "$UV_VERSION"; then
        curl -LsSf "https://astral.sh/uv/$UV_VERSION/install.sh" \
            | env UV_NO_MODIFY_PATH=1 UV_INSTALL_DIR="$(dirname "$(command -v uv)")" sh
    fi
    hash -r
fi
uv --directory "$ROOT" python install

REF=${BALD_REFERENCE:-/home/user/reference}
mkdir -p "$REF"

# Run apt/install steps as root only if needed.
SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

log() { echo "==> $*"; }

# The test suite needs only the packages and Rust targets below. Reference
# linker builds and benchmark workloads take most of the setup time, so they
# run only for benchmark sessions: BALD_SETUP_BENCH=1.
BENCH=${BALD_SETUP_BENCH:-0}

# --- reference checkouts --------------------------------------------------
[ "$BENCH" = 0 ] || BALD_REFERENCE="$REF" "$ROOT/scripts/update-benchmark-linkers.sh"

# --- apt packages ---------------------------------------------------------
# Everything the test suite and benchmarks need beyond the base image:
#   hyperfine        benchmark driver (scripts/bench*.sh)
#   lld              ld.lld/wasm-ld for benchmarks and LLVM builds (the tests'
#                    reference LLD is the pinned Rust toolchain's rust-lld)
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

# Adding wine32 to an existing 64-bit-only ~/.wine can break that prefix
# (every program exits 53); the tests use their own prefixes, so only a
# hand-made default prefix is at risk.
WINE32=
if ! dpkg -s wine32:i386 >/dev/null 2>&1; then
    { dpkg --print-foreign-architectures | grep -qx i386 \
          || $SUDO dpkg --add-architecture i386; } && WINE32=wine32:i386
fi
MISSING_APT=()
for pkg in "${APT_PKGS[@]}"; do
    dpkg -s "$pkg" >/dev/null 2>&1 || MISSING_APT+=("$pkg")
done
if [ "${#MISSING_APT[@]}" -gt 0 ] || [ -n "$WINE32" ]; then
    log "installing apt packages: ${MISSING_APT[*]} $WINE32"
    $SUDO apt-get update -qq
    # wine64 may be unavailable on some releases; fall back to plain wine.
    $SUDO apt-get install -y "${MISSING_APT[@]}" \
        || { MISSING_APT=("${MISSING_APT[@]/wine64/wine}"); \
             $SUDO apt-get install -y "${MISSING_APT[@]}"; }
    # wine32 goes separately so a release without it leaves the rest.
    [ -z "$WINE32" ] || $SUDO apt-get install -y "$WINE32" \
        || log "could not install wine32:i386 (i386 PE tests will fail)"
else
    log "apt packages already present: ${APT_PKGS[*]}"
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
# Cargo does not build libbald-lto. The LTO tests build it on first use
# (bald-test-support-lto runs bald-lto-build with llvm-config,
# or $LLVM_CONFIG, into the profile directory beside bald) and skip with a
# "skipping:" line when no shared LLVM SDK is installed.
if command -v llvm-config >/dev/null 2>&1 || command -v llvm-config-18 >/dev/null 2>&1; then
    log "llvm-config found; LTO tests will build the native helper on demand"
else
    log "llvm-config not found; native LTO tests will skip"
fi

if [ "$BENCH" != 0 ]; then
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
    # `rustup run` does not install a missing toolchain.
    rustup toolchain install --profile minimal "$WILD_TOOLCHAIN"
    ( cd "$REF/wild" && rustup run "$WILD_TOOLCHAIN" \
        cargo build --release --locked --bin wild )
    "$REF/wild/target/release/wild" --version | head -1
fi

# --- reference LLD ---------------------------------------------------------
# Tests compare against the pinned Rust toolchain's rust-lld in every flavor
# (ld.lld, lld-link, wasm-ld, ld64.lld); show which release that is.
"$(uv run --managed-python --script "$ROOT/scripts/reference_lld.py" ld.lld)" --version | head -1

# --- benchmark workloads + byte-identity references ------------------------
# Everything the perf harness needs (workload objects, the mold self-link
# response files, reference outputs) regenerates from scripts/bench-setup.sh.
if [ "$BENCH" != 0 ]; then
    bash "$ROOT/scripts/bench-setup.sh" \
        || log "bench-setup failed (benchmarks unavailable; tests unaffected)"
else
    log "skipping reference linkers and benchmark workloads (BALD_SETUP_BENCH=1 builds them)"
fi

log "environment ready"
