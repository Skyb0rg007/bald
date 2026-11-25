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

# A cloud environment is snapshotted for later sessions only when setup
# finishes in roughly five minutes; a slower setup runs again for every new
# session. So independent steps run concurrently: apt in the foreground, the
# GNU ld build and the Rust toolchain in the background. The benchmark
# workloads and source builds of reference linkers take a large share of
# the time, so they are fetched and built only with BALD_SETUP_BENCH=1.
# The packaged mold is still needed by the cross-options correctness tests.
BENCH=${BALD_SETUP_BENCH:-0}
# Mold and Wild pin their own toolchains (`stable`, an older release); build
# them with Bald's instead, so setup installs one toolchain and every
# competitor binary comes from the same pinned compiler.
REF_TOOLCHAIN=$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$ROOT/rust-toolchain.toml")
TEST_PREFIX=${BALD_TEST_PREFIX:-/opt/bald-test}
GNU_LD="$TEST_PREFIX/binutils-2.44/bin/ld"
MINGW_LD="$TEST_PREFIX/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"
LIBCTF="$TEST_PREFIX/binutils-2.44/lib/libctf.so.0"

JOB_LOGS=$(mktemp -d)
JOBS=()
# Run "$@" in the background, its output kept for the report at the end.
background() {
    local name=$1
    shift
    log "started $name in the background"
    "$@" >"$JOB_LOGS/$name.log" 2>&1 &
    JOBS+=("$!:$name")
}

# --- Rust toolchain, cross targets and benchmark linkers --------------------
# `rustup target add` from the checkout installs the pinned toolchain too.
# aarch64 lets the crates be built for aarch64 and run under qemu, which is
# how the ARMv8-crypto SHA-256 path in bald-sha256 is validated without ARM
# hardware:
#   CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
#   CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="qemu-aarch64-static -L /usr/aarch64-linux-gnu" \
#   QEMU_CPU=max \
#   cargo test -p bald-sha256 --target aarch64-unknown-linux-gnu
# QEMU_CPU=max makes the emulated CPU advertise `sha2` so the crypto path (not
# the scalar fallback) is exercised. The cross-linkers and qemu-user-static
# come from apt because the ELF runtime tests depend on them too.
# x86_64-pc-windows-msvc is for `cargo check --target x86_64-pc-windows-msvc
# --workspace`, which catches Unix-only APIs before they break Windows builds.
# The benchmark linkers build after the targets, in the same job, so two
# rustup processes never install the toolchain at once.
rust_job() {
    for target in aarch64-unknown-linux-gnu x86_64-pc-windows-msvc; do
        (cd "$ROOT" && rustup target add "$target" >/dev/null 2>&1) \
            && log "rust target $target ready" \
            || log "could not add rust target $target"
    done
    [ "$BENCH" != 0 ] || return 0
    BALD_REFERENCE="$REF" "$ROOT/scripts/update-benchmark-linkers.sh"
    # Competitive benchmarks use these plain builds
    # (scripts/build-reference-linker.sh); there is no PGO on either side.
    log "building mold (Rust $REF_TOOLCHAIN, locked)"
    (cd "$REF/mold" && rustup run "$REF_TOOLCHAIN" cargo build --release --locked --bin mold)
    "$REF/mold/target/release/mold" --version
    log "building wild (Rust $REF_TOOLCHAIN, locked)"
    (cd "$REF/wild" && rustup run "$REF_TOOLCHAIN" cargo build --release --locked --bin wild)
    "$REF/wild/target/release/wild" --version | head -1
}
if command -v rustup >/dev/null 2>&1; then
    background rust rust_job
fi

# --- apt packages ---------------------------------------------------------
# Everything the test suite and benchmarks need beyond the base image:
#   hyperfine        benchmark driver (scripts/bench*.sh)
#   lld              ld.lld/wasm-ld for benchmarks and LLVM builds (the tests'
#                    reference LLD is the pinned Rust toolchain's rust-lld)
#   llvm             llvm-lib / llvm-dlltool for PE archive and import cases
#   llvm-dev         LLVM headers/llvm-config for the native LTO helper below,
#                    and the static libraries the W6/W8 benchmark links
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
#   libzstd-dev      the static zstd LLVM's libraries need in the W6/W8 link
#   libclang-rt-18-dev  clang's profiling runtime, for the PGO profile tests
#   mold / binutils-gold  references for cross-options correctness checks
#   libc6-i386       executes the 32-bit glibc regparm regression
#   g++-multilib     links 32-bit C and C++ programs (gcc/g++ -m32) for the
#                    i386 reference links of the EH and IFUNC suites
#   g++-powerpc64le-linux-gnu  PPC64 C++ exception and relocation tests
#   flex             GNU ld 2.44's configure needs it (installed first, below)
APT_PKGS=(hyperfine lld llvm llvm-dev libzstd-dev libclang-rt-18-dev mingw-w64 musl-tools valgrind strace
          mold binutils-gold curl gnupg ca-certificates
          flex
          pkg-config libfreetype-dev libx11-dev libxext-dev libgl-dev libegl-dev
          g++-aarch64-linux-gnu g++-riscv64-linux-gnu g++-powerpc64le-linux-gnu qemu-user-static)
if [ "$(dpkg --print-architecture)" = amd64 ]; then
    APT_PKGS+=(libc6-i386 g++-multilib)
fi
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
[ "${#MISSING_APT[@]}" -eq 0 ] && [ -z "$WINE32" ] || $SUDO apt-get update -qq

# --- reference GNU ld 2.44 -----------------------------------------------
# The script-layout suites compare against GNU ld 2.44 (system_ld() in
# bald-test-support-elf); Ubuntu 24.04's ld is 2.42 and lays sections out
# differently, so those tests fail against it. Build 2.44 the way
# provision-test-env.sh does, alongside the rest of the apt installs: the
# base image's compiler, make and curl, plus flex, are all it needs. Cargo is
# pointed at it once every job has finished.
dpkg -s flex >/dev/null 2>&1 || $SUDO apt-get install -y -qq flex
background gnu-ld $SUDO "$ROOT/scripts/build-gnu-ld.sh" "$TEST_PREFIX"

if [ "${#MISSING_APT[@]}" -gt 0 ] || [ -n "$WINE32" ]; then
    log "installing apt packages: ${MISSING_APT[*]} $WINE32"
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

# CREL and table64 fixture producers need newer clang without changing the
# default compiler used with the native LLVM SDK. The feature-specific
# selectors use clang-22 or BALD_TEST_LLVM22_BIN only for those inputs.
if ! command -v clang-22 >/dev/null 2>&1; then
    if ! apt-cache show clang-22 >/dev/null 2>&1; then
        . /etc/os-release
        LLVM_APT_CODENAME=${VERSION_CODENAME:?cannot determine LLVM apt distribution}
        log "adding LLVM 22 packages for $LLVM_APT_CODENAME"
        curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key \
            | gpg --dearmor \
            | $SUDO tee /etc/apt/trusted.gpg.d/bald-llvm22.gpg >/dev/null
        printf 'deb https://apt.llvm.org/%s/ llvm-toolchain-%s-22 main\n' \
            "$LLVM_APT_CODENAME" "$LLVM_APT_CODENAME" \
            | $SUDO tee /etc/apt/sources.list.d/bald-llvm22.list >/dev/null
        $SUDO apt-get update -qq
    fi
    $SUDO apt-get install -y --no-install-recommends clang-22
fi
clang-22 --version | head -1
command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 \
    && x86_64-w64-mingw32-gcc --version | head -1 || log "mingw-w64 not found"
# Wine keeps its server socket under /run/user/<uid>; without that
# directory (containers that run as root have none) wine aborts at start
# with "free(): invalid pointer" before running anything.
uid=$(id -u)
[ -d "/run/user/$uid" ] || $SUDO install -d -m 700 -o "$uid" "/run/user/$uid"
command -v wine >/dev/null 2>&1 && wine --version 2>/dev/null | head -1 || true
for tool in aarch64-linux-gnu-g++ riscv64-linux-gnu-g++ \
            qemu-aarch64-static qemu-riscv64-static; do
    command -v "$tool" >/dev/null 2>&1 \
        && "$tool" --version | head -1 || log "$tool not found"
done

# --- background jobs -------------------------------------------------------
failed=
for job in "${JOBS[@]}"; do
    name=${job#*:}
    if wait "${job%%:*}"; then
        log "$name finished"
    else
        log "$name FAILED"
        failed=1
    fi
    sed "s/^/[$name] /" "$JOB_LOGS/$name.log"
done
rm -rf "$JOB_LOGS"
[ -z "$failed" ] || exit 1

# --- point cargo at GNU ld 2.44, its MinGW build and libctf ----------------
# Through BALD_REFERENCE_GNU_LD, BALD_REFERENCE_MINGW_LD and
# BALD_REFERENCE_LIBCTF in the user's cargo config: setup runs once, outside
# the sessions' shells, so an exported variable would not reach them.
"$GNU_LD" --version | head -1
"$MINGW_LD" --version | head -1
CARGO_CONFIG="${CARGO_HOME:-$HOME/.cargo}/config.toml"
mkdir -p "$(dirname "$CARGO_CONFIG")"
touch "$CARGO_CONFIG"
cargo_env() { # cargo_env NAME VALUE: set NAME in the cargo config's [env]
    if grep -q "^$1 *=" "$CARGO_CONFIG"; then
        sed -i "s|^$1 *=.*|$1 = \"$2\"|" "$CARGO_CONFIG"
    elif grep -q '^\[env\]' "$CARGO_CONFIG"; then
        sed -i "/^\[env\]/a $1 = \"$2\"" "$CARGO_CONFIG"
    else
        printf '\n[env]\n%s = "%s"\n' "$1" "$2" >> "$CARGO_CONFIG"
    fi
    log "$1=$2 (set in $CARGO_CONFIG)"
}
cargo_env BALD_REFERENCE_GNU_LD "$GNU_LD"
cargo_env BALD_REFERENCE_MINGW_LD "$MINGW_LD"
cargo_env BALD_REFERENCE_LIBCTF "$LIBCTF"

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

# --- reference LLD ---------------------------------------------------------
# Tests compare against the pinned Rust toolchain's rust-lld in every flavor
# (ld.lld, lld-link, wasm-ld, ld64.lld); show which release that is.
"$(uv run --managed-python --script "$ROOT/scripts/reference_lld.py" ld.lld)" --version | head -1

# --- benchmark workloads + byte-identity references ------------------------
# Everything the perf harness needs (workload objects, the W6/W8 LLVM driver
# response files, reference outputs) regenerates from scripts/bench-setup.sh.
if [ "$BENCH" != 0 ]; then
    bash "$ROOT/scripts/bench-setup.sh" \
        || log "bench-setup failed (benchmarks unavailable; tests unaffected)"
else
    log "skipping benchmark workloads (BALD_SETUP_BENCH=1 builds them)"
fi

log "environment ready"
