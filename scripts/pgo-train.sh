#!/bin/sh
# Regenerate pgo/bald.profdata: build instrumented, link a training corpus,
# merge. Usage: scripts/pgo-train.sh <linker-invocation> [...]
#   e.g. scripts/pgo-train.sh 'target-pgo/release/bald -o /tmp/out @link.rsp'
# Each argument is run as a shell command with the instrumented binary at
# target-pgo/release/bald.
#
# Training is not reproducible: rerunning this on unchanged source produces a
# different profile and a measurably different binary, because instrumentation
# counts rayon's idle spin loops along with real work. scripts/pgo-select.sh
# retrains as a measured choice among several draws, with the committed
# profile in the running, rather than accepting one unlabelled sample.
#
# Train on links that look like your real ones —
# the committed profile was trained on the benchmark suite's six workloads
# (many-object, archive, C++ -g, mold self-link with and without
# --gc-sections), one giant-symbol DSO, and the incremental ladder.
set -e
if [ "$#" -eq 0 ]; then
    echo "usage: scripts/pgo-train.sh <linker-invocation> [...]" >&2
    echo "example: scripts/pgo-train.sh 'scripts/pgo-corpus.sh \"$PWD/target-pgo/release/bald\"'" >&2
    exit 2
fi
cd "$(dirname "$0")/.."
PGO_TMPROOT=${BALD_PGO_TMPDIR:-}
if [ -z "$PGO_TMPROOT" ]; then
    # Instrumented links retain one raw profile per forked process until the
    # final merge. Prefer tmpfs when it has at least 1 GiB free; the desktop
    # runtime tmpdir can be much smaller and LLVM silently loses profiles when
    # it fills. BALD_PGO_TMPDIR remains the explicit override.
    shm_avail=$(df -Pk /dev/shm 2>/dev/null | awk 'NR == 2 { print $4 }')
    if [ -d /dev/shm ] && [ -w /dev/shm ] \
        && [ "${shm_avail:-0}" -ge 1048576 ] 2>/dev/null; then
        PGO_TMPROOT=/dev/shm
    else
        PGO_TMPROOT=${TMPDIR:-/tmp}
    fi
fi
PROF=$(mktemp -d "$PGO_TMPROOT/bald-pgo-prof.XXXXXX")
trap 'rm -rf "$PROF"' EXIT HUP INT TERM
for name in $(env | sed 's/=.*//' | LC_ALL=C sort); do
    case "$name" in
        CARGO_BUILD_*|CARGO_PROFILE_*) unset "$name" ;;
    esac
done
unset CARGO_ENCODED_RUSTFLAGS CARGO_MAKEFLAGS CARGO_TARGET_DIR MAKEFLAGS MFLAGS \
    NUM_JOBS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTFLAGS
RUSTFLAGS="-Cprofile-generate=$PROF" cargo build --release --locked --target-dir target-pgo
# The linker forks before doing the real work. Parent and child otherwise
# inherit the same default profile filename and can concurrently corrupt it;
# give every process its own raw file and let llvm-profdata merge them below.
for cmd in "$@"; do LLVM_PROFILE_FILE="$PROF/%p-%m.profraw" sh -c "$cmd"; done
# The profraw files carry the LLVM version of the rustc that BUILT the
# instrumented binary, so the merge must use that same toolchain's
# llvm-profdata. Globbing the toolchain dir and taking the first hit picked
# whatever sorted first — here a 1.89-era Solana toolchain (LLVM 20) merging
# profiles emitted by stable (LLVM 21). Ask rustc where it lives instead.
PROFDATA="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata"
[ -x "$PROFDATA" ] || { echo "no llvm-profdata in $(rustc --print sysroot) — rustup component add llvm-tools"; exit 1; }
"$PROFDATA" merge -o pgo/bald.profdata "$PROF"/*.profraw
rm -rf "$PROF"
trap - EXIT HUP INT TERM
echo "wrote pgo/bald.profdata"
