#!/bin/sh
# Regenerate pgo/bald.profdata: build instrumented, link a training corpus,
# merge. Usage: scripts/pgo-train.sh <linker-invocation> [...]
#   e.g. scripts/pgo-train.sh 'target-pgo/release/bald -o /tmp/out @link.rsp'
# Each argument is run as a shell command with the instrumented binary at
# target-pgo/release/bald. Train on links that look like your real ones —
# the committed profile was trained on the benchmark suite's six workloads
# (many-object, archive, C++ -g, mold self-link with and without
# --gc-sections), cold and warm.
set -e
cd "$(dirname "$0")/.."
PROF=$(mktemp -d)
RUSTFLAGS="-Cprofile-generate=$PROF" cargo build --release --target-dir target-pgo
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
echo "wrote pgo/bald.profdata"
