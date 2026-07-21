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
for cmd in "$@"; do sh -c "$cmd"; done
PROFDATA=$(ls "$HOME"/.rustup/toolchains/*/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata | head -1)
"$PROFDATA" merge -o pgo/bald.profdata "$PROF"/*.profraw
rm -rf "$PROF"
echo "wrote pgo/bald.profdata"
