#!/usr/bin/env bash
# Real-world linking benchmark, using the methodology mold and wild document:
# build a real program, capture the exact linker invocation the compiler
# driver issues, then replay just that link across every linker with
# a direct-exec interleaved harness. This measures linking alone (not
# compilation), on realistic
# input — archives, --gc-sections, debug info, thousands of sections — which
# is far more representative than a synthetic many-objects micro-benchmark.
#
# Default target is ripgrep (wild's own canonical example). Output goes to a
# tmpfs so disk write-back doesn't pollute the timings (see wild's
# BENCHMARKING.md). The wild "run-with" capture bakes fair flags into the
# invocation (--gc-sections, -z now, --eh-frame-hdr) that every linker replays
# identically.
#
# The measurement is a COLD link for every linker: every sample has a fresh
# output, Bald's cache child is disabled, outputs are executed, and linker
# order rotates each round. The direct harness reports min and median without
# charging capture-script parsing to the link.
#
# Usage:
#   scripts/bench-real.sh                 # build ripgrep, benchmark the rg link
#   scripts/bench-real.sh /path/to/crate  # benchmark some other cargo crate
#   RUNWITH=/tmp/save/6/run-with scripts/bench-real.sh   # reuse a capture
#
# Requires: the reference linkers built by scripts/setup.sh, clang, and cargo.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REF=/home/user/reference
BALD="$ROOT/target/release/bald"
WILD="${WILD:-$REF/wild/target-bald-pgo/use/release/wild}"
RELD="${RELD:-$REF/reld/target/release/reld}"
MOLD="${MOLD:-$REF/mold/target-bald-pgo/use/mold}"
OUTDIR="${OUTDIR:-/dev/shm}"          # tmpfs; override if /dev/shm is absent
CRATE="${1:-/tmp/bench-ripgrep}"

log() { echo "==> $*"; }

"$ROOT/scripts/build-pgo.sh" >/dev/null 2>&1
( BALD_WILD_REPO="$REF/wild" "$ROOT/scripts/build-wild-pgo.sh" >/dev/null 2>&1 )
[ -f "$REF/reld/Cargo.toml" ] \
    || { echo "reld checkout missing; run scripts/setup.sh" >&2; exit 1; }
RELD_TOOLCHAIN=$(uv run --managed-python --no-project python -c \
    'import sys,tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["rust-version"])' \
    "$REF/reld/Cargo.toml")
( cd "$REF/reld" && rustup run "$RELD_TOOLCHAIN" \
    cargo build --release --locked --package reld --bin reld >/dev/null 2>&1 )
[ -x "$WILD" ] || { echo "wild not built; run scripts/setup.sh" >&2; exit 1; }
[ -x "$RELD" ] || { echo "reld not built; run scripts/setup.sh" >&2; exit 1; }
printf '    bald sha256 %s\n' "$(sha256sum "$BALD" | awk '{print $1}')"
printf '    wild sha256 %s  git %s\n' "$(sha256sum "$WILD" | awk '{print $1}')" \
    "$(git -C "$REF/wild" rev-parse HEAD)"
printf '    reld sha256 %s  git %s  engine native\n' \
    "$(sha256sum "$RELD" | awk '{print $1}')" \
    "$(git -C "$REF/reld" rev-parse HEAD)"

# --- Obtain a captured link ("run-with" replay script) --------------------
if [ -n "${RUNWITH:-}" ]; then
    RW="$RUNWITH"
else
    # Build the target crate with wild's WILD_SAVE_BASE capture. wild must be
    # on PATH and used as the linker (via clang --ld-path) for the capture to
    # trigger; the resulting binary itself is irrelevant, we only want the
    # recorded invocation.
    if [ ! -d "$CRATE" ]; then
        log "cloning ripgrep into $CRATE"
        git clone --depth 1 https://github.com/BurntSushi/ripgrep.git "$CRATE"
    fi
    SAVE="$(mktemp -d)"
    log "building $(basename "$CRATE") to capture its link invocation"
    ( cd "$CRATE" && cargo clean >/dev/null 2>&1 || true
      PATH="$(dirname "$WILD"):$PATH" \
      RUSTFLAGS="-Clinker=clang -Clink-arg=--ld-path=wild" \
      WILD_SAVE_BASE="$SAVE/link" cargo build --release >/dev/null 2>&1 )
    # The final binary link is the run-with whose recorded output path is the
    # crate's deps/<bin> (not a build-script or proc-macro). Pick the largest
    # captured object set as a robust heuristic.
    RW="$(for d in "$SAVE"/link/*/; do
              [ -f "$d/run-with" ] || continue
              n=$(grep -c '\.rcgu\.o\|\.rlib' "$d/run-with" || true)
              echo "$n $d/run-with"
          done | sort -rn | head -1 | cut -d' ' -f2)"
fi
[ -n "$RW" ] && [ -f "$RW" ] || { echo "no captured link found" >&2; exit 1; }
log "replaying link: $RW"

# The old version passed the capture shell script to hyperfine, adding the
# same multi-millisecond bash/parser cost that once contaminated the captured
# corpus. Reconstruct argv once and launch each linker directly instead.
log "direct-exec COLD links (output on $OUTDIR)"
BALD="$BALD" WILD="$WILD" RELD="$RELD" MOLD="$MOLD" OUTD="$OUTDIR/bald-real" \
    uv run --managed-python --script "$ROOT/scripts/bench-stand-rw.py" "$RW" "${RUNS:-15}"
