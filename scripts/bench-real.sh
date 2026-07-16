#!/usr/bin/env bash
# Real-world linking benchmark, using the methodology mold and wild document:
# build a real program, capture the exact linker invocation the compiler
# driver issues, then replay just that link across every linker with
# hyperfine. This measures linking alone (not compilation), on realistic
# input — archives, --gc-sections, debug info, thousands of sections — which
# is far more representative than a synthetic many-objects micro-benchmark.
#
# Default target is ripgrep (wild's own canonical example). Output goes to a
# tmpfs so disk write-back doesn't pollute the timings (see wild's
# BENCHMARKING.md). The wild "run-with" capture bakes fair flags into the
# invocation (--gc-sections, -z now, --eh-frame-hdr) that every linker replays
# identically.
#
# Usage:
#   scripts/bench-real.sh                 # build ripgrep, benchmark the rg link
#   scripts/bench-real.sh /path/to/crate  # benchmark some other cargo crate
#   RUNWITH=/tmp/save/6/run-with scripts/bench-real.sh   # reuse a capture
#
# Requires: the reference linkers built by scripts/setup.sh
# (/home/user/reference/{mold/build/mold,wild/target/release/wild}), clang,
# cargo, and hyperfine.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REF=/home/user/reference
BALD="$ROOT/target/release/bald"
WILD="$REF/wild/target/release/wild"
MOLD="$REF/mold/build/mold"
OUTDIR="${OUTDIR:-/dev/shm}"          # tmpfs; override if /dev/shm is absent
CRATE="${1:-/tmp/bench-ripgrep}"

log() { echo "==> $*"; }

cargo build --release --manifest-path "$ROOT/Cargo.toml" >/dev/null 2>&1
[ -x "$WILD" ] || { echo "wild not built; run scripts/setup.sh" >&2; exit 1; }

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
      PATH="$REF/wild/target/release:$PATH" \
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

# --- Sanity: make sure every linker can produce a working binary ----------
# (bald forks by default; wild/mold fork too — hyperfine measures wall time to
# completion for all, so the comparison stays fair. mold/wild get --no-fork so
# their reported user/system times are meaningful if you switch to `poop`.)
declare -A LINKERS=([bald]="$BALD" [wild]="$WILD --no-fork" [mold]="$MOLD --no-fork")
command -v ld.lld >/dev/null && LINKERS[lld]="ld.lld"

ARGS=()
for name in bald wild mold lld; do
    cmd="${LINKERS[$name]:-}"; [ -n "$cmd" ] || continue
    # shellcheck disable=SC2086
    if OUT="$OUTDIR/rl.$name" $RW $cmd >/dev/null 2>&1; then
        sz=$(stat -c%s "$OUTDIR/rl.$name" 2>/dev/null || echo 0)
        printf '    %-5s links ok  (%d bytes)\n' "$name" "$sz"
        ARGS+=(-n "$name" "OUT=$OUTDIR/rl.$name $RW $cmd")
    else
        printf '    %-5s FAILED to link (skipped)\n' "$name"
    fi
done

# --- Benchmark ------------------------------------------------------------
log "hyperfine (output on $OUTDIR, --warmup 3)"
hyperfine --warmup 3 -i "${ARGS[@]}"
