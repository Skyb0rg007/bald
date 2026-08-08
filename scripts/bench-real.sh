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
# The measurement is a COLD link for every linker: each iteration deletes the
# previous output and bald's incremental cache in hyperfine's --prepare, and
# runs with BALD_CACHE=0 (the same cold protocol perf-gate.sh uses). bald's
# warm relink is measured separately at the end and never mixed in — see the
# comment on --prepare below for what that mixing did to this script's
# numbers, and note that on a loaded box the mean is unreliable: prefer the
# min hyperfine reports in "Range", or scripts/bench-vs-all.sh's best-of-N.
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

"$ROOT/scripts/build-pgo.sh" >/dev/null 2>&1
( cd "$REF/wild" && rustup run 1.95-x86_64-unknown-linux-gnu \
    cargo build --release --locked --bin wild >/dev/null 2>&1 )
[ -x "$WILD" ] || { echo "wild not built; run scripts/setup.sh" >&2; exit 1; }
printf '    bald sha256 %s\n' "$(sha256sum "$BALD" | awk '{print $1}')"
printf '    wild sha256 %s  git %s\n' "$(sha256sum "$WILD" | awk '{print $1}')" \
    "$(git -C "$REF/wild" rev-parse HEAD)"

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
# Every linker runs at its DEFAULT fork policy. bald, mold and wild all fork
# so the parent returns as soon as the output is on disk and teardown happens
# in an orphaned child; hyperfine measures wall time to parent exit, so that
# is apples-to-apples. Passing --no-fork to only some of them is NOT: it makes
# those pay teardown inside the measured window and the others not (worth
# ~10% to mold and wild here).
declare -A LINKERS=([bald]="$BALD" [wild]="$WILD" [mold]="$MOLD")
command -v ld.lld >/dev/null && LINKERS[lld]="ld.lld"

ARGS=()
for name in bald wild mold lld; do
    cmd="${LINKERS[$name]:-}"; [ -n "$cmd" ] || continue
    # shellcheck disable=SC2086
    if OUT="$OUTDIR/rl.$name" BALD_CACHE=0 $RW $cmd >/dev/null 2>&1; then
        sz=$(stat -c%s "$OUTDIR/rl.$name" 2>/dev/null || echo 0)
        printf '    %-5s links ok  (%d bytes)\n' "$name" "$sz"
        # --prepare runs OUTSIDE the timed window, once per iteration. It
        # deletes the previous output AND bald's incremental cache, which is
        # what makes this a COLD link for everyone.
        #
        # Without it the benchmark is not a comparison at all: hyperfine
        # replays the identical link over and over, so bald finds its cache
        # and unchanged inputs and drops onto the null-link fast path (5.4 ms
        # on the rg link) while wild/mold/lld do a full link every iteration
        # (20-50 ms). That reported "6.1x faster than wild" for a bald that
        # is actually slower than wild on this workload when both link cold.
        # The README and perf-gate.sh both state the rule this restores: the
        # warm path is not a link, and is reported apart from the comparison.
        ARGS+=(-n "$name"
               --prepare "rm -f $OUTDIR/rl.$name $OUTDIR/rl.$name.bald-cache"
               "OUT=$OUTDIR/rl.$name BALD_CACHE=0 $RW $cmd")
    else
        printf '    %-5s FAILED to link (skipped)\n' "$name"
    fi
done

# --- Benchmark: cold links, the comparison proper -------------------------
log "hyperfine — COLD links (output on $OUTDIR, --warmup 3)"
hyperfine --warmup 3 -i "${ARGS[@]}"

# --- And bald's warm relink, reported APART from the comparison ------------
# Same inputs, unchanged, with the cache in place: the incremental fast path a
# user feels on a rebuild. It is not a link and no other linker here has an
# equivalent, so it gets its own number and is never folded into the table
# above.
log "hyperfine — bald WARM relink (unchanged inputs, cache on; NOT a link)"
OUT="$OUTDIR/rl.warm" BALD_CACHE=1 $RW "$BALD" >/dev/null 2>&1 || true
hyperfine --warmup 3 -i -n "bald (warm relink, null-link fast path)" \
    "OUT=$OUTDIR/rl.warm BALD_CACHE=1 $RW $BALD"
