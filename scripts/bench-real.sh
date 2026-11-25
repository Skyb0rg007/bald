#!/usr/bin/env bash
# Real-world linking benchmark: capture a real program's link with wild's
# WILD_SAVE_BASE and replay it across every linker with a direct-exec,
# order-rotating harness. Default target is ripgrep. Output goes to a tmpfs.
# Every sample is a cold link (fresh output, BALD_CACHE=0) and is executed.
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
WILD="${WILD:-$REF/wild/target/release/wild}"
MOLD="${MOLD:-$REF/mold/target/release/mold}"
OUTDIR="${OUTDIR:-/dev/shm}"          # tmpfs; override if /dev/shm is absent
CRATE="${1:-/tmp/bench-ripgrep}"

log() { echo "==> $*"; }

"$ROOT/scripts/build-release.sh" >/dev/null 2>&1
BALD_WILD_REPO="$REF/wild" "$ROOT/scripts/build-reference-linker.sh" wild >/dev/null 2>&1 \
    || { echo "wild checkout missing or failed to build; run scripts/setup.sh" >&2; exit 1; }
[ -x "$WILD" ] || { echo "wild not built; run scripts/setup.sh" >&2; exit 1; }
printf '    bald sha256 %s\n' "$(sha256sum "$BALD" | awk '{print $1}')"
printf '    wild sha256 %s  git %s\n' "$(sha256sum "$WILD" | awk '{print $1}')" \
    "$(git -C "$REF/wild" rev-parse HEAD)"

# --- Obtain a captured link ("run-with" replay script) --------------------
if [ -n "${RUNWITH:-}" ]; then
    RW="$RUNWITH"
else
    # wild must be the linker (via clang --ld-path) for the capture to trigger.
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

# Reconstruct argv and exec each linker directly: running the capture script
# adds milliseconds of bash per sample.
log "direct-exec COLD links (output on $OUTDIR)"
BALD="$BALD" WILD="$WILD" MOLD="$MOLD" OUTD="$OUTDIR/bald-real" \
    uv run --managed-python --script "$ROOT/scripts/bench-stand-rw.py" "$RW" "${RUNS:-15}"
