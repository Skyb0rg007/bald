#!/bin/bash
# Instruction-count regression gate. Callgrinds each benchmark workload
# under the ledger protocol (cold link: cache off, --no-fork, so the whole
# link including what normally hides in the forked teardown is one traced
# process — except the cache write, which cache-off removes) plus the W6
# null-link fast path (warm cache, unchanged inputs), and compares against
# the checked-in baselines in perf/baselines.txt.
#
# Ir is exact and box-independent, which is what makes a checked-in
# baseline meaningful; wall clocks on shared containers are not (round 75:
# the box's noise band was wider than the W6/W8 margin vs wild).
#
# Fails on >+1.5% growth on any workload. Flags <-1.5% shrink so an
# accepted improvement ratchets the baseline DOWN in the same commit
# (run with --update to rewrite baselines from this run).
#
# The workloads live outside the repo (see BENCHMARKS.md); when they are
# missing this script SKIPS LOUDLY and exits 0 — a skip is a visible
# state, never a silent pass (round 74's rule).
set -u
cd "$(dirname "$0")/.."

BALD=${BALD:-$PWD/target/release/bald}
BENCH=${BENCH:-/home/user/reference/bench}
MOLD_BUILD=${MOLD_BUILD:-/home/user/reference/mold/build}
BASE=perf/baselines.txt
TOL=15   # tolerance in tenths of a percent (1.5%)

if ! command -v valgrind >/dev/null || [ ! -d "$BENCH/w1" ] || [ ! -d "$MOLD_BUILD" ]; then
    echo "perf-gate: SKIPPED — benchmark corpus or valgrind not present on this machine."
    echo "perf-gate: this is a loud skip, not a pass: no instruction counts were checked."
    exit 0
fi
if [ ! -x "$BALD" ]; then
    echo "perf-gate: $BALD not built (run scripts/build-pgo.sh first)"; exit 1
fi
# A plain rebuild (cargo test --release, cargo build) silently replaces the
# PGO binary and shifts every count by several percent — twice now the trap
# behind a phantom regression. The stamp is written by build-pgo.sh.
if [ "$BALD" = "$PWD/target/release/bald" ]; then
    if [ ! -f "$BALD.pgo-stamp" ] || [ "$BALD" -nt "$BALD.pgo-stamp" ]; then
        echo "perf-gate: $BALD is newer than its PGO stamp — a plain build has"
        echo "perf-gate: clobbered the PGO binary. Run scripts/build-pgo.sh and retry."
        exit 1
    fi
fi

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

# W5 response file is generated (the corpus dir holds only objects).
(cd "$BENCH" && ls cpp-dbg/*.o > "$T/w5.rsp")

measure() { # name workdir args...
    local name=$1 wd=$2; shift 2
    rm -f "$T/out" "$T/out.bald-cache"
    (cd "$wd" && BALD_CACHE=0 valgrind --tool=callgrind --callgrind-out-file="$T/cg.$name" \
        "$BALD" --no-fork "$@" -o "$T/out" >/dev/null 2>&1) || { echo "perf-gate: $name link FAILED"; exit 1; }
    awk '/^summary/ {print $2}' "$T/cg.$name"
}

declare -A IR
IR[w1]=$(cd "$BENCH/w1" && rm -f "$T/out" "$T/out.bald-cache" && BALD_CACHE=0 valgrind --tool=callgrind \
    --callgrind-out-file="$T/cg.w1" "$BALD" --no-fork -o "$T/out" s*.o main.o >/dev/null 2>&1; \
    awk '/^summary/ {print $2}' "$T/cg.w1")
IR[w5]=$(measure w5 "$BENCH" "@$T/w5.rsp")
IR[w6]=$(measure w6 "$MOLD_BUILD" "@$BENCH/mold-link.rsp")
IR[w8]=$(measure w8 "$MOLD_BUILD" "@$BENCH/mold-fs-link.rsp")
IR[musl]=$(measure musl "$BENCH" /usr/lib/x86_64-linux-musl/crt1.o "$BENCH/musl/main.o" /usr/lib/x86_64-linux-musl/libc.a)

# W6 null-link: prime a cached link (cache ON), then trace the unchanged
# relink — the incremental fast path users feel on every rebuild.
rm -f "$T/nl" "$T/nl.bald-cache"
(cd "$MOLD_BUILD" && "$BALD" --no-fork "@$BENCH/mold-link.rsp" -o "$T/nl" >/dev/null 2>&1)
IR[w6null]=$(cd "$MOLD_BUILD" && valgrind --tool=callgrind --callgrind-out-file="$T/cg.w6null" \
    "$BALD" --no-fork "@$BENCH/mold-link.rsp" -o "$T/nl" >/dev/null 2>&1; \
    awk '/^summary/ {print $2}' "$T/cg.w6null")

if [ "${1:-}" = "--update" ]; then
    mkdir -p perf
    { echo "# callgrind Ir baselines — ledger protocol (see scripts/perf-gate.sh)."
      echo "# Update ONLY in the same commit as an accepted perf change."
      for k in w1 w5 w6 w8 musl w6null; do echo "$k ${IR[$k]}"; done; } > "$BASE"
    echo "perf-gate: baselines rewritten from this run:"
    cat "$BASE"
    exit 0
fi

if [ ! -f "$BASE" ]; then
    echo "perf-gate: no baselines at $BASE — run scripts/perf-gate.sh --update"; exit 1
fi

fail=0
printf "%-8s %14s %14s %8s\n" load baseline current delta
while read -r k base; do
    case $k in \#*|"") continue;; esac
    cur=${IR[$k]:-0}
    [ "$cur" = 0 ] && { echo "perf-gate: no measurement for $k"; fail=1; continue; }
    # delta in tenths of a percent, integer math
    d=$(( (cur - base) * 1000 / base ))
    sign=+; [ "$d" -lt 0 ] && sign=-
    a=$d; [ "$a" -lt 0 ] && a=$((-a))
    printf "%-8s %14s %14s %6s%d.%d%%\n" "$k" "$base" "$cur" "$sign" $((a / 10)) $((a % 10))
    if [ "$d" -gt "$TOL" ]; then
        echo "  ^ REGRESSION on $k: +$((d/10)).$((d%10))% over baseline (tolerance 1.5%)"
        fail=1
    elif [ "$d" -lt "-$TOL" ]; then
        echo "  ^ improvement on $k beyond tolerance — ratchet the baseline down (--update) in this commit"
    fi
done < "$BASE"

[ "$fail" = 0 ] && echo "perf-gate: OK" || echo "perf-gate: FAILED"
exit "$fail"
