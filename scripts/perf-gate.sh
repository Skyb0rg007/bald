#!/bin/bash
# Same-run instruction-count regression gate.
#
# Usage:
#   cp target/release/bald /tmp/bald-control
#   # edit, then rebuild the candidate with scripts/build-pgo.sh
#   scripts/perf-gate.sh /tmp/bald-control
#
# BALD selects the candidate (default: target/release/bald). The control may
# instead be supplied as BALD_BASELINE. Both binaries are callgrinded against
# the same machine-local corpus, with RAYON_NUM_THREADS pinned to one. This is
# deliberate: callgrind counts every instruction retired by rayon's idle
# workers, whose spin duration depends on worker count, host scheduling and
# load. Parallel performance belongs in the paired wall-clock harnesses; this
# gate answers only whether the candidate does more deterministic user-space
# work than its control.
#
# Large mmap outputs use a sufficiently spacious /dev/shm by default. Override
# with BALD_GATE_TMPDIR when the machine has no tmpfs or its capacity is needed
# elsewhere; Valgrind has produced SIGBUS on this host when instrumented shared
# mappings were backed by /tmp's regular filesystem.
#
# A checked-in absolute Ir ledger used to live in perf/baselines.txt. It was
# invalid across machines because neither worker count, compiler/PGO pairing,
# nor the external corpus was fixed. Never replace the control below with
# another absolute ledger.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
    cat <<'EOF'
usage: scripts/perf-gate.sh CONTROL_BINARY
   or: BALD_BASELINE=CONTROL_BINARY scripts/perf-gate.sh

BALD may select a candidate other than target/release/bald.
EOF
}

case ${1:-} in
    -h|--help) usage; exit 0 ;;
esac
if [ "$#" -gt 1 ]; then
    usage >&2
    exit 2
fi

BALD=${BALD:-$PWD/target/release/bald}
CONTROL=${1:-${BALD_BASELINE:-}}
BENCH=${BENCH:-/home/user/reference/bench}
MOLD_BUILD=${MOLD_BUILD:-/home/user/reference/mold/build}
TOL_BP=150 # basis points: fail only above +1.50%

if [ -z "$CONTROL" ]; then
    echo "perf-gate: SKIPPED — no same-run control binary was supplied."
    echo "perf-gate: snapshot the pre-change PGO binary, then pass its path as"
    echo "perf-gate: scripts/perf-gate.sh CONTROL or set BALD_BASELINE."
    exit 0
fi
if ! command -v valgrind >/dev/null || [ ! -d "$BENCH/w1" ] || [ ! -d "$MOLD_BUILD" ]; then
    echo "perf-gate: SKIPPED — benchmark corpus or valgrind not present on this machine."
    echo "perf-gate: this is a loud skip, not a pass: no instruction counts were checked."
    exit 0
fi
for f in "$BENCH/mold-link.rsp" "$BENCH/mold-fs-link.rsp" \
         "$BENCH/musl/main.o" /usr/lib/x86_64-linux-musl/crt1.o \
         /usr/lib/x86_64-linux-musl/libc.a; do
    if [ ! -f "$f" ]; then
        echo "perf-gate: SKIPPED — corpus input missing: $f"
        echo "perf-gate: this is a loud skip, not a pass."
        exit 0
    fi
done
if [ ! -x "$BALD" ]; then
    echo "perf-gate: candidate $BALD is not executable (run scripts/build-pgo.sh first)" >&2
    exit 1
fi
if [ ! -x "$CONTROL" ]; then
    echo "perf-gate: control $CONTROL is not executable" >&2
    exit 1
fi
BALD=$(realpath "$BALD")
CONTROL=$(realpath "$CONTROL")
if [ "$BALD" -ef "$CONTROL" ]; then
    echo "perf-gate: control and candidate resolve to the same file: $BALD" >&2
    echo "perf-gate: snapshot the control before rebuilding the candidate." >&2
    exit 1
fi

# A plain rebuild silently replaces the default PGO binary and moves every
# count. The candidate stamp is written by build-pgo.sh. A snapshotted control
# intentionally needs no adjacent stamp.
if [ "$BALD" = "$PWD/target/release/bald" ]; then
    if [ ! -f "$BALD.pgo-stamp" ] || [ "$BALD" -nt "$BALD.pgo-stamp" ]; then
        echo "perf-gate: $BALD is newer than its PGO stamp — a plain build has" >&2
        echo "perf-gate: clobbered the PGO binary. Run scripts/build-pgo.sh and retry." >&2
        exit 1
    fi
fi

GATE_TMPROOT=${BALD_GATE_TMPDIR:-}
if [ -z "$GATE_TMPROOT" ]; then
    # The full six-row run retains its callgrind files until the comparison,
    # so require 1 GiB rather than blindly choosing a nearly-full tmpfs.
    shm_avail=$(df -Pk /dev/shm 2>/dev/null | awk 'NR == 2 { print $4 }')
    if [ -d /dev/shm ] && [ -w /dev/shm ] \
        && [[ ${shm_avail:-0} =~ ^[0-9]+$ ]] && [ "$shm_avail" -ge 1048576 ]; then
        GATE_TMPROOT=/dev/shm
    else
        GATE_TMPROOT=${TMPDIR:-/tmp}
    fi
fi
T=$(mktemp -d "$GATE_TMPROOT/bald-perf-gate.XXXXXX")
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/base" "$T/cand"

# W5 is conventionally supplied as a response file. Its stable, sorted input
# list is generated once and shared by both arms.
(cd "$BENCH" && find cpp-dbg -maxdepth 1 -name '*.o' -printf '%p\n' | LC_ALL=C sort > "$T/w5.rsp")
mapfile -t W1_ARGS < <(cd "$BENCH/w1" && printf '%s\n' s*.o)
W1_ARGS+=(main.o)

summary() {
    local file=$1 count
    count=$(awk '/^summary:/ {print $2}' "$file")
    if ! [[ $count =~ ^[0-9]+$ ]]; then
        echo "perf-gate: no callgrind summary in $file" >&2
        return 1
    fi
    printf '%s\n' "$count"
}

measure() { # side binary name workdir args...
    local side=$1 bin=$2 name=$3 wd=$4
    shift 4
    local out="$T/$side/out" cg="$T/$side/$name.cg" err="$T/$side/$name.stderr"
    rm -f "$out" "$out.bald-cache" "$cg" "$err"
    if ! (cd "$wd" && RAYON_NUM_THREADS=1 BALD_CACHE=0 \
        valgrind --tool=callgrind --callgrind-out-file="$cg" \
        "$bin" --no-fork "$@" -o "$out" >/dev/null 2>"$err"); then
        echo "perf-gate: $side $name link FAILED" >&2
        tail -20 "$err" >&2
        return 1
    fi
    summary "$cg"
}

measure_null() { # side binary
    local side=$1 bin=$2
    local out="$T/$side/null" cg="$T/$side/w6null.cg"
    local prime_err="$T/$side/w6null-prime.stderr" err="$T/$side/w6null.stderr"
    rm -f "$out" "$out.bald-cache" "$cg" "$prime_err" "$err"
    if ! (cd "$MOLD_BUILD" && RAYON_NUM_THREADS=1 \
        "$bin" --no-fork --stats "@$BENCH/mold-link.rsp" -o "$out" \
        >/dev/null 2>"$prime_err"); then
        echo "perf-gate: $side w6null prime FAILED" >&2
        tail -20 "$prime_err" >&2
        return 1
    fi
    if ! (cd "$MOLD_BUILD" && RAYON_NUM_THREADS=1 \
        valgrind --tool=callgrind --callgrind-out-file="$cg" \
        "$bin" --no-fork --stats "@$BENCH/mold-link.rsp" -o "$out" \
        >/dev/null 2>"$err"); then
        echo "perf-gate: $side w6null measurement FAILED" >&2
        tail -20 "$err" >&2
        return 1
    fi
    if ! grep -q '^bald: null-link:' "$err"; then
        echo "perf-gate: $side w6null did not take the null-link path" >&2
        tail -20 "$err" >&2
        return 1
    fi
    summary "$cg"
}

declare -A BASE CUR
run_pair() { # name workdir args...
    local name=$1 wd=$2
    shift 2
    BASE[$name]=$(measure base "$CONTROL" "$name" "$wd" "$@")
    CUR[$name]=$(measure cand "$BALD" "$name" "$wd" "$@")
}

run_pair w1 "$BENCH/w1" "${W1_ARGS[@]}"
run_pair w5 "$BENCH" "@$T/w5.rsp"
run_pair w6 "$MOLD_BUILD" "@$BENCH/mold-link.rsp"
run_pair w8 "$MOLD_BUILD" "@$BENCH/mold-fs-link.rsp"
run_pair musl "$BENCH" /usr/lib/x86_64-linux-musl/crt1.o \
    "$BENCH/musl/main.o" /usr/lib/x86_64-linux-musl/libc.a
BASE[w6null]=$(measure_null base "$CONTROL")
CUR[w6null]=$(measure_null cand "$BALD")

echo "perf-gate: same-run A/B, RAYON_NUM_THREADS=1, tolerance +1.50%"
echo "perf-gate: control   $(sha256sum "$CONTROL" | awk '{print $1}')  $CONTROL"
echo "perf-gate: candidate $(sha256sum "$BALD" | awk '{print $1}')  $BALD"

fail=0
printf "%-8s %14s %14s %9s\n" load control candidate delta
for name in w1 w5 w6 w8 musl w6null; do
    base=${BASE[$name]}
    cur=${CUR[$name]}
    # Hundredths of a percent for display; exact cross-multiplication for the
    # verdict avoids integer truncation around the 1.50% boundary.
    d=$(( (cur - base) * 10000 / base ))
    sign=+; [ "$d" -lt 0 ] && sign=-
    a=$d; [ "$a" -lt 0 ] && a=$((-a))
    printf "%-8s %14s %14s %6s%d.%02d%%\n" \
        "$name" "$base" "$cur" "$sign" $((a / 100)) $((a % 100))
    if [ $((cur * 10000)) -gt $((base * (10000 + TOL_BP))) ]; then
        echo "  ^ REGRESSION on $name: candidate exceeds control by more than 1.50%"
        fail=1
    elif [ $((cur * 10000)) -lt $((base * (10000 - TOL_BP))) ]; then
        echo "  ^ improvement on $name beyond 1.50%"
    fi
done

[ "$fail" = 0 ] && echo "perf-gate: OK" || echo "perf-gate: FAILED"
exit "$fail"
