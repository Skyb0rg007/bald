#!/bin/bash
# Same-run instruction-count regression gate.
#
# Usage:
#   cp target/release/bald /tmp/bald-control
#   # edit, then rebuild the candidate with scripts/build-pgo.sh
#   scripts/perf-gate.sh /tmp/bald-control
#
# The candidate is always target/release/bald and the control is always the
# single positional argument. Both binaries are callgrinded against the same
# machine-local corpus, with RAYON_NUM_THREADS pinned to one. This is
# deliberate: callgrind counts every instruction retired by rayon's idle
# workers, whose spin duration depends on worker count, host scheduling and
# load. Parallel performance belongs in the paired wall-clock harnesses; this
# gate answers only whether the candidate does more deterministic user-space
# work than its control.
#
# Large mmap outputs use a sufficiently spacious /dev/shm when available;
# Valgrind has produced SIGBUS on this host when instrumented shared mappings
# were backed by /tmp's regular filesystem.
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
EOF
}

case ${1:-} in
    -h|--help) usage; exit 0 ;;
esac
if [ "$#" -ne 1 ]; then
    echo "perf-gate: exactly one control binary is required" >&2
    usage >&2
    exit 2
fi

# BALD_GATE_CANDIDATE gates a binary built elsewhere (pgo-select builds and
# gates its candidates concurrently); the default is the tree's PGO binary.
BALD=${BALD_GATE_CANDIDATE:-$PWD/target/release/bald}
CONTROL=$1
BENCH=${BALD_BENCH_ROOT:-/home/user/reference/bench}
MOLD_BUILD=${BALD_MOLD_BUILD:-/home/user/reference/mold/build}
W10_RSP=${BALD_W10_RSP:-$BENCH/rgd/link.rsp}
TOL_BP=150 # basis points: fail only above +1.50%

if ! command -v valgrind >/dev/null; then
    echo "perf-gate: valgrind is required" >&2
    exit 1
fi
if [ ! -d "$BENCH/w1" ]; then
    echo "perf-gate: required benchmark corpus is missing: $BENCH/w1" >&2
    exit 1
fi
if [ ! -d "$MOLD_BUILD" ]; then
    echo "perf-gate: required benchmark corpus is missing: $MOLD_BUILD" >&2
    exit 1
fi
for f in "$BENCH/mold-link.rsp" "$BENCH/mold-fs-link.rsp" \
         "$W10_RSP" "$BENCH/musl/main.o" \
         /usr/lib/x86_64-linux-musl/crt1.o \
         /usr/lib/x86_64-linux-musl/libc.a; do
    if [ ! -f "$f" ]; then
        echo "perf-gate: required corpus input is missing: $f" >&2
        exit 1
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
    . "$PWD/scripts/pgo-profile-paths.sh"
    profile_hash=$(sha256sum "$PGO_PROFILE" | awk '{print $1}')
    if [ "$(cat "$BALD.pgo-stamp")" != "$profile_hash" ]; then
        echo "perf-gate: $BALD PGO stamp does not match $PGO_PROFILE" >&2
        echo "perf-gate: run scripts/build-pgo.sh and retry." >&2
        exit 1
    fi
fi

BALD_SOURCE=$BALD
CONTROL_SOURCE=$CONTROL

GATE_TMPROOT=${TMPDIR:-/tmp}
# The full seven-row run retains its callgrind files until the comparison,
# so require 1 GiB rather than blindly choosing a nearly-full tmpfs.
shm_avail=$(df -Pk /dev/shm 2>/dev/null | awk 'NR == 2 { print $4 }')
if [ -d /dev/shm ] && [ -w /dev/shm ] \
    && [[ ${shm_avail:-0} =~ ^[0-9]+$ ]] && [ "$shm_avail" -ge 1048576 ]; then
    GATE_TMPROOT=/dev/shm
fi
T=$(mktemp -d "$GATE_TMPROOT/bald-perf-gate.XXXXXX")
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/base" "$T/cand"

# Bald reads /proc/self/cmdline directly, so argv[0] is part of the measured
# input. Running the workspace candidate through its long absolute path while
# the saved control usually lives under /tmp systematically charges the
# candidate extra copy and UTF-8-validation instructions. Stage both binaries
# under equal-length paths; the copies happen outside every measured process.
install -m 755 "$CONTROL_SOURCE" "$T/base/bald"
install -m 755 "$BALD_SOURCE" "$T/cand/bald"
CONTROL="$T/base/bald"
BALD="$T/cand/bald"

# W5 is conventionally supplied as a response file. Its stable, sorted input
# list is generated once and shared by both arms.
(cd "$BENCH" && find cpp-dbg -maxdepth 1 -name '*.o' -printf '%p\n' | LC_ALL=C sort > "$T/w5.rsp")
mapfile -t W1_ARGS < <(cd "$BENCH/w1" && printf '%s\n' s*.o)
W1_ARGS+=(main.o)

controlled() {
    local name
    while IFS= read -r name; do
        case "$name" in
            BALD_*|WILD_*|RELD_*|RAYON_*|OMP_*|GOMP_*|MALLOC_*|MIMALLOC_*|JEMALLOC_*|KMP_*|MOLD_*|DYLD_*|Malloc*)
                unset "$name"
                ;;
        esac
    done < <(env | sed 's/=.*//' | LC_ALL=C sort)
    unset CARGO_MAKEFLAGS GLIBC_TUNABLES LD_BIND_NOW LD_LIBRARY_PATH LD_PRELOAD \
        MAKEFLAGS MFLAGS NUM_JOBS RUST_BACKTRACE RUST_LIB_BACKTRACE RUST_MIN_STACK
    export LANG=C LC_ALL=C TZ=UTC
    "$@"
}

verify_output() { # workload output
    local name=$1 out=$2 want rc
    [ -s "$out" ] || {
        echo "perf-gate: $name produced no non-empty output" >&2
        return 1
    }
    case $name in
        w6|w8|w10|w6null)
            controlled "$out" --version >/dev/null 2>&1
            return
            ;;
        w1) want=17 ;;
        w5) want=26 ;;
        musl) want=42 ;;
        *) echo "perf-gate: no output oracle for $name" >&2; return 1 ;;
    esac
    if controlled "$out" >/dev/null 2>&1; then rc=0; else rc=$?; fi
    if [ "$rc" -ne "$want" ]; then
        echo "perf-gate: $name output returned $rc, expected $want" >&2
        return 1
    fi
}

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
    if ! (cd "$wd" && controlled env RAYON_NUM_THREADS=1 BALD_CACHE=0 \
        valgrind --tool=callgrind --callgrind-out-file="$cg" \
        "$bin" --no-fork "$@" -o "$out" >/dev/null 2>"$err"); then
        echo "perf-gate: $side $name link FAILED" >&2
        tail -20 "$err" >&2
        return 1
    fi
    verify_output "$name" "$out" || return 1
    summary "$cg"
}

measure_null() { # side binary
    local side=$1 bin=$2
    local out="$T/$side/null" verify_out="$T/$side/null-verify" cg="$T/$side/w6null.cg"
    local prime_err="$T/$side/w6null-prime.stderr" err="$T/$side/w6null.stderr"
    local verify_err="$T/$side/w6null-verify.stderr"
    rm -f "$out" "$out.bald-cache" "$cg" "$prime_err" "$err"
    if ! (cd "$MOLD_BUILD" && controlled env RAYON_NUM_THREADS=1 \
        "$bin" --no-fork "@$BENCH/mold-link.rsp" -o "$out" \
        >/dev/null 2>"$prime_err"); then
        echo "perf-gate: $side w6null prime FAILED" >&2
        tail -20 "$prime_err" >&2
        return 1
    fi
    verify_output w6null "$out" || return 1
    if ! (cd "$MOLD_BUILD" && controlled env RAYON_NUM_THREADS=1 \
        valgrind --tool=callgrind --callgrind-out-file="$cg" \
        "$bin" --no-fork "@$BENCH/mold-link.rsp" -o "$out" \
        >/dev/null 2>"$err"); then
        echo "perf-gate: $side w6null measurement FAILED" >&2
        tail -20 "$err" >&2
        return 1
    fi
    verify_output w6null "$out" || return 1
    # Keep variable timing/CPU/page-fault formatting outside Callgrind. A
    # separate identically primed output supplies the explicit route oracle.
    # If the measured invocation had unexpectedly done a full link, its ~400M
    # count would also be unmissable beside this ~1.8M null-link row.
    if ! (cd "$MOLD_BUILD" && controlled env RAYON_NUM_THREADS=1 \
        "$bin" --no-fork --stats "@$BENCH/mold-link.rsp" -o "$verify_out" \
        >/dev/null 2>"$verify_err.prime" && \
        "$bin" --no-fork --stats "@$BENCH/mold-link.rsp" -o "$verify_out" \
        >/dev/null 2>"$verify_err"); then
        echo "perf-gate: $side w6null verification FAILED" >&2
        tail -20 "$verify_err" >&2
        return 1
    fi
    if ! grep -q '^bald: null-link:' "$verify_err"; then
        echo "perf-gate: $side w6null verification did not take the null-link path" >&2
        tail -20 "$verify_err" >&2
        return 1
    fi
    summary "$cg"
}

# BALD_GATE_CONTROL_CACHE lets a caller that gates several candidates
# against one control in one sitting (pgo-select) measure the control once.
# Counts for an unchanged binary and corpus repeat to within 0.01% (A/A), and
# entries are keyed by the control's hash. The caller owns the directory and
# must not keep it past a corpus change.
CONTROL_CACHE=${BALD_GATE_CONTROL_CACHE:-}
CONTROL_KEY=$(sha256sum "$CONTROL" | awk '{print $1}')
control_count() { # name command...
    local name=$1 cached
    shift
    cached="$CONTROL_CACHE/$CONTROL_KEY.$name"
    if [ -n "$CONTROL_CACHE" ] && [ -s "$cached" ]; then
        cat "$cached"
        return
    fi
    local count
    count=$("$@") || return 1
    if [ -n "$CONTROL_CACHE" ]; then
        # Atomic: concurrent gates may race to fill the same entry.
        mkdir -p "$CONTROL_CACHE"
        printf '%s\n' "$count" >"$cached.$$" && mv "$cached.$$" "$cached"
    fi
    printf '%s\n' "$count"
}

declare -A BASE CUR
run_pair() { # name workdir args...
    local name=$1 wd=$2
    shift 2
    BASE[$name]=$(control_count "$name" measure base "$CONTROL" "$name" "$wd" "$@")
    CUR[$name]=$(measure cand "$BALD" "$name" "$wd" "$@")
}

run_pair w1 "$BENCH/w1" "${W1_ARGS[@]}"
run_pair w5 "$BENCH" "@$T/w5.rsp"
run_pair w6 "$MOLD_BUILD" "@$BENCH/mold-link.rsp"
run_pair w8 "$MOLD_BUILD" "@$BENCH/mold-fs-link.rsp"
run_pair w10 "$BENCH" "@$W10_RSP"
run_pair musl "$BENCH" /usr/lib/x86_64-linux-musl/crt1.o \
    "$BENCH/musl/main.o" /usr/lib/x86_64-linux-musl/libc.a
BASE[w6null]=$(control_count w6null measure_null base "$CONTROL")
CUR[w6null]=$(measure_null cand "$BALD")

echo "perf-gate: same-run A/B, RAYON_NUM_THREADS=1, tolerance +1.50%"
echo "perf-gate: control   $(sha256sum "$CONTROL" | awk '{print $1}')  $CONTROL"
echo "perf-gate: candidate $(sha256sum "$BALD" | awk '{print $1}')  $BALD"

fail=0
printf "%-8s %14s %14s %9s\n" load control candidate delta
for name in w1 w5 w6 w8 w10 musl w6null; do
    base=${BASE[$name]}
    cur=${CUR[$name]}
    # Hundredths of a percent for display; exact cross-multiplication for the
    # verdict avoids integer truncation around the 1.50% boundary.
    raw_delta=$((cur - base))
    d=$(( raw_delta * 10000 / base ))
    sign=+; [ "$raw_delta" -lt 0 ] && sign=-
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
