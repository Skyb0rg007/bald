#!/bin/sh
# Retrain the PGO profile as a measured choice rather than a single draw.
#
#   scripts/pgo-select.sh <control-binary> [candidates]
#
# Training is not reproducible: instrumentation counts rayon workers' idle
# spinning, so two runs differ by ~1.5% in counts and the same source has
# produced binaries up to 2% apart on W10. Single-worker training is
# reproducible but slower (W10 +1.50%), and merging passes barely helps. So
# this trains N candidates, gates each against the control, and keeps the one
# with the best worst row, the incumbent included.
#
# Unchanged functions (same normalized Rust symbol and LLVM CFG hash) keep the
# incumbent's counters, so unrelated edits do not re-lay out hot loops.
#
# The instruction gate cannot see large parallel links (a gate-passing profile
# once made Chrome links 2-5% slower than no PGO). With BALD_LARGE_CPP_ROOT,
# training also links the large-C++ set, every other candidate is trained
# without retained counters, and scripts/pgo_wall_score.py times candidates
# on large links. A candidate is then eligible below the gate's 1.5% ceiling,
# or below 2.5% when at least 3% faster there; it displaces a current
# incumbent only when at least 2% faster.
set -e
cd "$(dirname "$0")/.."

. "$PWD/scripts/pgo-profile-paths.sh"
if [ "$PGO_HOST" != x86_64-unknown-linux-gnu ]; then
    echo "pgo-select: the maintained acceptance gate is x86-64 Linux only" >&2
    echo "  host: ${PGO_HOST:-<unknown>}" >&2
    echo "use scripts/pgo-train.sh with a host-native corpus and comparison" >&2
    exit 2
fi

CONTROL=${1:?usage: pgo-select.sh <control-binary> [candidates]}
CANDIDATES=${2:-3}
case $CANDIDATES in
    ''|*[!0-9]*|0) echo "pgo-select: candidates must be a positive integer" >&2; exit 2 ;;
esac
CORPUS='scripts/pgo-corpus.sh "$PWD/target-pgo/release/bald"'
WALL=0
if [ -n "${BALD_LARGE_CPP_ROOT:-}" ]; then
    WALL=1
    for workload in clang-release blender-release godot-debug blender-debug \
        chrome-release-x86_64 tensorflow-release chrome-release-arm64; do
        if [ ! -f "$BALD_LARGE_CPP_ROOT/$workload/rsp" ]; then
            echo "pgo-select: BALD_LARGE_CPP_ROOT lacks $workload/rsp" >&2
            exit 2
        fi
    done
fi
WORK=$(mktemp -d)
INCUMBENT="$WORK/incumbent.profdata"
INCUMBENT_KEY="$WORK/incumbent.source-key"
INCUMBENT_TOOLCHAIN="$WORK/incumbent.toolchain-key"
pgo_unpack_profile
cp "$PGO_PROFILE" "$INCUMBENT"
cp "$PGO_SOURCE_KEY_FILE" "$INCUMBENT_KEY"
cp "$PGO_TOOLCHAIN_KEY_FILE" "$INCUMBENT_TOOLCHAIN"
CURRENT_SOURCE_KEY=$(./scripts/pgo-source-key.py)
CURRENT_TOOLCHAIN_KEY=$(./scripts/pgo-source-key.py --toolchain)
INCUMBENT_FRESH=0
[ "$(cat "$INCUMBENT_KEY")" = "$CURRENT_SOURCE_KEY" ] && INCUMBENT_FRESH=1
INCUMBENT_TOOLCHAIN_FRESH=0
[ "$(cat "$INCUMBENT_TOOLCHAIN")" != "$CURRENT_TOOLCHAIN_KEY" ] \
    || INCUMBENT_TOOLCHAIN_FRESH=1

install_profile() {
    cp "$1" "$PGO_PROFILE"
    pgo_pack_profile
    cp "$2" "$PGO_SOURCE_KEY_FILE"
    cp "$3" "$PGO_TOOLCHAIN_KEY_FILE"
}

SUCCESS=0
cleanup() {
    if [ "$SUCCESS" != 1 ]; then
        install_profile "$INCUMBENT" "$INCUMBENT_KEY" "$INCUMBENT_TOOLCHAIN"
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# Worst per-row delta, as a percentage, in a perf-gate report.
worst_row() {
    if ! grep -Eq '^perf-gate: (OK|FAILED)$' "$1"; then
        echo "pgo-select: performance gate did not complete" >&2
        cat "$1" >&2
        return 1
    fi
    awk '
        /^[a-z0-9]+ +[0-9]+ +[0-9]+ +[-+]/ {
            rows++
            delta = ($3 - $2) * 100 / $2
            if (rows == 1 || delta > worst) worst = delta
        }
        END {
            if (rows != 7) {
                print "pgo-select: expected 7 performance rows, got " rows > "/dev/stderr"
                exit 1
            }
            printf "%.6f\n", worst
        }
    ' "$1"
}

# Build a profile in its own target directory, keep the binary as
# $WORK/<name>.bald, and (when $3 is 1) gate it against the control. Builds
# and callgrind gates are deterministic and independent, so these run
# concurrently; only wall-time scoring needs a quiet machine.
build_and_gate() { # name profile gate
    ./scripts/build-pgo.sh --profile "$2" --target-dir "$WORK/target-$1" \
        >/dev/null 2>&1 || return 1
    cp "$WORK/target-$1/release/bald" "$WORK/$1.bald"
    rm -rf "$WORK/target-$1"
    [ "$3" = 1 ] || return 0
    BALD_GATE_CANDIDATE="$WORK/$1.bald" ./scripts/perf-gate.sh "$CONTROL" \
        >"$WORK/$1.report" 2>&1 || true
}

# Candidates gate against one control: measure it once per selection.
export BALD_GATE_CONTROL_CACHE="$WORK/gate-control"

# Best candidate outright; the margin applies only to displacing the incumbent.
BEST=""
BEST_PROFILE=""
BEST_KEY=""
BEST_TOOLCHAIN=""
REJECTED=0
# Candidates train concurrently from one instrumented build (their counts
# spread as much as sequential runs do). A stale incumbent is built only as
# the wall-time baseline.
T_START=$(date +%s)
phase() { echo "pgo-select: $1 after $(( $(date +%s) - T_START ))s" >&2; }
# With the large-C++ corpus the slowest instrumented links train in parallel
# shards (scripts/pgo-corpus.sh): the critical path drops from the whole
# corpus to Chrome arm64 alone.
[ "$WALL" = 1 ] && export BALD_PGO_SHARDS=3
BALD_PGO_BUILD_ONLY=1 ./scripts/pgo-train.sh "$CORPUS" >/dev/null 2>&1
INCUMBENT_PID=""
if [ "$INCUMBENT_FRESH" = 1 ] || [ "$WALL" = 1 ]; then
    build_and_gate incumbent "$INCUMBENT" "$INCUMBENT_FRESH" &
    INCUMBENT_PID=$!
fi
TRAIN_PIDS=""
i=1
while [ "$i" -le "$CANDIDATES" ]; do
    BALD_PGO_PREBUILT=1 BALD_PGO_OUT="$WORK/raw-$i.profdata" \
        ./scripts/pgo-train.sh "$CORPUS" >/dev/null 2>&1 &
    TRAIN_PIDS="$TRAIN_PIDS $!"
    i=$((i + 1))
done
for pid in $TRAIN_PIDS; do
    wait "$pid" || { echo "pgo-select: a training run failed" >&2; exit 1; }
done
phase "training finished"
if [ -n "$INCUMBENT_PID" ]; then
    wait "$INCUMBENT_PID" || { echo "pgo-select: building the incumbent failed" >&2; exit 1; }
fi
INCUMBENT_SCORE=""
if [ "$INCUMBENT_FRESH" = 1 ]; then
    printf 'incumbent  '
    INCUMBENT_SCORE=$(worst_row "$WORK/incumbent.report")
    echo "worst row ${INCUMBENT_SCORE}%"
elif [ "$WALL" = 1 ]; then
    echo "incumbent  stale for this source; built as the wall baseline, not gated"
else
    echo "incumbent  stale for this source; not gated"
fi
i=1
while [ "$i" -le "$CANDIDATES" ]; do
    RETAIN=1
    [ "$WALL" = 1 ] && [ $((i % 2)) = 0 ] && RETAIN=0
    if [ "$RETAIN" = 1 ] && [ "$INCUMBENT_FRESH" != 1 ] \
        && [ "$INCUMBENT_TOOLCHAIN_FRESH" = 1 ]; then
        # A source edit changes Rust crate disambiguators even for unchanged
        # functions; keep a record whose normalized symbol and hash match.
        ./scripts/pgo_retain_unchanged.py \
            "$INCUMBENT" "$WORK/raw-$i.profdata" "$WORK/candidate-$i.profdata"
    else
        cp "$WORK/raw-$i.profdata" "$WORK/candidate-$i.profdata"
    fi
    cp "$WORK/raw-$i.profdata.source-key" "$WORK/candidate-$i.source-key"
    cp "$WORK/raw-$i.profdata.toolchain-key" "$WORK/candidate-$i.toolchain-key"
    i=$((i + 1))
done
SCORE_PIDS=""
i=1
while [ "$i" -le "$CANDIDATES" ]; do
    build_and_gate "candidate-$i" "$WORK/candidate-$i.profdata" 1 &
    SCORE_PIDS="$SCORE_PIDS $!"
    i=$((i + 1))
done
for pid in $SCORE_PIDS; do
    wait "$pid" || { echo "pgo-select: building a candidate failed" >&2; exit 1; }
done
phase "builds and gates finished"
i=1
while [ "$i" -le "$CANDIDATES" ]; do
    printf 'candidate %s  ' "$i"
    THIS=$(worst_row "$WORK/candidate-$i.report")
    echo "worst row ${THIS}%"
    echo "$THIS" >"$WORK/candidate-$i.gate"
    if [ -z "$BEST" ] \
        || [ "$(awk -v a="$THIS" -v b="$BEST" 'BEGIN { print (a < b) ? "yes" : "no" }')" = yes ]; then
        BEST=$THIS
        BEST_PROFILE="$WORK/candidate-$i.profdata"
        BEST_KEY="$WORK/candidate-$i.source-key"
        BEST_TOOLCHAIN="$WORK/candidate-$i.toolchain-key"
    fi
    i=$((i + 1))
done

# Displace the incumbent only on a margin (well inside draw-to-draw spread
# otherwise), except when it crosses from a positive worst row to a
# non-positive one.
if [ "$INCUMBENT_FRESH" = 1 ] \
    && [ "$(awk -v a="$BEST" -v b="$INCUMBENT_SCORE" \
        'BEGIN { print (a <= 0 && b > 0) ? "yes" : "no" }')" != yes ] \
    && [ "$(awk -v a="$BEST" -v b="$INCUMBENT_SCORE" 'BEGIN { print (b - a >= 0.25) ? "yes" : "no" }')" != yes ]; then
    BEST=$INCUMBENT_SCORE
    BEST_PROFILE=$INCUMBENT
    BEST_KEY=$INCUMBENT_KEY
    BEST_TOOLCHAIN=$INCUMBENT_TOOLCHAIN
fi

if [ "$WALL" = 1 ]; then
    # A candidate whose worst gate row is over 2.5% can never be chosen, so it
    # is not worth a quarter of the timing run.
    BINARIES="$WORK/incumbent.bald"
    ELIGIBLE=""
    i=1
    while [ "$i" -le "$CANDIDATES" ]; do
        if [ "$(awk -v g="$(cat "$WORK/candidate-$i.gate")" 'BEGIN { print (g <= 2.5) ? "yes" : "no" }')" = yes ]; then
            BINARIES="$BINARIES $WORK/candidate-$i.bald"
            ELIGIBLE="$ELIGIBLE $i"
        else
            echo "candidate $i  skipped: gate row over 2.5%"
        fi
        i=$((i + 1))
    done
    WALL_CHOICE=""
    WALL_BEST=""
    if [ -n "$ELIGIBLE" ]; then
        # shellcheck disable=SC2086
        uv run --managed-python --script scripts/pgo_wall_score.py "$BALD_LARGE_CPP_ROOT" "$PWD/target/pgo-wall" \
            $BINARIES >"$WORK/wall" 2>"$WORK/wall.log" \
            || { cat "$WORK/wall.log" >&2; exit 1; }
        for i in $ELIGIBLE; do
            read -r ratio
            gate=$(cat "$WORK/candidate-$i.gate")
            echo "candidate $i  large links ${ratio}x incumbent"
            if [ "$(awk -v g="$gate" -v r="$ratio" \
                'BEGIN { print (g <= 1.5 || (g <= 2.5 && r <= 0.97)) ? "yes" : "no" }')" = yes ] \
                && { [ -z "$WALL_BEST" ] \
                    || [ "$(awk -v a="$ratio" -v b="$WALL_BEST" 'BEGIN { print (a < b) ? "yes" : "no" }')" = yes ]; }; then
                WALL_CHOICE=$i
                WALL_BEST=$ratio
            fi
        done <"$WORK/wall"
    fi
    phase "wall-time scoring finished"
    if [ -n "$WALL_CHOICE" ] && { [ "$INCUMBENT_FRESH" != 1 ] \
        || [ "$(awk -v r="$WALL_BEST" 'BEGIN { print (r <= 0.98) ? "yes" : "no" }')" = yes ]; }; then
        BEST=$(cat "$WORK/candidate-$WALL_CHOICE.gate")
        BEST_PROFILE="$WORK/candidate-$WALL_CHOICE.profdata"
        BEST_KEY="$WORK/candidate-$WALL_CHOICE.source-key"
        BEST_TOOLCHAIN="$WORK/candidate-$WALL_CHOICE.toolchain-key"
    elif [ "$INCUMBENT_FRESH" = 1 ]; then
        BEST=$INCUMBENT_SCORE
        BEST_PROFILE=$INCUMBENT
        BEST_KEY=$INCUMBENT_KEY
        BEST_TOOLCHAIN=$INCUMBENT_TOOLCHAIN
    else
        # A stale incumbent cannot be kept, and no candidate was eligible.
        REJECTED=1
    fi
fi

# Never install counters that fail the gate: a candidate is accepted only if
# its worst row is within the gate's 1.5% ceiling, or it was chosen above on
# wall time. Rolling back leaves the committed profile in place; it is stale
# for this source, so the next build refuses it until a selection passes.
if [ "$BEST_PROFILE" != "$INCUMBENT" ] && [ "$WALL" != 1 ] \
    && [ "$(awk -v g="$BEST" 'BEGIN { print (g <= 1.5) ? "yes" : "no" }')" != yes ]; then
    REJECTED=1
fi
if [ "$REJECTED" = 1 ]; then
    echo "pgo-select: no candidate passed the gate (best worst row ${BEST}%, ceiling 1.5%);" >&2
    echo "pgo-select: the committed profile is unchanged and stale for this source" >&2
    exit 1
fi

install_profile "$BEST_PROFILE" "$BEST_KEY" "$BEST_TOOLCHAIN"
./scripts/build-pgo.sh >/dev/null 2>&1
case "$BEST_PROFILE" in
    "$INCUMBENT") echo "kept the incumbent profile (worst row ${BEST}%)" ;;
    *) echo "adopted $(basename "$BEST_PROFILE") (worst row ${BEST}%)" ;;
esac
echo "profile $(sha256sum "$PGO_PROFILE" | cut -d' ' -f1)"
echo "source  $(cat "$PGO_SOURCE_KEY_FILE")"
echo "binary  $(sha256sum target/release/bald | cut -d' ' -f1)"
SUCCESS=1
trap - HUP INT TERM
