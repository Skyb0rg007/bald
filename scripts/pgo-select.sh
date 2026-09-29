#!/bin/sh
# Retrain the PGO profile as a measured choice rather than a single draw.
#
#   scripts/pgo-select.sh <control-binary> [candidates]
#
# Training is not reproducible, and its spread is larger than most rounds'
# real effect. Instrumentation counts every instruction a rayon worker
# retires, including the spin loops idle workers run while waiting for work,
# and those counts are scheduling artifact rather than work: two runs of the
# training corpus disagree by about 1.5% at the default worker count (6% at 8
# workers, 18% at 4, and 0.011% at one). LLVM turns small counter differences
# into different inlining and block-layout decisions, so the same source
# trained twice has produced binaries up to 2% apart on W10 — and every round
# that retrained was accepting one unlabelled sample from that distribution.
#
# Removing the noise directly does not work. Pinning training to a single
# worker makes the profile reproducible to 0.0015% and the resulting binary
# measurably worse (W10 +1.50%, over the gate's ceiling): the spinning goes,
# but so does the parallel execution the profile is supposed to describe.
# Merging three training passes barely helps either (W10 +0.65% against
# +0.73% for one pass), so this is not averageable noise.
#
# What is left is to draw more than once and keep the best, with the incumbent
# profile in the running. This script trains N candidates, builds each, gates
# each against the control, and keeps whichever wins — including the incumbent
# when nothing beats it, which is the outcome to expect when the committed
# profile came from a good draw. The scoring is the worst row each candidate
# produces, because the gate's ceiling is a per-row rule.
#
# Across same-toolchain source edits, unchanged functions keep the incumbent's
# counters when both their normalized Rust symbol and LLVM control-flow hash
# still match. Changed functions always use fresh counters. This prevents an
# unrelated edit from randomly re-laying out established hot loops while still
# making stale records structurally ineligible.
#
# The instruction gate runs small links on one thread, so it cannot see how a
# profile lays out a large link's parallel phases. On 2026-09-27 a profile
# that passed it made Chrome links 2-5% slower than no PGO, while a fresh
# profile trained on the large-C++ links recovered them and failed the gate by
# 0.6 points on its smallest row. With BALD_LARGE_CPP_ROOT set, training also
# links the large-C++ set, every other candidate is trained without retained
# counters (retention alone would carry old layouts forward indefinitely), and
# scripts/pgo_wall_score.py times the incumbent and every candidate on large
# links. A candidate is then eligible below the gate's 1.5% ceiling, or below
# 2.5% when it is at least 3% faster there; the fastest eligible candidate
# displaces a current incumbent only when at least 2% faster. Without the
# corpus, selection is by instruction count alone, as before.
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
        chrome-release-x86_64 chrome-debug-x86_64 tensorflow-release chrome-release-arm64; do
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

# Worst per-row delta, as a percentage, for the profile currently in place.
score() {
    REPORT=$(mktemp "$WORK/score.XXXXXX")
    ./scripts/build-pgo.sh --allow-stale-profile >/dev/null 2>&1
    ./scripts/perf-gate.sh "$CONTROL" >"$REPORT" 2>&1 || true
    if ! grep -Eq '^perf-gate: (OK|FAILED)$' "$REPORT"; then
        echo "pgo-select: performance gate did not complete" >&2
        cat "$REPORT" >&2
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
    ' "$REPORT"
}

# Candidates gate against one control: measure it once per selection.
export BALD_GATE_CONTROL_CACHE="$WORK/gate-control"
# A stale incumbent can never be kept, so its gate score is unused; it is
# built only as the wall-time baseline.
INCUMBENT_SCORE=""
if [ "$INCUMBENT_FRESH" = 1 ]; then
    printf 'incumbent  '
    INCUMBENT_SCORE=$(score)
    echo "worst row ${INCUMBENT_SCORE}%"
    cp target/release/bald "$WORK/incumbent.bald"
elif [ "$WALL" = 1 ]; then
    echo "incumbent  stale for this source; built as the wall baseline, not gated"
    ./scripts/build-pgo.sh --allow-stale-profile >/dev/null 2>&1
    cp target/release/bald "$WORK/incumbent.bald"
else
    echo "incumbent  stale for this source; not gated"
fi

# Best candidate outright: they are all equally fresh draws, so there is no
# reason to prefer the earlier one. The margin belongs on the decision to
# displace the incumbent, not on the choice among candidates — applying it to
# both kept a 0.65% draw over a 0.47% one on this script's second use.
BEST=""
BEST_PROFILE=""
BEST_KEY=""
BEST_TOOLCHAIN=""
# Training is three quarters of a selection and the candidates are independent
# draws, so train them together: one instrumented build, then every corpus run
# at once. Each run takes about 10% longer than it would alone, and the four
# raw profiles' total counts spread the same 30-40% as sequential runs do.
# Scoring below still installs and builds one candidate at a time.
BALD_PGO_BUILD_ONLY=1 ./scripts/pgo-train.sh "$CORPUS" >/dev/null 2>&1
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
i=1
while [ "$i" -le "$CANDIDATES" ]; do
    install_profile "$WORK/raw-$i.profdata" "$WORK/raw-$i.profdata.source-key" \
        "$WORK/raw-$i.profdata.toolchain-key"
    RETAIN=1
    [ "$WALL" = 1 ] && [ $((i % 2)) = 0 ] && RETAIN=0
    if [ "$RETAIN" = 1 ] && [ "$INCUMBENT_FRESH" != 1 ] \
        && [ "$INCUMBENT_TOOLCHAIN_FRESH" = 1 ]; then
        # A source edit changes Rust crate disambiguators even for functions
        # whose control flow is byte-for-byte unchanged. Throwing away their
        # counters made retraining randomly perturb established hot loops.
        # Keep an old record only when its normalized symbol and LLVM function
        # hash both match; changed functions retain this run's fresh counters.
        ./scripts/pgo_retain_unchanged.py \
            "$INCUMBENT" "$PGO_PROFILE" "$WORK/retained-$i.profdata"
        cp "$WORK/retained-$i.profdata" "$PGO_PROFILE"
        pgo_pack_profile
    fi
    cp "$PGO_PROFILE" "$WORK/candidate-$i.profdata"
    cp "$PGO_SOURCE_KEY_FILE" "$WORK/candidate-$i.source-key"
    cp "$PGO_TOOLCHAIN_KEY_FILE" "$WORK/candidate-$i.toolchain-key"
    printf 'candidate %s  ' "$i"
    THIS=$(score)
    echo "worst row ${THIS}%"
    cp target/release/bald "$WORK/candidate-$i.bald"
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

# Displace the incumbent only on a margin. An early use returned 1.29% against
# an incumbent 1.30%: switching profiles for a hundredth of a point is churn
# dressed as a decision, and well inside the spread between two draws. Crossing
# from any positive worst row to a non-positive one is the exception: preserving
# the no-regression boundary is a decision, even when the magnitude is tiny.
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
    BINARIES="$WORK/incumbent.bald"
    i=1
    while [ "$i" -le "$CANDIDATES" ]; do
        BINARIES="$BINARIES $WORK/candidate-$i.bald"
        i=$((i + 1))
    done
    # shellcheck disable=SC2086
    python3 scripts/pgo_wall_score.py "$BALD_LARGE_CPP_ROOT" "$PWD/target/pgo-wall" \
        $BINARIES >"$WORK/wall" 2>"$WORK/wall.log" \
        || { cat "$WORK/wall.log" >&2; exit 1; }
    WALL_CHOICE=""
    WALL_BEST=""
    i=1
    while read -r ratio; do
        gate=$(cat "$WORK/candidate-$i.gate")
        echo "candidate $i  large links ${ratio}x incumbent"
        if [ "$(awk -v g="$gate" -v r="$ratio" \
            'BEGIN { print (g <= 1.5 || (g <= 2.5 && r <= 0.97)) ? "yes" : "no" }')" = yes ] \
            && { [ -z "$WALL_BEST" ] \
                || [ "$(awk -v a="$ratio" -v b="$WALL_BEST" 'BEGIN { print (a < b) ? "yes" : "no" }')" = yes ]; }; then
            WALL_CHOICE=$i
            WALL_BEST=$ratio
        fi
        i=$((i + 1))
    done <"$WORK/wall"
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
    fi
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
