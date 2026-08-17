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
set -e
cd "$(dirname "$0")/.."

CONTROL=${1:?usage: pgo-select.sh <control-binary> [candidates]}
CANDIDATES=${2:-3}
CORPUS='scripts/pgo-corpus.sh "$PWD/target-pgo/release/bald"'
WORK=$(mktemp -d)
INCUMBENT="$WORK/incumbent.profdata"
cp pgo/bald.profdata "$INCUMBENT"

# Worst per-row delta, as a percentage, for the profile currently in place.
score() {
    ./scripts/build-pgo.sh >/dev/null 2>&1
    ./scripts/perf-gate.sh "$CONTROL" 2>&1 | awk '
        /^[a-z0-9]+ +[0-9]+ +[0-9]+ +[-+]/ {
            delta = $4
            gsub(/[+%]/, "", delta)
            if (delta + 0 > worst + 0) worst = delta
        }
        END { print worst + 0 }
    '
}

printf 'incumbent  '
INCUMBENT_SCORE=$(score)
echo "worst row ${INCUMBENT_SCORE}%"

# Best candidate outright: they are all equally fresh draws, so there is no
# reason to prefer the earlier one. The margin belongs on the decision to
# displace the incumbent, not on the choice among candidates — applying it to
# both kept a 0.65% draw over a 0.47% one on this script's second use.
BEST=""
BEST_PROFILE=""
i=1
while [ "$i" -le "$CANDIDATES" ]; do
    cp "$INCUMBENT" pgo/bald.profdata
    ./scripts/pgo-train.sh "$CORPUS" >/dev/null 2>&1
    cp pgo/bald.profdata "$WORK/candidate-$i.profdata"
    printf 'candidate %s  ' "$i"
    THIS=$(score)
    echo "worst row ${THIS}%"
    if [ -z "$BEST" ] \
        || [ "$(awk -v a="$THIS" -v b="$BEST" 'BEGIN { print (a < b) ? "yes" : "no" }')" = yes ]; then
        BEST=$THIS
        BEST_PROFILE="$WORK/candidate-$i.profdata"
    fi
    i=$((i + 1))
done

# Displace the incumbent only on a margin. An early use returned 1.29% against
# an incumbent 1.30%: switching profiles for a hundredth of a point is churn
# dressed as a decision, and well inside the spread between two draws.
if [ "$(awk -v a="$BEST" -v b="$INCUMBENT_SCORE" 'BEGIN { print (b - a >= 0.25) ? "yes" : "no" }')" != yes ]; then
    BEST=$INCUMBENT_SCORE
    BEST_PROFILE=$INCUMBENT
fi

cp "$BEST_PROFILE" pgo/bald.profdata
./scripts/build-pgo.sh >/dev/null 2>&1
case "$BEST_PROFILE" in
    "$INCUMBENT") echo "kept the incumbent profile (worst row ${BEST}%)" ;;
    *) echo "adopted $(basename "$BEST_PROFILE") (worst row ${BEST}%)" ;;
esac
echo "profile $(sha256sum pgo/bald.profdata | cut -d' ' -f1)"
echo "binary  $(sha256sum target/release/bald | cut -d' ' -f1)"
rm -rf "$WORK"
