#!/usr/bin/env bash
# One entry point for the validation set.
#
# Default: the full cargo test suite with a SKIP CENSUS — test bodies that
# bail early ("skipping: ...") are invisible in normal runs because passing
# tests suppress their output, so a green suite can overstate what actually
# ran (in a container without osxcross/mingw, every Mach-O and PE test
# skip-passes). The census counts and lists them so a skip is a visible,
# deliberate state instead of a silent pass.
#
# --full additionally runs the differential sweep (bald vs GNU ld on
# randomized program shapes), the incremental soak, and the self-host build
# (bald links bald, byte-identical to the reference link).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

FULL=0
[ "${1:-}" = "--full" ] && FULL=1
# Per-fuzzer budget in the --full sweep. Short by default so the gate stays
# runnable; raise it for a real soak (FUZZ_SECS=300 scripts/test-all.sh --full).
FUZZ_SECS=${FUZZ_SECS:-20}

LOG=$(mktemp)
trap 'rm -f "$LOG"' EXIT

echo "== test suite =="
# NO `|| true` here. With `set -o pipefail` the pipeline reports cargo's
# failure even when grep matched, so `|| true` ran `true` — and PIPESTATUS is
# rebuilt by every foreground pipeline, so it became (0). suite_rc read 0 and
# a FAILING suite printed "ALL GREEN". The script sets -u and -o pipefail but
# not -e, so a non-zero pipeline here does not exit early on its own; the
# `|| true` was never needed for that, only for suppressing an exit code
# nothing was reading.
cargo test --release -- --nocapture 2>&1 | tee "$LOG" \
    | grep -E "^(test result|running [0-9]+ tests|error)"
suite_rc=${PIPESTATUS[0]}

echo
echo "== skip census =="
skips=$(grep -c "skipping:" "$LOG" || true)
echo "test bodies that skip-passed: $skips"
grep "skipping:" "$LOG" | sed 's/.*skipping/skipping/' | sort | uniq -c | sort -rn | sed 's/^/  /'

if [ "$suite_rc" -ne 0 ]; then
    echo
    echo "SUITE FAILED (exit $suite_rc)"
    grep -E "^test .* FAILED|panicked at" "$LOG" | head -20
    exit "$suite_rc"
fi

if [ "$FULL" = 1 ]; then
    echo
    echo "== differential sweep (50 iterations vs GNU ld) =="
    python3 scripts/difftest.py 50 || exit 1
    echo
    echo "== differential sweep (PE, 30 iterations vs lld-link) =="
    python3 scripts/difftest-pe.py 30 || exit 1
    echo
    echo "== differential sweep (Mach-O, 30 iterations vs ld64.lld) =="
    python3 scripts/difftest-macho.py 30 || exit 1
    echo
    # ICF has no reference linker to compare against — ld64 folds a different
    # set — so the oracle is the program itself: same sources, linked with and
    # without --icf=all, run both, compare. It also reports how many programs
    # actually folded, because one that folded nothing proves nothing.
    echo "== differential sweep (Mach-O ICF, 30 iterations, run with/without folding) =="
    python3 scripts/difftest-macho-icf.py 30 || exit 1
    echo
    # The fuzzers used to be manual, which is how the COFF reader reached
    # round 161 with no fuzzer at all and six reachable panics in it. A short
    # budget each is enough to catch a regression on the way in; the long
    # soak-style runs stay manual. FUZZ_SECS raises the budget.
    echo "== fuzz sweep (${FUZZ_SECS}s per fuzzer) =="
    fuzz_fail=0
    for f in fuzz.py fuzz-semantic.py fuzz-archive.py fuzz-dso.py fuzz-text.py \
             fuzz-macho.py fuzz-macho-semantic.py fuzz-coff.py; do
        printf '  %-24s ' "$f"
        out=$(python3 "scripts/$f" "$FUZZ_SECS" 2>&1) || fuzz_fail=1
        echo "$out" | tail -1
        echo "$out" | grep -E "^(skipping|\[)" | head -3 | sed 's/^/      /'
    done
    [ "$fuzz_fail" = 0 ] || { echo "FUZZ SWEEP FAILED"; exit 1; }
    echo
    echo "== incremental soak =="
    python3 scripts/soak-incremental.py || exit 1
    echo
    echo "== self-host =="
    ./scripts/selfhost.sh || exit 1
    echo
    echo "== execute-what-you-link corpus =="
    ./scripts/corpus-check.sh || exit 1
    echo
    echo "== instruction-count gate =="
    # Instruction counts are meaningful only as a same-run comparison against
    # a pre-change control binary. Without one, perf-gate emits a loud skip;
    # do not resurrect the old machine-specific absolute ledger. The suite
    # above clobbers target/release/bald with a plain build, so restore PGO only
    # when there is actually a control to compare it with.
    if [ -n "${BALD_BASELINE:-}" ]; then
        ./scripts/build-pgo.sh >/dev/null 2>&1
        ./scripts/perf-gate.sh "$BALD_BASELINE" || exit 1
    else
        ./scripts/perf-gate.sh || exit 1
    fi
fi

echo
echo "ALL GREEN (skips above are visible, not hidden)"
