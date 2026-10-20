#!/bin/bash
# Soak the test suites in a loop, archiving the FULL output of any failing
# run — a one-off flake whose output scrolls away is undebuggable; this
# makes the next one durable evidence. Optionally restrict cores (SOAK_CPUS)
# or add background link load (SOAK_LOAD=1) to vary interleavings.
#
# Usage: scripts/soak.sh [iterations]   (default 20)
set -u
cd "$(dirname "$0")/.."
N=${1:-20}
ART=${SOAK_DIR:-target/soak}
mkdir -p "$ART"

RUNNER=(cargo test --release --no-fail-fast)
if [ -n "${SOAK_CPUS:-}" ]; then
    RUNNER=(taskset -c "$SOAK_CPUS" "${RUNNER[@]}")
fi

loadpid=""
W8_RSP=/home/user/reference/bench/llvm-gc-link.rsp
if [ -n "${SOAK_LOAD:-}" ] && [ -f "$W8_RSP" ]; then
    (cd /home/user/reference/bench/llvm-driver 2>/dev/null && \
     while true; do ./target-does-not-matter 2>/dev/null; \
       "$OLDPWD/target/release/bald" "@$W8_RSP" \
         -o "$ART/load.out" 2>/dev/null || sleep 1; done) &
    loadpid=$!
fi

fails=0
for i in $(seq 1 "$N"); do
    log="$ART/run-$i.log"
    if "${RUNNER[@]}" >"$log" 2>&1; then
        tally=$(grep -E "test result" "$log" | awk '{s+=$4; f+=$6} END {print s" passed, "f" failed"}')
        echo "[$i/$N] ok ($tally)"
        rm -f "$log"
    else
        fails=$((fails + 1))
        keep="$ART/FAILURE-$(date +%s)-run$i.log"
        mv "$log" "$keep"
        echo "[$i/$N] FAILED — full output kept at $keep"
        grep -E "^test .* FAILED|panicked at|test result: FAILED" "$keep" | head -10
    fi
done

[ -n "$loadpid" ] && kill "$loadpid" 2>/dev/null
echo "soak done: $((N - fails))/$N clean"
exit $((fails > 0))
