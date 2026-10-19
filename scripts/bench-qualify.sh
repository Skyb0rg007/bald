#!/bin/bash
# A qualification run on one host: the Mold README suite, then the canonical
# scorecard. A routine run is one session per host; a run whose results are
# published adds a second suite session on the reference host (SESSIONS=2;
# see BENCHMARKS.md). Each step waits until no cargo or rustc has run for a
# minute, and a suite whose workloads were discarded for compiler
# interference is resumed, up to eight attempts.
#
#   scripts/bench-qualify.sh OUT_DIR BALD MOLD INPUTS REFERENCE [suite options...]
#
# SESSIONS (default 1) sets the suite session count, SCORECARD=0 skips the
# scorecard. Both runners use managed Python. Suite options
# pass through, e.g. on the i9: --settle 1.5 --runtime-library-dir DIR
# --exclude-workload tensorflow-debug.
set -u
if [ $# -lt 5 ]; then
    sed -n 2,14p "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
fi
OUT=$1 BALD=$2 MOLD=$3 INPUTS=$4 REFERENCE=$5
shift 5
cd "$(dirname "$0")/.."
# The scorecard builds Bald and its rivals; on devbox a non-login PATH finds a
# broken system rustc first, which used to surface only as a failed setup.
if [ "${SCORECARD:-1}" = 1 ] && ! rustc --version >/dev/null 2>&1; then
    echo "bench-qualify: rustc on PATH ($(command -v rustc)) does not run;" \
        "put a working toolchain first (e.g. ~/.cargo/bin)" >&2
    exit 1
fi
quiet() {
    local n=0
    while [ $n -lt 12 ]; do
        if pgrep -x cargo >/dev/null || pgrep -x rustc >/dev/null; then n=0; else n=$((n + 1)); fi
        sleep 5
    done
}
for session in $(seq 1 "${SESSIONS:-1}"); do
    dir=$OUT/session$session
    mkdir -p "$dir/out"
    json=$dir/suite.json
    for attempt in 1 2 3 4 5 6 7 8; do
        quiet
        resume=()
        [ -f "$json" ] && resume=(--resume)
        echo "=== session $session suite attempt $attempt $(date)"
        uv run --script scripts/bench-large-cpp.py --inputs "$INPUTS" --bald "$BALD" \
            --rival mold="$MOLD" --reference "$REFERENCE" --output-root "$dir/out" \
            --json "$json" "$@" "${resume[@]}"
        uv run --managed-python --no-project python -c "import json, sys; d = json.load(open(sys.argv[1])); \
sys.exit(0 if d.get('complete') and not d.get('failures') else 1)" "$json" && break
    done
    rm -rf "$dir/out"
done
if [ "${SCORECARD:-1}" = 1 ]; then
    quiet
    echo "=== scorecard $(date)"
    uv run --managed-python --script scripts/bench-scorecard.py > "$OUT/scorecard.log" 2>&1
    status=$?
    echo "scorecard exit $status"
    [ $status = 0 ] && cp /tmp/bald-scorecard.json "$OUT/scorecard.json"
fi
echo "=== done $(date)"
