#!/usr/bin/env bash
# Synthetic linking benchmark: generate N objects with cross-file calls and
# data references, then time bald against every other linker present.
set -euo pipefail

N="${1:-200}"
RUNS="${2:-5}"
DIR="$(mktemp -d)"
trap 'rm -rf "$DIR"' EXIT
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "generating $N objects in $DIR ..."
for ((i = 0; i < N; i++)); do
    next=$((i + 1))
    if ((next < N)); then
        decl="extern int step$next(int);"
        body="return step$next(x + val$i);"
    else
        decl=""
        body="return x + val$i;"
    fi
    cat > "$DIR/s$i.c" <<EOF
$decl
int val$i = 1;
static int helper$i(int x) { return x * 2; }
int step$i(int x) { $body }
const char pad$i[512] = "x";
EOF
done
cat > "$DIR/main.c" <<'EOF'
extern int step0(int);
void exit(int c){__asm__ volatile("syscall"::"a"(60),"D"(c));__builtin_unreachable();}
void _start(void){exit(step0(0) & 0xff);}
EOF

ls "$DIR"/*.c | xargs -P "$(nproc)" -I{} cc -c -ffreestanding -fno-pic \
    -fno-asynchronous-unwind-tables -o {}.o {}

"$ROOT/scripts/build-release.sh" >/dev/null 2>&1
EXPECTED=$((N & 255))

controlled() {
    local prefix name
    for prefix in BALD_ WILD_ RELD_ RAYON_ OMP_ GOMP_ MALLOC_ MIMALLOC_ JEMALLOC_ \
        KMP_ MOLD_ DYLD_ Malloc; do
        while IFS= read -r name; do
            unset "$name"
        done < <(compgen -A variable "$prefix")
    done
    unset CARGO_MAKEFLAGS GLIBC_TUNABLES LD_BIND_NOW LD_LIBRARY_PATH LD_PRELOAD \
        MAKEFLAGS MFLAGS NUM_JOBS RUST_BACKTRACE RUST_LIB_BACKTRACE RUST_MIN_STACK
    # No relink slack unless a command asks: rivals' links have none.
    export BALD_CACHE=0 BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL=0 LANG=C LC_ALL=C TZ=UTC
    "$@"
}

verify_output() {
    local name="$1" output="$2" rc=0
    controlled "./$output" >/dev/null 2>&1 || rc=$?
    if [ "$rc" -ne "$EXPECTED" ]; then
        echo "$name: output returned $rc, expected $EXPECTED" >&2
        return 1
    fi
}

bench() {
    local name="$1" output="$2"; shift 2
    # The helper starts its clock at a ready/go boundary immediately before
    # exec, so shell/environment setup is not charged to sub-10ms links.
    rm -rf "$output" "$output.bald-cache" "$output.bald-cache.d"
    controlled uv run --managed-python --script "$ROOT/scripts/bench_exec.py" -- "$@" >/dev/null \
        || { echo "$name: failed"; return 1; }
    verify_output "$name warm-up" "$output"
    local best=999999999999 measurement us rc
    for ((r = 0; r < RUNS; r++)); do
        rm -rf "$output" "$output.bald-cache" "$output.bald-cache.d"
        measurement=$(controlled uv run --managed-python --script "$ROOT/scripts/bench_exec.py" -- "$@") \
            || { echo "$name: failed"; return 1; }
        us=$(uv run --managed-python --no-project python -c 'import json,sys; print(json.loads(sys.argv[1])["wall_us"])' \
            "$measurement")
        verify_output "$name sample $r" "$output"
        ((us < best)) && best=$us
    done
    printf '%-10s best of %d: %5d.%03d ms  (verified exit %d)\n' \
        "$name" "$RUNS" $((best / 1000)) $((best % 1000)) "$EXPECTED"
}

cd "$DIR"
bench bald out.bald "$ROOT/target/release/bald" -o out.bald ./*.o
WILD=${WILD:-/home/user/reference/wild/target/release/wild}
if [ -x "$WILD" ]; then
    bench wild out.wild "$WILD" -o out.wild -e _start ./*.o
fi
MOLD=${MOLD:-/home/user/reference/mold/target/release/mold}
if [ -x "$MOLD" ]; then
    bench mold out.mold "$MOLD" -o out.mold -e _start ./*.o
fi

for ld in ld ld.gold; do
    if command -v "$ld" >/dev/null; then
        bench "$ld" "out.$ld" "$ld" -o "out.$ld" -e _start ./*.o
    fi
done
# ld.lld is the pinned toolchain's (scripts/reference_lld.py) unless LLD names one.
LLD=${LLD:-$(uv run --managed-python --script "$ROOT/scripts/reference_lld.py" ld.lld)}
echo "ld.lld: $("$LLD" --version | head -1)"
bench ld.lld out.ld.lld "$LLD" -o out.ld.lld -e _start ./*.o
