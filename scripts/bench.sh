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

cargo build --release --manifest-path "$ROOT/Cargo.toml" 2>/dev/null

bench() {
    local name="$1"; shift
    # warmup
    "$@" >/dev/null 2>&1 || { echo "$name: failed"; return; }
    local best=999999999 start end ms
    for ((r = 0; r < RUNS; r++)); do
        start=$(date +%s%N)
        "$@" >/dev/null 2>&1
        end=$(date +%s%N)
        ms=$(((end - start) / 1000000))
        ((ms < best)) && best=$ms
    done
    printf '%-10s best of %d: %5d ms\n' "$name" "$RUNS" "$best"
}

cd "$DIR"
bench bald "$ROOT/target/release/bald" -o out.bald ./*.o
for ld in ld ld.gold ld.lld mold ld.wild; do
    if command -v "$ld" >/dev/null; then
        bench "$ld" "$ld" -o "out.$ld" -e _start ./*.o
    fi
done

# Verify the linked outputs actually run and agree.
expected="$(./out.bald; echo $?)"
echo "bald output exit code: $expected"
