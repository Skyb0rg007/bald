#!/bin/sh
# PGO training corpus: the six canonical benchmark workloads (cold, warm,
# cache-off), one giant-symbol DSO, plus the incremental ladder.
# BALD_LARGE_CPP_ROOT additionally trains the five large-C++ workloads listed below.
# $1 = instrumented bald (absolute path).
# BALD_CORPUS_SHARD=1..3 runs one third of the corpus, so the slow instrumented
# large links (Chrome arm64 50 s, Blender debug 32 s) train in parallel instead
# of one after another: shard 1 is the canonical workloads, the incremental
# ladder and the fast large links, 2 is Blender debug, 3 is Chrome arm64.
# Unset runs everything. Counters are additive, so the merged shards equal one
# sequential run's.
set -e
B=$1
SHARD=${BALD_CORPUS_SHARD:-}
LARGE_CPP_ROOT=${BALD_LARGE_CPP_ROOT:-}
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# Keep the linker in the foreground: a forked teardown child flushes its
# profile and cache after the caller returns and would race the next pass.
run_bald() {
    cache_set=${BALD_CACHE+x}
    cache_value=${BALD_CACHE-}
    for name in $(env | sed 's/=.*//' | LC_ALL=C sort); do
        case "$name" in
            BALD_*|WILD_*|RELD_*|RAYON_*|OMP_*|GOMP_*|MALLOC_*|MIMALLOC_*|JEMALLOC_*|KMP_*|MOLD_*|DYLD_*|Malloc*)
                unset "$name"
                ;;
        esac
    done
    unset CARGO_MAKEFLAGS GLIBC_TUNABLES LD_BIND_NOW LD_LIBRARY_PATH LD_PRELOAD \
        MAKEFLAGS MFLAGS NUM_JOBS RUST_BACKTRACE RUST_LIB_BACKTRACE RUST_MIN_STACK
    if [ "$cache_set" = x ]; then
        export BALD_CACHE=$cache_value
    fi
    # The committed profile was trained without relink slack; the
    # --incremental ladder below asks for it.
    export BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL=0 LANG=C LC_ALL=C TZ=UTC
    "$B" --no-fork "$@"
}
S=${BALD_SCRATCH:-$(mktemp -d)}
BENCH=${BALD_BENCH_ROOT:-/home/user/reference/bench}
W6_DIR=${BALD_W6_DIR:-$BENCH/llvm-driver}
W10_RSP=${BALD_W10_RSP:-$BENCH/rgd/link.rsp}
MUSL_ROOT=${BALD_MUSL_ROOT:-/usr/lib/x86_64-linux-musl}
T=$S/pgotrain
rm -rf $T && mkdir -p $T
# W5's response file is generated, not committed with the corpus.
[ -f "$S/w5.rsp" ] || (cd "$BENCH" && ls cpp-dbg/*.o > "$S/w5.rsp")

if [ -z "$SHARD" ] || [ "$SHARD" = 1 ]; then
# W1: many small objects
cd $BENCH/w1
run_bald -o $T/w1 s*.o main.o                 # cold (no cache yet)
run_bald -o $T/w1 s*.o main.o                 # warm (null-link path)
BALD_CACHE=0 run_bald -o $T/w1c s*.o main.o   # cache-off full link

# W5: C++ -g archive-ish load
cd $BENCH
run_bald @$S/w5.rsp -o $T/w5
run_bald @$S/w5.rsp -o $T/w5
BALD_CACHE=0 run_bald @$S/w5.rsp -o $T/w5c

# W6: the LLVM driver, linked against LLVM's static libraries (dynamic)
cd "$W6_DIR"
run_bald @$BENCH/llvm-link.rsp -o $T/w6
run_bald @$BENCH/llvm-link.rsp -o $T/w6
BALD_CACHE=0 run_bald @$BENCH/llvm-link.rsp -o $T/w6c

# W8: the same link with --gc-sections
run_bald @$BENCH/llvm-gc-link.rsp -o $T/w8
run_bald @$BENCH/llvm-gc-link.rsp -o $T/w8
BALD_CACHE=0 run_bald @$BENCH/llvm-gc-link.rsp -o $T/w8c

# W10: a real Rust debug link. One cold pass: two over-weighted Rust and
# regressed W6/W8 by 1-4%.
cd $BENCH
run_bald @"$W10_RSP" -o $T/w10

# musl static
if [ -f "$MUSL_ROOT/crt1.o" ] && [ -f "$MUSL_ROOT/libc.a" ]; then
    run_bald -o $T/musl $MUSL_ROOT/crt1.o $BENCH/musl/main.o $MUSL_ROOT/libc.a
    BALD_CACHE=0 run_bald -o $T/muslc $MUSL_ROOT/crt1.o $BENCH/musl/main.o $MUSL_ROOT/libc.a
else
    echo "pgo-corpus: skipping musl (set BALD_MUSL_ROOT to its crt/lib directory)" >&2
fi

# Giant symbol surface (low weight): the canonical workloads never reach the
# scale-specialized dynsym paths. Same fixture as difftest-scale.py.
mkdir -p "$T/scale"
uv run --managed-python --script "$SCRIPT_DIR/gen-scale-symbols.py" "$T/scale/scale.s" >/dev/null
cc -c -fPIC "$T/scale/scale.s" -o "$T/scale/scale.o"
BALD_CACHE=0 run_bald -shared --hash-style=gnu \
    -o "$T/scale/scale.so" "$T/scale/scale.o"

# Incremental ladder: prime / null / verified-null / patch-grow / patch-shrink
cd $T
cat > f.c <<'C'
int value(int x) { return x + 5; }
C
cat > main.c <<'C'
extern int value(int);
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(value(37)); }
C
CFLAGS="-ffreestanding -fno-pic -fno-asynchronous-unwind-tables -O1 -ffunction-sections"
cc -c $CFLAGS f.c -o f.o; cc -c $CFLAGS main.c -o main.o
run_bald --incremental -o inc f.o main.o        # prime
run_bald --incremental -o inc f.o main.o        # null
touch f.o
run_bald --incremental -o inc f.o main.o        # content-verified null
printf 'int value(int x) { volatile int a = x; a += 9; return a + x - 4; }\n' > f.c
cc -c $CFLAGS f.c -o f.o
run_bald --incremental -o inc f.o main.o        # patch-grow
printf 'int value(int x) { return x + 5; }\n' > f.c
cc -c $CFLAGS f.c -o f.o
run_bald --incremental -o inc f.o main.o        # patch-shrink
fi

# Capture the root before run_bald clears routing environment variables. Fresh and reused full
# links cover both output paths without weighting null/patch cache hits.
#
# The reused-output path is generic, and the two fast x86 links below cover
# it. A second pass over the slow instrumented links (Chrome arm64 50 s,
# Blender debug 32 s, Godot debug 14 s) only reached 14 and 13 functions the
# fast pair missed, at under 0.001% of their counts, so those run once.
if [ -n "$LARGE_CPP_ROOT" ]; then
    # Chrome arm64 release gives the AArch64 paths (veneer planning,
    # relocation scan and apply) counters: without it they were all cold,
    # and the profile ran that link 2% slower than a plain build.
    for workload in clang-release blender-release godot-debug blender-debug chrome-release-arm64; do
        test -f "$LARGE_CPP_ROOT/$workload/rsp"
        case $workload in
            blender-debug) mine=2 ;;
            chrome-release-arm64) mine=3 ;;
            *) mine=1 ;;
        esac
        if [ -n "$SHARD" ] && [ "$SHARD" != "$mine" ]; then
            continue
        fi
        cd "$LARGE_CPP_ROOT/$workload"
        echo "pgo-corpus: large-cpp/$workload"
        BALD_CACHE=0 run_bald @rsp -o "$T/large-cpp.out"
        case $workload in
            clang-release|blender-release)
                BALD_CACHE=0 run_bald @rsp -o "$T/large-cpp.out"
                ;;
        esac
        rm -f "$T/large-cpp.out"
    done
fi
