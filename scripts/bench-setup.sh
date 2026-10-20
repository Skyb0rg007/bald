#!/bin/bash
# Regenerate the full benchmark environment on a fresh container. The
# perf work's fixtures previously lived partly in /tmp (which dies with
# the container) and partly in ad hoc home directories; this script makes
# every workload and byte-identity reference reproducible:
#
#   W1   $BENCH/w1        2000 synthetic C objects (many-objects regime)
#   MID  $BENCH/mid{9,61,201} same shape at small/mid sizes (pool-width
#                        regime: the measured optimum turns between 61
#                        and 201 inputs)
#   musl $BENCH/musl      one object + musl libc.a  (archive regime)
#   W5   $BENCH/cpp-dbg   300 C++ -g TUs, long mangled names
#   W7   $BENCH/fs        same TUs, -ffunction-sections -fdata-sections
#   CXXR $BENCH/cpp-rel   same C++ program without debug information (held out)
#   AR   $BENCH/archive-density 1200-member archive at 1/25/100% extraction
#   CSEC $BENCH/custom-sections  one object with 12,288 custom output sections
#   DSO  $BENCH/dso-rel   400 PIC C objects linked as a shared library
#   RG   $BENCH/rg/run-with  ripgrep release link captured by Wild (held out)
#   W6   $BENCH/llvm-link.rsp     perf/workloads/llvm-driver.cpp statically
#                                 linked against LLVM (~1,300 C++ members)
#   W8   $BENCH/llvm-gc-link.rsp  same + --gc-sections
#   refs $BENCH/refs/     bald reference outputs for byte-identity checks
#
# References are generated with the CURRENT bald the first time only, and
# kept thereafter: the oracle is "identical across runs now, and
# byte-identical after future changes that claim output-preserving
# semantics". Re-running this script to add a workload must not overwrite
# them — pass BALD_REFRESH_REFS=1 to re-baseline on purpose.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REF=${BALD_REFERENCE:-/home/user/reference}
BENCH="$REF/bench"
mkdir -p "$BENCH"
log() { echo "==> $*"; }

# --- W1: synthetic C objects ---------------------------------------------
N=2000
if [ ! -f "$BENCH/w1/s$((N-1)).o" ]; then
    log "W1: generating $N C objects"
    mkdir -p "$BENCH/w1"
    for ((i = 0; i < N; i++)); do
        next=$((i + 1))
        if ((next < N)); then decl="extern int step$next(int);"; body="return step$next(x + val$i);"
        else decl=""; body="return x + val$i;"; fi
        cat > "$BENCH/w1/s$i.c" <<EOF
$decl
int val$i = 1;
static int h$i(int x) { int r = x; for (int j = 0; j < 10; j++) r = r * 31 + j; return r; }
int step$i(int x) { $body }
const char msg$i[] = "padding string for rodata content in object $i";
EOF
    done
    cat > "$BENCH/w1/main.c" <<'EOF'
extern int step0(int);
void _start(void) {
    long code = step0(1) & 63;
#if defined(__aarch64__)
    register long status __asm__("x0") = code;
    register long syscall_number __asm__("x8") = 93;
    __asm__ volatile("svc 0" : : "r"(status), "r"(syscall_number) : "memory");
#else
    __asm__ volatile("mov $60, %%rax; mov %0, %%rdi; syscall" :: "r"(code) : "rax", "rdi");
#endif
    __builtin_unreachable();
}
EOF
    ( cd "$BENCH/w1" && ls *.c | xargs -P "$(nproc)" -n 32 cc -c -O1 )
fi

# --- MID: the same call chain at small and mid sizes ----------------------
# The pool-width heuristic (bald/src/pool.rs) turns somewhere between 61 and
# 201 inputs, and W1 cannot show it: slicing a prefix off W1 does NOT link,
# because the chain's last object references a step that is not there. Each
# size therefore gets its own self-contained chain whose main returns a
# known exit code, so a run can verify the link actually worked — a failed
# link is fast and its timings look entirely plausible (round 132).
for MID in 9 61 201; do
    if [ ! -f "$BENCH/mid$MID/main.o" ]; then
        log "MID: generating $MID-object chain"
        mkdir -p "$BENCH/mid$MID"
        LAST=$((MID - 2))
        for ((i = 0; i <= LAST; i++)); do
            next=$((i + 1))
            if ((next <= LAST)); then body="extern int step$next(int); return step$next(x + $i);"
            else body="return x + $i;"
            fi
            printf 'int step%d(int x) { %s }\n' "$i" "$body" > "$BENCH/mid$MID/s$i.c"
        done
        cat > "$BENCH/mid$MID/main.c" <<'EOF'
extern int step0(int);
void _start(void) {
    long code = step0(1) & 63;
#if defined(__aarch64__)
    register long status __asm__("x0") = code;
    register long syscall_number __asm__("x8") = 93;
    __asm__ volatile("svc 0" : : "r"(status), "r"(syscall_number) : "memory");
#else
    __asm__ volatile("mov $60, %%rax; mov %0, %%rdi; syscall" :: "r"(code) : "rax", "rdi");
#endif
    __builtin_unreachable();
}
EOF
        ( cd "$BENCH/mid$MID" && ls *.c | xargs -P "$(nproc)" -n 32 cc -c -O1 )
    fi
done

# --- held-out archive extraction-density workloads -----------------------
# One archive is replayed with three mains that reference a uniformly-spaced
# 1%, 25%, or 100% of its members. These workloads are deliberately absent
# from pgo-corpus.sh: they measure whether archive optimisations generalise
# instead of scoring the profile on its own training data.
AR_MEMBERS=1200
mkdir -p "$BENCH/archive-density"
AR_COUNT=$(find "$BENCH/archive-density" -maxdepth 1 -name 'member*.o' 2>/dev/null | wc -l)
if [ "$AR_COUNT" -ne "$AR_MEMBERS" ] || [ ! -f "$BENCH/archive-density/libmembers.a" ] \
   || [ ! -f "$BENCH/archive-density/main01.o" ] || [ ! -f "$BENCH/archive-density/main25.o" ] \
   || [ ! -f "$BENCH/archive-density/main100.o" ]; then
    log "AR: generating $AR_MEMBERS independent archive members"
    mkdir -p "$BENCH/archive-density"
    uv run --managed-python --no-project python - "$BENCH/archive-density" "$AR_MEMBERS" <<'PYEOF'
import os, sys
d, n = sys.argv[1], int(sys.argv[2])
for i in range(n):
    with open(os.path.join(d, f"member{i:04d}.c"), "w") as f:
        f.write(f"int archive_member_{i:04d}(void) {{ return {(i * 17 + 3) & 255}; }}\n")
for label, count in (("01", n // 100), ("25", n // 4), ("100", n)):
    selected = [j * n // count for j in range(count)]
    lines = [f"int archive_member_{i:04d}(void);" for i in selected]
    lines += ["void _start(void) {", "  int result = 0;"]
    lines += [f"  result += archive_member_{i:04d}();" for i in selected]
    lines += [
        "  long code = result & 63;",
        '#if defined(__aarch64__)',
        '    register long status __asm__("x0") = code;',
        '    register long syscall_number __asm__("x8") = 93;',
        '    __asm__ volatile("svc 0" : : "r"(status), "r"(syscall_number) : "memory");',
        '#else',
        '    __asm__ volatile("mov $60, %%rax; mov %0, %%rdi; syscall" :: "r"(code) : "rax", "rdi");',
        '#endif',
        "  __builtin_unreachable();",
        "}",
    ]
    with open(os.path.join(d, f"main{label}.c"), "w") as f:
        f.write("\n".join(lines) + "\n")
    expected = sum((i * 17 + 3) & 255 for i in selected) & 63
    with open(os.path.join(d, f"main{label}.expected"), "w") as f:
        f.write(str(expected) + "\n")
PYEOF
    ( cd "$BENCH/archive-density" &&
      printf '%s\n' member*.c | TMPDIR=/tmp xargs -P "$(nproc)" -n 32 cc -c -O2 -fno-asynchronous-unwind-tables &&
      ar crs libmembers.a member*.o &&
      cc -c -O2 -fno-asynchronous-unwind-tables main01.c main25.c main100.c )
fi

# --- held-out custom-output-section workload -----------------------------
# Reld's sparse-part-map work exposed a useful adversarial shape: one input
# can contribute thousands of distinct orphan sections. Keep it held out of
# every PGO profile and explicitly disable GC in the scorecard so competitors
# cannot win by silently discarding the sections under test.
CUSTOM_SECTION_COUNT=12288
CUSTOM_SECTION_DIR="$BENCH/custom-sections"
mkdir -p "$CUSTOM_SECTION_DIR"
if [ ! -f "$CUSTOM_SECTION_DIR/custom-sections.o" ] \
   || [ "$(cat "$CUSTOM_SECTION_DIR/count" 2>/dev/null || true)" != "$CUSTOM_SECTION_COUNT" ]; then
    log "CSEC: generating $CUSTOM_SECTION_COUNT distinct allocated sections"
    uv run --managed-python --no-project python - "$CUSTOM_SECTION_DIR" "$CUSTOM_SECTION_COUNT" <<'PYEOF'
import os, platform, sys

directory, count = sys.argv[1], int(sys.argv[2])
lines = [
    ".global _start",
    ".text",
    "_start:",
]
if platform.machine() == "aarch64":
    lines += ["    mov x8, #93", "    mov x0, #23", "    svc #0"]
else:
    lines += ["    mov $60, %rax", "    mov $23, %rdi", "    syscall"]
for index in range(count):
    lines += [
        f'.section .bald_custom_{index:05d},"a"',
        f".quad {index}",
    ]
with open(os.path.join(directory, "custom-sections.s"), "w") as source:
    source.write("\n".join(lines) + "\n")
with open(os.path.join(directory, "count"), "w") as stamp:
    stamp.write(f"{count}\n")
PYEOF
    cc -c -o "$CUSTOM_SECTION_DIR/custom-sections.o" \
        "$CUSTOM_SECTION_DIR/custom-sections.s"
fi

# --- musl workload --------------------------------------------------------
if command -v musl-gcc >/dev/null 2>&1 && [ ! -f "$BENCH/musl/main.o" ]; then
    log "musl: compiling main.o"
    mkdir -p "$BENCH/musl"
    printf '#include <stdio.h>\nint main(void){ printf("hi\\n"); return 42; }\n' > "$BENCH/musl/main.c"
    musl-gcc -c -O1 -o "$BENCH/musl/main.o" "$BENCH/musl/main.c"
fi

# --- W5 / W7: C++ workload generator --------------------------------------
TUS=300
gen_cpp() {
    local dir="$1"
    mkdir -p "$dir"
    cat > "$dir/common.hpp" <<'EOF'
#pragma once
namespace deeply { namespace nested { namespace project { namespace infrastructure {
template <typename ValueType, int Dimension, bool EnableValidation>
struct GenericContainerImplementation {
    ValueType storage[Dimension];
    inline __attribute__((noinline)) ValueType accumulate_with_validation(ValueType seed) {
        ValueType acc = seed;
        for (int i = 0; i < Dimension; i++) { storage[i] = acc + i; acc += storage[i] ^ (acc >> 3); }
        return acc;
    }
};
template <typename T, int N>
inline __attribute__((noinline)) T polymorphic_transformation_kernel(T input) {
    GenericContainerImplementation<T, N, true> container;
    return container.accumulate_with_validation(input) + N;
}
}}}}
EOF
    uv run --managed-python --no-project python - "$dir" "$TUS" <<'PYEOF'
import sys
d, tus = sys.argv[1], int(sys.argv[2])
R = 12
def unit(i): return f"translation_unit_{i:03d}"
def routine(k): return f"exported_computation_routine_number_{k:02d}_with_extended_identifier"
for i in range(tus):
    nxt = (i + 1) % tus
    out = ['#include "common.hpp"']
    out.append("namespace deeply { namespace nested { namespace project { namespace %s {" % unit(nxt))
    for k in range(R):
        out.append(f"long {routine(k)}(long, unsigned);")
    out.append("const char* get_unit_description_string(int);")
    out.append("}}}}")
    out.append("namespace deeply { namespace nested { namespace project { namespace %s {" % unit(i))
    out.append('static const char* const local_description_strings[] = {"translation unit %03d description string alpha", "shared description string beta common to all units", "gamma"};' % i)
    out.append("const char* get_unit_description_string(int i) { return local_description_strings[((unsigned)i) %% 3]; }".replace("%%", "%"))
    for k in range(R):
        dim = 4 << (k % 6)
        out.append(f"long {routine(k)}(long x, unsigned depth) {{")
        out.append(f"    x ^= deeply::nested::project::infrastructure::polymorphic_transformation_kernel<long, {dim}>(x);")
        out.append(f"    if (depth) x += {unit(nxt)}::{routine((k + 1) % R)}(x >> 1, depth - 1) & 0xff;")
        out.append(f"    x ^= (long)({unit(i)}::get_unit_description_string((int)x)[0]);")
        out.append(f"    return x * {2 * k + 1};")
        out.append("}")
    out.append("}}}}")
    open(f"{d}/tu{i:03d}.cpp", "w").write("\n".join(out) + "\n")
start = ['#include "common.hpp"']
start.append("namespace deeply { namespace nested { namespace project { namespace %s {" % unit(0))
for k in range(R):
    start.append(f"long {routine(k)}(long, unsigned);")
start.append("}}}}")
start.append('extern "C" void _start() {')
start.append("    long r = 7;")
for k in range(R):
    start.append(f"    r ^= deeply::nested::project::{unit(0)}::{routine(k)}(r | {k + 3}, 500);")
start.append("    long code = (r ^ (r >> 7)) & 63;")
start.extend([
    '#if defined(__aarch64__)',
    '    register long status __asm__("x0") = code;',
    '    register long syscall_number __asm__("x8") = 93;',
    '    __asm__ volatile("svc 0" : : "r"(status), "r"(syscall_number) : "memory");',
    '#else',
    '    __asm__ volatile("mov $60, %%rax; mov %0, %%rdi; syscall" :: "r"(code) : "rax", "rdi");',
    '#endif',
])
start.append("    __builtin_unreachable();")
start.append("}")
open(f"{d}/start.cpp", "w").write("\n".join(start) + "\n")
PYEOF
}
if [ ! -f "$BENCH/cpp-dbg/tu299.cpp.o" ]; then
    log "W5: generating + compiling $TUS C++ TUs (-O2 -g)"
    gen_cpp "$BENCH/cpp-dbg"
    ( cd "$BENCH/cpp-dbg" && ls *.cpp | xargs -P "$(nproc)" -I{} g++ -c -O2 -g -fno-exceptions -fno-stack-protector -o {}.o {} )
fi
if [ ! -f "$BENCH/fs/tu299.cpp.o" ]; then
    log "W7: same TUs with -ffunction-sections -fdata-sections"
    gen_cpp "$BENCH/fs"
    ( cd "$BENCH/fs" && ls *.cpp | xargs -P "$(nproc)" -I{} g++ -c -O2 -g -fno-exceptions -fno-stack-protector -ffunction-sections -fdata-sections -o {}.o {} )
fi
mkdir -p "$BENCH/cpp-rel"
CXXR_COUNT=$(find "$BENCH/cpp-rel" -maxdepth 1 -name 'tu*.cpp.o' 2>/dev/null | wc -l)
if [ "$CXXR_COUNT" -ne "$TUS" ] || [ ! -f "$BENCH/cpp-rel/start.cpp.o" ]; then
    log "CXXR: same C++ program at -O2 without debug information"
    gen_cpp "$BENCH/cpp-rel"
    ( cd "$BENCH/cpp-rel" && ls *.cpp | TMPDIR=/tmp xargs -P "$(nproc)" -I{} \
        g++ -c -O2 -fno-exceptions -fno-stack-protector -o {}.o {} )
fi

# --- held-out shared-library workload ------------------------------------
# This is release C/PIC rather than another debug executable. Every global
# definition is reachable from score(), so the output validates dynamic
# symbol creation and PIC relocations rather than winning by dropping inputs.
DSO_OBJECTS=400
mkdir -p "$BENCH/dso-rel"
DSO_COUNT=$(find "$BENCH/dso-rel" -maxdepth 1 -name 'unit*.o' 2>/dev/null | wc -l)
if [ "$DSO_COUNT" -ne "$DSO_OBJECTS" ] || [ ! -f "$BENCH/dso-rel/score.o" ]; then
    log "DSO: generating $DSO_OBJECTS PIC release objects"
    mkdir -p "$BENCH/dso-rel"
    uv run --managed-python --no-project python - "$BENCH/dso-rel" "$DSO_OBJECTS" <<'PYEOF'
import os, sys
d, n = sys.argv[1], int(sys.argv[2])
for i in range(n):
    with open(os.path.join(d, f"unit{i:03d}.c"), "w") as f:
        f.write(f"unsigned dso_unit_{i:03d}(unsigned x) {{ return x * 33u + {i + 7}u; }}\n")
lines = [f"unsigned dso_unit_{i:03d}(unsigned);" for i in range(n)]
lines += ["unsigned score(void) {", "  unsigned x = 11u;"]
lines += [f"  x = dso_unit_{i:03d}(x);" for i in range(n)]
lines += ["  return x;", "}"]
with open(os.path.join(d, "score.c"), "w") as f:
    f.write("\n".join(lines) + "\n")
x = 11
for i in range(n):
    x = (x * 33 + i + 7) & 0xffffffff
with open(os.path.join(d, "score.expected"), "w") as f:
    f.write(str(x) + "\n")
PYEOF
    ( cd "$BENCH/dso-rel" && ls *.c | TMPDIR=/tmp xargs -P "$(nproc)" -n 32 \
        cc -c -O2 -fPIC -fno-asynchronous-unwind-tables )
fi

# --- W10: ripgrep DEBUG link ----------------------------------------------
# The workload bald stands worst on (round 140: 1.26-1.33x behind wild).
#
# It used to be replayed from a wild `WILD_SAVE_BASE` capture living outside
# this script, and it did not survive the container — exactly the failure this
# script exists to prevent. It is now captured here, as a response file with
# every input copied under $BENCH/rgd, for two reasons:
#
#   1. rustc deletes the per-CGU `*.rcgu.o` objects and its `symbols.o` /
#      `raw-dylibs/` temp dir the instant the link returns, so a response file
#      pointing at the paths rustc used is dead on arrival. They are copied
#      out by a `cc` shim while the link is still running.
#   2. a response file execs the linker directly. A `run-with` capture is a
#      bash script whose own overhead (4.53 ms) is a fixed additive term on
#      every sample, which pulls every ratio toward 1 (round 114).
# Rust toolchain updates replace the hashed sysroot archives. Treat a response
# file with any missing absolute input as stale and recapture it; merely testing
# for link.rsp let PGO training fail much later with a dead libstd path.
W10_RSP_CURRENT=0
if [ -f "$BENCH/rgd/link.rsp" ] && uv run --managed-python --no-project python - "$BENCH/rgd/link.rsp" <<'PYEOF'
import os, sys
arguments = open(sys.argv[1]).read().splitlines()
missing = [arg for arg in arguments if arg.startswith("/")
           and "." in os.path.basename(arg) and not os.path.exists(arg)]
raise SystemExit(bool(missing))
PYEOF
then
    W10_RSP_CURRENT=1
fi
if [ -d "$REF/ripgrep" ] && [ "$W10_RSP_CURRENT" -eq 0 ]; then
    log "W10: capturing the ripgrep debug link"
    mkdir -p "$BENCH/rgd/obj"
    CCLOG="$BENCH/rgd/cc-argv.log"; : > "$CCLOG"
    cat > "$BENCH/rgd/cc-shim" <<SHIMEOF
#!/usr/bin/env bash
# Log rustc's cc argv and rescue the temp inputs before rustc unlinks them.
{ printf '=== LINK\n'; for a in "\$@"; do printf '%s\n' "\$a"; done; } >> "$CCLOG"
for a in "\$@"; do
  case "\$a" in
    */rustc*/symbols.o) cp -f "\$a" "$BENCH/rgd/symbols.o" ;;
    */rustc*/raw-dylibs) rm -rf "$BENCH/rgd/raw-dylibs"; cp -a "\$a" "$BENCH/rgd/raw-dylibs" ;;
    *.rcgu.o) cp -f "\$a" "$BENCH/rgd/obj/" ;;
  esac
done
exec cc "\$@"
SHIMEOF
    chmod +x "$BENCH/rgd/cc-shim"
    # Touching main forces a relink without recompiling the dependency graph.
    ( cd "$REF/ripgrep" && touch crates/core/main.rs &&
      RUSTFLAGS="-Clinker=$BENCH/rgd/cc-shim" cargo build >/dev/null 2>&1 )
    RGD="$BENCH/rgd" uv run --managed-python --no-project python - <<'PYEOF'
import os, re, shlex, subprocess, sys
rgd = os.environ["RGD"]
blocks = open(f"{rgd}/cc-argv.log").read().split("=== LINK\n")[1:]
# The final binary's link is the one with the most inputs (build scripts link
# a handful of objects; rg links 257 CGUs plus 51 rlibs).
args = max((b.splitlines() for b in blocks), key=len)
p = subprocess.run(["cc"] + args + ["-###"], capture_output=True, text=True)
lines = [l for l in p.stderr.splitlines() if "collect2" in l or "/ld " in l]
if not lines:
    sys.exit("W10: could not recover the ld argv from cc -###")
out, skip = [], False
for a in shlex.split(lines[-1])[1:]:          # [1:] drops collect2 itself
    if skip: skip = False; continue
    if a in ("-plugin", "-o"): skip = True; continue
    if a.startswith("-plugin-opt") or a.startswith("-fuse-ld="): continue
    # rustc used to put these directly under /tmp. Newer releases may put
    # them under target/<profile>/deps instead; replace the complete temp
    # prefix in either layout with the rescued self-contained directory.
    prefix = "-L" if a.startswith("-L/") else ""
    path = a[len(prefix):]
    a = prefix + re.sub(r"^.*/rustc[A-Za-z0-9]+", rgd, path)  # symbols.o, raw-dylibs
    if a.endswith(".rcgu.o"):
        a = os.path.join(rgd, "obj", os.path.basename(a))
    out.append(a)
missing = [a for a in out if a.startswith("/") and "." in os.path.basename(a)
           and not os.path.exists(a)]
if missing:
    sys.exit(f"W10: {len(missing)} inputs not rescued, first: {missing[0]}")
open(f"{rgd}/link.rsp", "w").write("\n".join(out) + "\n")
print(f"==> W10: {len(out)} args, {len(os.listdir(rgd + '/obj'))} objects under {rgd}")
PYEOF
fi

# --- RG: ripgrep release link (scorecard rust-release, held out) ----------
# bench-scorecard.py replays a Wild WILD_SAVE_BASE capture of ripgrep's
# release link from $BENCH/rg/run-with. The capture copies every input under
# its own directory and addresses them through $D, so it survives the build
# tree it came from; only the final binary's link (the largest object set)
# is kept.
WILD_REF="$REF/wild/target/release/wild"
if [ -d "$REF/ripgrep" ] && [ -x "$WILD_REF" ] && [ ! -f "$BENCH/rg/run-with" ]; then
    log "RG: capturing the ripgrep release link with Wild"
    RG_SAVE="$BENCH/rg-save"
    RG_TARGET="$REF/ripgrep/target-rg-capture"
    rm -rf "$RG_SAVE" "$RG_TARGET"
    ( cd "$REF/ripgrep" &&
      PATH="$(dirname "$WILD_REF"):$PATH" \
      RUSTFLAGS="-Clinker=clang -Clink-arg=--ld-path=wild" \
      WILD_SAVE_BASE="$RG_SAVE/link" CARGO_TARGET_DIR="$RG_TARGET" \
      cargo build --release >/dev/null 2>&1 )
    RG_CAPTURE="$(for d in "$RG_SAVE"/link/*/; do
                      [ -f "$d/run-with" ] || continue
                      echo "$(grep -c '\.rcgu\.o\|\.rlib' "$d/run-with" || true) $d"
                  done | sort -rn | head -1 | cut -d' ' -f2)"
    [ -n "$RG_CAPTURE" ] || { echo "RG: no captured link" >&2; exit 1; }
    mv "$RG_CAPTURE" "$BENCH/rg"
    rm -rf "$RG_SAVE" "$RG_TARGET"
    log "RG: $(grep -c '\.rcgu\.o\|\.rlib' "$BENCH/rg/run-with") objects and archives under $BENCH/rg"
fi

# --- W6 / W8: LLVM driver link response files -----------------------------
# One translation unit linked statically against llvm-18-dev's libraries: a
# real template-heavy C++ release link that needs seconds to prepare. Capture
# the linker-level argv the compile driver passes, one argument per line.
LLVM_CONFIG=${LLVM_CONFIG:-llvm-config-18}
W6="$BENCH/llvm-driver"
if [ ! -f "$BENCH/llvm-link.rsp" ] && command -v "$LLVM_CONFIG" >/dev/null 2>&1; then
    log "W6/W8: compiling the LLVM driver and capturing its link"
    mkdir -p "$W6"
    g++ -c -O2 $("$LLVM_CONFIG" --cxxflags) "$ROOT/perf/workloads/llvm-driver.cpp" \
        -o "$W6/llvm-driver.o"
    # The components behind DRIVER_TARGETS in llvm-driver.cpp.
    g++ "$W6/llvm-driver.o" $("$LLVM_CONFIG" --ldflags) \
        $("$LLVM_CONFIG" --link-static --libs x86 aarch64 riscv passes irreader codegen asmparser) \
        $("$LLVM_CONFIG" --link-static --system-libs) -o "$W6/llvm-driver" -### 2>&1 \
        | grep -E "collect2|/ld " | tail -1 \
        | uv run --managed-python --no-project python -c '
import shlex, sys
args = shlex.split(sys.stdin.read())
# Drop the linker path and LTO plugin arguments. Keep -o (callers append
# their own -o, which wins).
out = []
skip = False
for a in args[1:]:
    if skip: skip = False; continue
    if a.startswith("-plugin"):
        if a == "-plugin": skip = True
        continue
    out.append(a)
print("\n".join(out))
' > "$BENCH/llvm-link.rsp"
    cp "$BENCH/llvm-link.rsp" "$BENCH/llvm-gc-link.rsp"
    printf -- "--gc-sections\n" >> "$BENCH/llvm-gc-link.rsp"
    log "rsp: $(grep -c "" "$BENCH/llvm-link.rsp") args"
fi

# --- byte-identity references with the current bald -----------------------
log "building bald (plain release)"
"$ROOT/scripts/build-release.sh" >/dev/null 2>&1
BALD="$ROOT/target/release/bald"
mkdir -p "$BENCH/refs"
# An existing reference is an ORACLE: it records what bald produced before
# whatever change is being evaluated, so regenerating it silently destroys
# the only evidence that a change was output-preserving. Adding a workload
# (which is why this script usually gets re-run) must not do that. Set
# BALD_REFRESH_REFS=1 to deliberately re-baseline.
refgen() { # refgen <name> <workdir> <link args...>
    local name="$1" wd="$2"; shift 2
    if [ -f "$BENCH/refs/$name.out" ] && [ -z "${BALD_REFRESH_REFS:-}" ]; then
        echo "==> ref $name: kept ($(stat -c %s "$BENCH/refs/$name.out") bytes) — BALD_REFRESH_REFS=1 to rebaseline"
        return 0
    fi
    ( cd "$wd" &&
      "$BALD" --no-fork "$@" -o "$BENCH/refs/$name.out" &&
      "$BALD" --no-fork "$@" -o "$BENCH/refs/$name.check" &&
      cmp "$BENCH/refs/$name.out" "$BENCH/refs/$name.check" &&
      rm "$BENCH/refs/$name.check" &&
      echo "==> ref $name: deterministic, $(stat -c %s "$BENCH/refs/$name.out") bytes" )
}
refgen w5 "$BENCH/cpp-dbg" start.cpp.o $(cd "$BENCH/cpp-dbg" && ls tu*.cpp.o)
[ -f "$BENCH/llvm-link.rsp" ] && refgen w6 "$W6" "@$BENCH/llvm-link.rsp"
[ -f "$BENCH/llvm-gc-link.rsp" ] && refgen w8 "$W6" "@$BENCH/llvm-gc-link.rsp"

# --- smoke: outputs run; record their (workload-defined) exit codes --------
smoke() { # smoke <label> <output> — run and report the exit code
    local label="$1" out="$2" code=0
    "$out" >/dev/null 2>&1 || code=$?
    log "$label exit=$code"
}
( cd "$BENCH/w1" && "$BALD" *.o -o /tmp/bench-w1.out ) && smoke W1 /tmp/bench-w1.out
if [ -f "$BENCH/musl/main.o" ]; then
    # musl-gcc is a spec wrapper; -print-file-name falls through to the glibc
    # paths, so locate the musl sysroot directly.
    MUSL_LIB=/usr/lib/x86_64-linux-musl
    [ -f "$MUSL_LIB/libc.a" ] || MUSL_LIB=$(dirname "$(find /usr/lib -name libc.a -path '*musl*' 2>/dev/null | head -1)")
    "$BALD" "$MUSL_LIB/crt1.o" "$BENCH/musl/main.o" "$MUSL_LIB/libc.a" -o /tmp/bench-musl.out \
        && smoke musl /tmp/bench-musl.out
fi
( cd "$BENCH/fs" && "$BALD" start.cpp.o tu*.cpp.o --gc-sections -o /tmp/bench-w7.out ) \
    && smoke W7 /tmp/bench-w7.out
log "bench environment ready under $BENCH"
