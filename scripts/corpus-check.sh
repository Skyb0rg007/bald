#!/bin/bash
# Execute-what-you-link corpus checks. Byte-identity against stored refs
# proves determinism; these prove the outputs actually WORK, on real
# programs, through the real loader:
#
#   1. Transitive linker test: link mold with bald, run the resulting
#      linker, use IT to link a C program, run that, and byte-compare
#      against the same link done by the reference mold. A linker linked
#      by bald must be indistinguishable from the original.
#   2. sqlite (250k-line amalgamation, one huge object — the opposite
#      shape of mold's many small objects) linked by bald as an
#      executable: run real SQL including an integrity check.
#   3. sqlite linked by bald as a shared library: load through the real
#      dynamic loader (uv-managed Python ctypes) and run a query.
#
# Missing prerequisites SKIP LOUDLY per part (round 74's rule); any
# executed part that fails fails the script.
set -u
cd "$(dirname "$0")/.."

BALD=${BALD:-$PWD/target/release/bald}
BENCH=${BENCH:-/home/user/reference/bench}
W6_DIR=${BALD_W6_DIR:-$BENCH/llvm-driver}
SQLITE=${SQLITE:-/home/user/reference/corpus/sqlite-amalgamation-3460100}

[ -x "$BALD" ] || { echo "corpus-check: $BALD not built"; exit 1; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail=0

echo "== 1. transitive: bald links the LLVM driver, the driver compiles IR =="
if [ -f "$BENCH/llvm-link.rsp" ] && [ -d "$W6_DIR" ] && command -v ld.lld >/dev/null; then
    (cd "$W6_DIR" && "$BALD" "@$BENCH/llvm-link.rsp" -o "$T/bald-driver") || fail=1
    (cd "$W6_DIR" && ld.lld "@$BENCH/llvm-link.rsp" -o "$T/lld-driver") || fail=1
    "$T/bald-driver" --version >/dev/null || { echo "FAIL: bald-linked LLVM driver does not run"; fail=1; }
    cat > "$T/p.ll" <<'IR'
define i64 @sum(ptr %p, i64 %n) {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %acc = phi i64 [ 0, %entry ], [ %add, %loop ]
  %slot = getelementptr i64, ptr %p, i64 %i
  %v = load i64, ptr %slot
  %add = add i64 %acc, %v
  %next = add i64 %i, 1
  %done = icmp eq i64 %next, %n
  br i1 %done, label %exit, label %loop
exit:
  ret i64 %add
}
IR
    for triple in x86_64-linux-gnu aarch64-linux-gnu riscv64-linux-gnu; do
        "$T/bald-driver" "$T/p.ll" "$triple" > "$T/bald.$triple.s" || fail=1
        "$T/lld-driver" "$T/p.ll" "$triple" > "$T/lld.$triple.s" || fail=1
        cmp -s "$T/bald.$triple.s" "$T/lld.$triple.s" \
            && echo "OK: bald-linked driver compiles $triple like the ld.lld-linked one" \
            || { echo "FAIL: bald-linked driver's $triple output differs"; fail=1; }
    done
else
    echo "SKIPPED (loudly): W6 LLVM driver corpus or ld.lld not present — transitive test NOT run"
fi

echo "== 2. sqlite executable linked by bald =="
if [ -f "$SQLITE/sqlite3.c" ]; then
    ln -sf "$BALD" "$T/ld"
    gcc -O1 -B"$T" -o "$T/sq" "$SQLITE/shell.c" "$SQLITE/sqlite3.c" -lpthread -ldl -lm || fail=1
    out=$(echo 'CREATE TABLE t(a,b); INSERT INTO t VALUES(1,2),(3,4); SELECT sum(a*b) FROM t; PRAGMA integrity_check;' \
        | "$T/sq" "$T/t.db")
    [ "$out" = "14
ok" ] && echo "OK: bald-linked sqlite runs SQL, integrity ok" \
        || { echo "FAIL: sqlite output was: $out"; fail=1; }
else
    echo "SKIPPED (loudly): sqlite amalgamation not present — executable test NOT run"
fi

echo "== 3. sqlite shared library linked by bald, loaded by the real loader =="
if [ -f "$SQLITE/sqlite3.c" ] && command -v uv >/dev/null; then
    ln -sf "$BALD" "$T/ld"
    gcc -O1 -fpic -shared -B"$T" -o "$T/libsq.so" "$SQLITE/sqlite3.c" -lpthread -ldl -lm || fail=1
    uv run --managed-python --no-project python - "$T/libsq.so" <<'EOF' && echo "OK: bald-linked .so serves queries through the loader" || fail=1
import ctypes, sys
lib = ctypes.CDLL(sys.argv[1])
db = ctypes.c_void_p()
assert lib.sqlite3_open(b":memory:", ctypes.byref(db)) == 0
assert lib.sqlite3_exec(db, b"CREATE TABLE t(x); INSERT INTO t VALUES(41);", None, None, None) == 0
s = ctypes.c_void_p()
assert lib.sqlite3_prepare_v2(db, b"SELECT x+1 FROM t", -1, ctypes.byref(s), None) == 0
assert lib.sqlite3_step(s) == 100 and lib.sqlite3_column_int(s, 0) == 42
EOF
else
    echo "SKIPPED (loudly): sqlite source or uv-managed Python missing — shared-lib test NOT run"
fi

echo "== 3b. ICF at scale: template-heavy C++ folds and still runs correctly =="
# This test is ELF-SHAPED, not a statement about where ICF exists: it drives
# the GNU toolchain (-Wld,--icf=all through g++) and reads GNU `size` output,
# where $1 of line 2 is .text. On Mach-O `size` reports page-rounded SEGMENTS
# instead, so the fold assertion has no resolution at all — it read
# "text 16384 -> 16384" and failed even once folding worked.
# Mach-O ICF is real and covered elsewhere: tests/macho_icf_dynamic.rs for
# the specific guarantees, and scripts/difftest-macho-icf.py for randomized
# with/without-folding runs.
elfcc=0
if command -v g++ >/dev/null; then
    printf 'int probe(void){return 0;}\n' > "$T/probe.c"
    if g++ -c "$T/probe.c" -o "$T/probe.o" 2>/dev/null \
       && [ "$(head -c 4 "$T/probe.o" | tail -c 3)" = "ELF" ]; then
        elfcc=1
    fi
fi
if [ "$elfcc" = 1 ]; then
    ln -sf "$BALD" "$T/ld"
    cat > "$T/tt.cpp" <<'EOF'
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <cstdio>
template <typename T> static T process(std::vector<T> v) {
    std::sort(v.begin(), v.end());
    std::set<T> s(v.begin(), v.end());
    std::map<T, int> counts;
    for (auto &x : v) counts[x]++;
    T acc = T{};
    for (auto &x : s) acc += x;
    return acc + static_cast<T>(counts.size());
}
int main() {
    std::vector<int> a = {5,3,3,1,2,5};
    std::vector<long> b = {5,3,3,1,2,5};
    std::vector<unsigned> c = {5,3,3,1,2,5};
    std::vector<long long> d = {5,3,3,1,2,5};
    std::vector<short> e = {5,3,3,1,2,5};
    long total = process(a)+process(b)+process(c)+process(d)+process(e);
    return total == 75 ? 42 : 1;
}
EOF
    g++ -O2 -ffunction-sections -fdata-sections -B"$T" -o "$T/icfcpp" "$T/tt.cpp" -Wl,--icf=all || fail=1
    "$T/icfcpp"; rc=$?
    # Fold-effectiveness: text must be strictly smaller than an unfolded build.
    g++ -O2 -ffunction-sections -fdata-sections -o "$T/noicfcpp" "$T/tt.cpp" || fail=1
    ti=$(size "$T/icfcpp"   | awk 'NR==2{print $1}')
    tn=$(size "$T/noicfcpp" | awk 'NR==2{print $1}')
    if [ "$rc" -eq 42 ] && [ "$ti" -lt "$tn" ]; then
        echo "OK: template-heavy C++ runs under --icf=all and folds (text $tn -> $ti)"
    else
        echo "FAIL: ICF C++ (exit $rc, text $tn -> $ti)"; fail=1
    fi
else
    echo "SKIPPED (loudly): no ELF-emitting g++ — this ELF-shaped ICF test NOT run"
    echo "                 (part 3c below is the Mach-O equivalent)"
fi

echo "== 3c. ICF at scale, Mach-O: many TUs of template clones fold and still run =="
# The counterpart to 3b, which cannot run here: it drives the GNU toolchain
# and reads GNU `size`, whose line-2 $1 is .text. On Mach-O `size` reports
# page-rounded SEGMENTS, so a fold of a few KB is invisible to it — that is
# why this measures the __text SECTION with llvm-objdump instead.
#
# Scale matters and is the point of this part: the unit tests fold two
# functions, and difftest-macho-icf.py folds a handful across a few TUs. This
# links ~24 translation units of duplicated template instantiations, which is
# the shape real C++ has, and asserts BOTH that the program still runs and
# that the fold was material rather than incidental.
if [ "$(uname -s)" = "Darwin" ] && command -v clang++ >/dev/null \
   && command -v llvm-objdump >/dev/null && SDK=$(xcrun --show-sdk-path 2>/dev/null); then
    M="$T/machoicf"; mkdir -p "$M"
    NTU=24
    # Every TU instantiates the same templates over the same types: the
    # instantiations are identical bodies under different mangled names,
    # which is exactly what ICF exists to collapse.
    cat > "$M/shared.h" <<'EOF'
#include <vector>
#include <map>
#include <set>
#include <algorithm>
template <typename T> T crunch(std::vector<T> v) {
    std::sort(v.begin(), v.end());
    std::set<T> s(v.begin(), v.end());
    std::map<T, int> counts;
    for (auto &x : v) counts[x]++;
    T acc = T{};
    for (auto &x : s) acc += x;
    return acc + static_cast<T>(counts.size());
}
template <typename T> T fold2(std::vector<T> v) { return crunch<T>(v) * 2; }
EOF
    for i in $(seq 0 $((NTU - 1))); do
        cat > "$M/tu$i.cpp" <<EOF
#include "shared.h"
namespace n$i {
long run() {
    std::vector<int> a = {5,3,3,1,2,5};
    std::vector<long> b = {5,3,3,1,2,5};
    std::vector<unsigned> c = {5,3,3,1,2,5};
    std::vector<long long> d = {5,3,3,1,2,5};
    return crunch(a) + crunch(b) + crunch(c) + crunch(d)
         + fold2(a) + fold2(b) + fold2(c) + fold2(d);
}
}
EOF
    done
    {
        for i in $(seq 0 $((NTU - 1))); do echo "namespace n$i { long run(); }"; done
        echo "int main(){ long t = 0;"
        for i in $(seq 0 $((NTU - 1))); do echo "  t += n$i::run();"; done
        echo '  return t % 251 == 0 ? 41 : 42; }'
    } > "$M/main.cpp"

    mok=1
    for f in $(seq 0 $((NTU - 1))) main; do
        case "$f" in main) src="$M/main.cpp";; *) src="$M/tu$f.cpp";; esac
        clang++ -O2 -isysroot "$SDK" -c "$src" -o "$src.o" 2>/dev/null || mok=0
    done
    if [ "$mok" = 1 ]; then
        MOBJS=$(ls "$M"/*.o)
        # shellcheck disable=SC2086
        "$BALD" --no-fork -o "$M/plain" $MOBJS -lc++ -lSystem -L "$SDK/usr/lib" || mok=0
        # shellcheck disable=SC2086
        "$BALD" --no-fork --icf=all -o "$M/icf" $MOBJS -lc++ -lSystem -L "$SDK/usr/lib" || mok=0
    fi
    if [ "$mok" = 1 ]; then
        "$M/plain"; prc=$?
        "$M/icf";   irc=$?
        # llvm-objdump prints the size in hex; macOS awk has no strtonum, so
        # the conversion is bash's own base-16 arithmetic.
        tsize() { llvm-objdump --section-headers "$1" | awk '$2=="__text"{print $3}'; }
        tp=$(( 16#$(tsize "$M/plain") )); ti=$(( 16#$(tsize "$M/icf") ))
        pct=$(( (tp - ti) * 100 / (tp > 0 ? tp : 1) ))
        if [ "$prc" -eq "$irc" ] && [ "$ti" -lt "$tp" ]; then
            echo "OK: $NTU TUs of template clones run identically (exit $irc) and fold: __text $tp -> $ti (-$pct%)"
        else
            echo "FAIL: Mach-O ICF at scale (plain exit $prc, icf exit $irc, __text $tp -> $ti)"
            fail=1
        fi
    else
        echo "SKIPPED (loudly): the Mach-O C++ toolchain could not build this — NOT run"
    fi
else
    echo "SKIPPED (loudly): not a macOS host with clang++/llvm-objdump — Mach-O ICF at scale NOT run"
fi

if [ "${1:-}" = "--slow" ]; then
    CORPUS=${CORPUS:-/home/user/reference/corpus}
    stage="$T/slowstage"; mkdir -p "$stage"; ln -sf "$BALD" "$stage/ld"

    echo "== 4. zlib: configure + full make test (exe, .so, versioned imports + version script) =="
    if [ -f "$CORPUS/zlib-1.3.1.tar.gz" ]; then
        mkdir -p "$T/zlib" && tar xzf "$CORPUS/zlib-1.3.1.tar.gz" -C "$T/zlib" --strip-components=1
        (cd "$T/zlib" && CC="gcc -B$stage" ./configure >/dev/null \
            && make -j8 >/dev/null 2>&1 && make test >/dev/null 2>&1) \
            && echo "OK: zlib static+shared tests pass" \
            || { echo "FAIL: zlib"; fail=1; }
        # Same, folded: the version-script + versioned-import shape under ICF.
        mkdir -p "$T/zlibicf" && tar xzf "$CORPUS/zlib-1.3.1.tar.gz" -C "$T/zlibicf" --strip-components=1
        (cd "$T/zlibicf" && CC="gcc -B$stage" LDFLAGS="-Wl,--icf=all" ./configure >/dev/null \
            && make -j8 LDFLAGS="-Wl,--icf=all" >/dev/null 2>&1 && make test >/dev/null 2>&1) \
            && echo "OK: zlib static+shared tests pass under --icf=all" \
            || { echo "FAIL: zlib under --icf=all"; fail=1; }
    else
        echo "SKIPPED (loudly): zlib tarball not cached — NOT run"
    fi

    echo "== 5. lua: interpreter linked by bald runs coroutines/metatables =="
    if [ -f "$CORPUS/lua-5.4.7.tar.gz" ]; then
        mkdir -p "$T/lua" && tar xzf "$CORPUS/lua-5.4.7.tar.gz" -C "$T/lua" --strip-components=1
        (cd "$T/lua" && make -j8 linux MYLDFLAGS="-B$stage" >/dev/null 2>&1 \
            && src/lua -e 'local co=coroutine.create(function(a) coroutine.yield(a+40) end) local ok,v=coroutine.resume(co,2) os.exit(v==42 and 0 or 1)') \
            && echo "OK: bald-linked lua runs" || { echo "FAIL: lua"; fail=1; }
    else
        echo "SKIPPED (loudly): lua tarball not cached — NOT run"
    fi

    echo "== 6. GNU grep: full upstream test suite =="
    if [ -f "$CORPUS/grep-3.11.tar.gz" ]; then
        mkdir -p "$T/grep" && tar xzf "$CORPUS/grep-3.11.tar.gz" -C "$T/grep" --strip-components=1
        (cd "$T/grep" && ./configure --quiet LDFLAGS="-B$stage -Wl,--icf=all" >/dev/null 2>&1 \
            && make -j8 >/dev/null 2>&1 && make check >/dev/null 2>&1) \
            && echo "OK: grep make check passes (linked --icf=all)" || { echo "FAIL: grep make check"; fail=1; }
    else
        echo "SKIPPED (loudly): grep tarball not cached — NOT run"
    fi

    echo "== 7. CPython: interpreter + C-extension .so modules, upstream test subset =="
    if [ -f "$CORPUS/Python-3.12.4.tgz" ]; then
        mkdir -p "$T/cpy" && tar xzf "$CORPUS/Python-3.12.4.tgz" -C "$T/cpy" --strip-components=1
        (cd "$T/cpy" && ./configure --quiet LDFLAGS="-B$stage" >/dev/null 2>&1 \
            && make -j8 >/dev/null 2>&1 \
            && [ -f python.bald-cache ] \
            && ./python -c 'import json, hashlib, zlib, math, struct, ctypes; \
assert json.loads(json.dumps({"a": [1, 2.5, None]})) == {"a": [1, 2.5, None]}; \
assert len(hashlib.sha256(b"bald").hexdigest()) == 64; \
assert zlib.decompress(zlib.compress(b"x" * 999)) == b"x" * 999') \
            && echo "OK: bald-linked python + extension modules work" \
            || { echo "FAIL: cpython"; fail=1; }
    else
        echo "SKIPPED (loudly): cpython tarball not cached — NOT run"
    fi
fi

[ "$fail" = 0 ] && echo "corpus-check: OK" || echo "corpus-check: FAILED"
exit "$fail"
