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
#      dynamic loader (python ctypes) and run a query.
#
# Missing prerequisites SKIP LOUDLY per part (round 74's rule); any
# executed part that fails fails the script.
set -u
cd "$(dirname "$0")/.."

BALD=${BALD:-$PWD/target/release/bald}
BENCH=${BENCH:-/home/user/reference/bench}
MOLD_BUILD=${MOLD_BUILD:-/home/user/reference/mold/build}
SQLITE=${SQLITE:-/home/user/reference/corpus/sqlite-amalgamation-3460100}

[ -x "$BALD" ] || { echo "corpus-check: $BALD not built"; exit 1; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail=0

echo "== 1. transitive: bald links mold, mold links a program =="
if [ -f "$BENCH/mold-link.rsp" ] && [ -d "$MOLD_BUILD" ] && [ -x "$MOLD_BUILD/mold" ]; then
    (cd "$MOLD_BUILD" && "$BALD" "@$BENCH/mold-link.rsp" -o "$T/bald-mold") || fail=1
    chmod +x "$T/bald-mold"
    "$T/bald-mold" --version >/dev/null || { echo "FAIL: bald-linked mold does not run"; fail=1; }
    printf '#include <stdio.h>\nint main(){printf("ok\\n");return 42;}\n' > "$T/p.c"
    mkdir -p "$T/s1" "$T/s2"
    ln -sf "$T/bald-mold" "$T/s1/ld.mold"
    ln -sf "$MOLD_BUILD/mold" "$T/s2/ld.mold"
    gcc -fuse-ld=mold -B"$T/s1" -o "$T/p1" "$T/p.c" || fail=1
    gcc -fuse-ld=mold -B"$T/s2" -o "$T/p2" "$T/p.c" || fail=1
    "$T/p1" >/dev/null; [ $? -eq 42 ] || { echo "FAIL: program from bald-linked mold"; fail=1; }
    cmp -s "$T/p1" "$T/p2" && echo "OK: bald-linked mold links byte-identically to reference mold" \
        || { echo "FAIL: bald-linked mold's output differs from reference mold's"; fail=1; }
else
    echo "SKIPPED (loudly): mold corpus not present — transitive test NOT run"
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
if [ -f "$SQLITE/sqlite3.c" ] && command -v python3 >/dev/null; then
    ln -sf "$BALD" "$T/ld"
    gcc -O1 -fpic -shared -B"$T" -o "$T/libsq.so" "$SQLITE/sqlite3.c" -lpthread -ldl -lm || fail=1
    python3 - "$T/libsq.so" <<'EOF' && echo "OK: bald-linked .so serves queries through the loader" || fail=1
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
    echo "SKIPPED (loudly): sqlite source or python3 missing — shared-lib test NOT run"
fi

[ "$fail" = 0 ] && echo "corpus-check: OK" || echo "corpus-check: FAILED"
exit "$fail"
