#!/bin/sh
# The workspace's x86-64 Linux linker (.cargo/config.toml): `cc`, plus, for the
# bald binary's LLD link, the hot-function order of
# crates/bald/symbol-order/<target>.txt (see scripts/symbol-order.py).
#
# The list names functions as the build that sampled them spelled them, and
# each later dependency edit changes the crate hashes in Rust symbol names.
# So the list is matched against this link's own inputs with crate hashes,
# back-references and ThinLTO suffixes ignored, and LLD gets those exact
# names. Any other link, or any failure here, links as plain `cc` would.
set -u
out=
lld=
previous=
for argument in "$@"; do
    [ "$previous" = -o ] && out=$argument
    [ "$argument" = -fuse-ld=lld ] && lld=yes
    previous=$argument
done
list=$(dirname "$0")/../crates/bald/symbol-order/x86_64-unknown-linux-gnu.txt
# Cargo 1.100 links the final binary in its build directory's out/.
case $out in
*/deps/bald-* | */build/bald/*/out/bald) ;;
*) exec cc "$@" ;;
esac
if [ -z "$lld" ] || [ ! -f "$list" ] || ! command -v nm >/dev/null 2>&1; then
    exec cc "$@"
fi
order=$out.symbol-order
objects=
for argument in "$@"; do
    case $argument in
    *.o) [ -f "$argument" ] && objects="$objects $argument" ;;
    esac
done
# shellcheck disable=SC2086 # the object list is space-separated paths
if nm --defined-only -P $objects 2>/dev/null | awk '
    function key(name) {
        sub(/\.llvm\.[0-9]+$/, "", name)
        gsub(/Cs[0-9A-Za-z]*_/, "C_", name)
        gsub(/B[0-9A-Za-z]*_/, "B_", name)
        return name
    }
    NR == FNR { if (!(key($0) in rank)) { rank[key($0)] = ++n }; next }
    $2 ~ /^[tTwW]$/ && !seen[$1]++ { k = key($1); if (k in rank) print rank[k], $1 }
' "$list" - | sort -n -s -k1,1 | cut -d' ' -f2 >"$order" && [ -s "$order" ]; then
    exec cc "$@" "-Wl,--symbol-ordering-file=$order" -Wl,--no-warn-symbol-ordering
fi
exec cc "$@"
