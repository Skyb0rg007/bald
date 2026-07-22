#!/bin/sh
# Self-hosting check: build the whole bald workspace with BALD as the
# linker, then prove the self-hosted binary links byte-identically to the
# reference-built one.
#
# rustc quirks this navigates: modern rustc links with its bundled
# rust-lld via `-fuse-ld=lld` plus a sysroot -B shim dir.
# -C link-self-contained=-linker drops the shim dir but keeps -fuse-ld=lld,
# so the stage must answer to BOTH `ld` and `ld.lld`. The .bald-cache files
# the link steps leave beside their outputs are the proof bald really ran.
set -e
cd "$(dirname "$0")/.."
STAGE=$(mktemp -d)
ln -s "$PWD/target/release/bald" "$STAGE/ld"
ln -s "$PWD/target/release/bald" "$STAGE/ld.lld"
RUSTFLAGS="-C link-self-contained=-linker -C linker=cc -C link-arg=-B$STAGE" \
    cargo build --release --target-dir target-selfhost
sleep 1  # cache files are written by bald's detached teardown
find target-selfhost -name "*.bald-cache" | grep -q . \
    || { echo "selfhost: no bald-cache anywhere — bald did not link"; exit 1; }
OUT=$(mktemp -d)
BENCH=/home/user/reference/bench
M=/usr/lib/x86_64-linux-musl
BALD_CACHE=0 "$PWD/target/release/bald" -o "$OUT/ref.out" $M/crt1.o $BENCH/musl/main.o $M/libc.a
BALD_CACHE=0 "$PWD/target-selfhost/release/bald" -o "$OUT/self.out" $M/crt1.o $BENCH/musl/main.o $M/libc.a
cmp "$OUT/ref.out" "$OUT/self.out" && echo "selfhost: byte-identical outputs — OK"
rm -rf "$STAGE" "$OUT"
