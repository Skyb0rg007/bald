#!/bin/sh
set -eu
# Run inside the native-architecture Rust Alpine image, never a glibc cross SDK.
apk add --no-cache build-base clang20 llvm20-dev llvm20-linker-tools
export LLVM_CONFIG=/usr/lib/llvm20/bin/llvm-config
export CLANG=/usr/lib/llvm20/bin/clang
export CXX=/usr/lib/llvm20/bin/clang++
cargo build --locked -p bald-npm-release --target-dir target
./target/debug/bald-npm-release build "$1"
