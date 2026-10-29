#!/bin/sh
set -eu
# Run inside the native-architecture Rust Alpine image, never a glibc cross SDK.
apk add --no-cache build-base nodejs npm clang20 llvm20-dev llvm20-linker-tools
export LLVM_CONFIG=/usr/lib/llvm20/bin/llvm-config
export CLANG=/usr/lib/llvm20/bin/clang
export CXX=/usr/lib/llvm20/bin/clang++
node npm/build-native.cjs "$1"
