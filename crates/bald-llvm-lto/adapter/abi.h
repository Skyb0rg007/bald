#pragma once
#include <cstddef>
#include <cstdint>
#ifdef _WIN32
#define BALD_EXPORT extern "C" __declspec(dllexport)
#else
#define BALD_EXPORT extern "C" __attribute__((visibility("default")))
#endif
// Bumped when a request's meaning changes, so Rust refuses an older helper
// that would ignore what it asks (version 6: saved native task names and staged Wasm temps).
#define BALD_LTO_ABI_VERSION 6
struct RunInputBytes { const char *data; size_t size; };
template <typename T> struct Array { const T *data; size_t size; };
struct ModuleInput { RunInputBytes identifier, bytes; };
struct RunRequest {
  uint32_t settings[5];
  RunInputBytes strings[13];
  Array<RunInputBytes> resolutions;
};
// Emission kinds: 0=serialized index, 1=error, 2=emitted module index,
// 3..6=LLVM error/warning/remark/note, 7=linked-object-list bytes,
// 8=an assembly or saved native task's number and module name, NUL-separated.
using Emit = void (*)(void *, uint32_t, const char *, size_t);
// Group flags: non-ANY=1. Rust tracks rejection. Symbol flags: undefined=1, weak=2,
// common=4, used=8. A negative comdat index means no group.
struct NativeGroup { RunInputBytes name; uint32_t flags; };
struct NativeSymbol { RunInputBytes name; uint64_t common_size; int64_t comdat; uint32_t flags; };
struct NativeFile { Array<NativeGroup> groups; Array<NativeSymbol> symbols; };
// Metadata arrays and strings are borrowed only during this callback.
using Inspect = uint32_t (*)(void *, const NativeFile *, size_t);

// Values are borrowed for a synchronous rewrite callback. Rename before
// converting to a declaration; the mutator may erase the value.
using DiscardValue = void (*)(void *, RunInputBytes);
using Rewrite = uint32_t (*)(void *, size_t, RunInputBytes, RunInputBytes,
                            uint32_t, void *, DiscardValue);

using EmitObject = void (*)(void *, uint32_t, const char *, size_t);
