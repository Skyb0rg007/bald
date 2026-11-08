// LLVM supplies runtime-symbol hints, including upgrades of older bitcode.
// Resolution metadata extraction and decoding are implemented in Rust.
#include "llvm/Config/llvm-config.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/Object/IRSymtab.h"
#include "llvm-c/Core.h"
#include "llvm/LTO/LTO.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Support/MemoryBufferRef.h"
#include "llvm/Support/VCSRevision.h"
#include <cstddef>
#include <cstdint>

#ifdef _WIN32
#define BALD_EXPORT extern "C" __declspec(dllexport)
#else
#define BALD_EXPORT extern "C" __attribute__((visibility("default")))
#endif

BALD_EXPORT const char *bald_wasm_metadata_version() {
  return LLVM_VERSION_STRING;
}

// Runtime queries emit symbol names with kind 1, borrowed during callbacks.
using Emit = void (*)(void *, uint32_t, const char *, size_t, uint32_t);
// Some distribution SDKs backport the target-aware query. Detect the
// signature rather than assuming that it follows the major version.
template <typename T>
static auto runtimeSymbols(const llvm::Triple &triple, int)
    -> decltype(T::getRuntimeLibcallSymbols(triple)) {
  return T::getRuntimeLibcallSymbols(triple);
}
template <typename T>
static auto runtimeSymbols(const llvm::Triple &, long)
    -> decltype(T::getRuntimeLibcallSymbols()) {
  return T::getRuntimeLibcallSymbols();
}
// Ask the compiling LLVM which runtime definitions it may introduce.
BALD_EXPORT void bald_wasm_runtime_libcalls(const char *triple, size_t size,
                                              void *context, Emit emit) {
  auto symbols = runtimeSymbols<llvm::lto::LTO>(
      llvm::Triple(llvm::StringRef(triple, size)), 0);
  for (auto *symbol : symbols) {
    llvm::StringRef name(symbol);
    emit(context, 1, name.data(), name.size(), 0);
  }
}

// Export the C API address from this exact runtime. Windows GetProcAddress
// does not search dependency DLLs, and static SDKs embed LLVM in this library.
BALD_EXPORT decltype(&LLVMLookupIntrinsicID) const bald_llvm_lookup_intrinsic =
    &LLVMLookupIntrinsicID;

// Reconstruct symbols for inputs without a compatible serialized table.
// Rust handles compatible tables and decides when reconstruction is needed.
// Status: 0 = unreadable bitcode, 1 = symbols emitted.
BALD_EXPORT uint32_t bald_wasm_bitcode_symbols(const char *bytes, size_t size,
                                              void *context, Emit emit) {
  auto contents = llvm::getBitcodeFileContents(
      llvm::MemoryBufferRef(llvm::StringRef(bytes, size), ""));
  if (!contents) { llvm::consumeError(contents.takeError()); return 0; }
  auto file = llvm::irsymtab::readBitcode(*contents);
  if (!file) { llvm::consumeError(file.takeError()); return 0; }
  for (const auto &symbol : file->TheReader.symbols()) {
    auto name = symbol.getName();
    emit(context, 1, name.data(), name.size(), 0);
  }
  return 1;
}

// Include the SDK revision in the producer identity used by the Rust reader.
BALD_EXPORT const char *bald_wasm_metadata_producer() {
  return LLVM_VERSION_STRING
#ifdef LLVM_REVISION
      " " LLVM_REVISION
#endif
      ;
}

// COMDAT selection follows module loading, before symbol-triggered extraction.
BALD_EXPORT uint32_t bald_wasm_bitcode_comdats(const char *bytes, size_t size,
                                              void *context, Emit emit) {
  auto contents = llvm::getBitcodeFileContents(
      llvm::MemoryBufferRef(llvm::StringRef(bytes, size), ""));
  if (!contents) { llvm::consumeError(contents.takeError()); return 0; }
  auto file = llvm::irsymtab::readBitcode(*contents);
  if (!file) { llvm::consumeError(file.takeError()); return 0; }
  for (const auto &symbol : file->TheReader.symbols()) {
    if (symbol.getComdatIndex() < 0) continue;
    auto name = symbol.getName();
    emit(context, 1, name.data(), name.size(), 0);
  }
  return 1;
}
