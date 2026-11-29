// LLVM supplies runtime-symbol hints, including upgrades of older bitcode.
// Resolution metadata extraction and decoding are implemented in Rust.
#include "llvm/Config/llvm-config.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/Object/IRSymtab.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Intrinsics.h"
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
// SDKs may backport the target-aware query independently of their version.
template <typename Lto>
static auto runtimeLibcalls(llvm::StringRef triple, int)
    -> decltype(Lto::getRuntimeLibcallSymbols(llvm::Triple(triple))) {
  return Lto::getRuntimeLibcallSymbols(llvm::Triple(triple));
}
template <typename Lto>
static auto runtimeLibcalls(llvm::StringRef, long)
    -> decltype(Lto::getRuntimeLibcallSymbols()) {
  return Lto::getRuntimeLibcallSymbols();
}
// Ask the compiling LLVM which runtime definitions it may introduce.
BALD_EXPORT void bald_wasm_runtime_libcalls(const char *triple, size_t size,
                                              void *context, Emit emit) {
  auto symbols = runtimeLibcalls<llvm::lto::LTO>(llvm::StringRef(triple, size), 0);
  for (auto *symbol : symbols) {
    llvm::StringRef name(symbol);
    emit(context, 1, name.data(), name.size(), 0);
  }
}

// LLVM packages may put the C API in a separate library. Keep the helper's
// exported function-pointer ABI and call the C++ API in the linked runtime.
extern "C" {
static unsigned lookupIntrinsic(const char *name, size_t size) {
#if LLVM_VERSION_MAJOR >= 20
  return llvm::Intrinsic::lookupIntrinsicID(llvm::StringRef(name, size));
#else
  return llvm::Function::lookupIntrinsicID(llvm::StringRef(name, size));
#endif
}
}
BALD_EXPORT decltype(&lookupIntrinsic) const bald_llvm_lookup_intrinsic =
    &lookupIntrinsic;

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

// Rebuild missing or stale linker tables without materializing IR bodies.
BALD_EXPORT uint32_t bald_lto_ir_tables(const char *bytes, size_t size,
                                      void *context, Emit emit) {
  auto contents = llvm::getBitcodeFileContents(
      llvm::MemoryBufferRef(llvm::StringRef(bytes, size), ""));
  if (!contents) { llvm::consumeError(contents.takeError()); return 0; }
  auto file = llvm::irsymtab::readBitcode(*contents);
  if (!file) { llvm::consumeError(file.takeError()); return 0; }
  // Compatible tables borrow the input; rebuilt ones own their buffers.
  llvm::StringRef symbols = file->Symtab.empty() ? contents->Symtab
      : llvm::StringRef(file->Symtab.data(), file->Symtab.size());
  llvm::StringRef strings = file->Symtab.empty() ? contents->StrtabForSymtab
      : llvm::StringRef(file->Strtab.data(), file->Strtab.size());
  emit(context, 1, symbols.data(), symbols.size(), 0);
  emit(context, 2, strings.data(), strings.size(), 0);
  return 1;
}
