// Version-matched LLVM shared helper. Symbol selection and final object
// linking belong to bald; this library exposes LLVM's resolution LTO API.
#include "llvm/Config/llvm-config.h"
#include "llvm/CodeGen/CommandFlags.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/IR/ModuleSummaryIndex.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/Transforms/ObjCARC.h"
#include <map>
#include "llvm/IR/DiagnosticPrinter.h"
#include "llvm/LTO/LTO.h"
#include "llvm/LTO/legacy/LTOCodeGenerator.h"
#include "llvm/Support/CachePruning.h"
#include "llvm/Support/Caching.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/Threading.h"
#include "llvm/Support/raw_ostream.h"
#include <mutex>
#include <optional>
#include <type_traits>
using namespace llvm;

static codegen::RegisterCodeGenFlags codeGenFlags;

static Error fail(const Twine &message) {
  return createStringError(inconvertibleErrorCode(), message);
}
#include "request.h"
// The libLTO entry point returns this exact LLVM-owned static string.
BALD_EXPORT const char *bald_lto_runtime_identity() {
  return LTOCodeGenerator::getVersionString();
}

// Newer LLVM releases return Expected<bool>; older supported SDKs return bool.
template <class T> static Error pruningError(T result) {
  if constexpr (std::is_same_v<T, bool>) return Error::success();
  else return result.takeError();
}
#include "native.h"
#include "selection.h"
#include "abi.h"
// LLVM requires a raw_pwrite_stream. Retain only the current task's bytes;
// Rust owns the completed object collection and deterministic task ordering.
class ObjectStream : public CachedFileStream {
  SmallVector<char, 0> bytes;
  std::function<void(SmallVector<char, 0> &&)> complete;
public:
  ObjectStream(std::function<void(SmallVector<char, 0> &&)> complete)
      : CachedFileStream(nullptr), complete(std::move(complete)) {
    OS = std::make_unique<raw_svector_ostream>(bytes);
  }
  ~ObjectStream() override {
    OS.reset();
    complete(std::move(bytes));
  }
};
// LLVM uses CachedFileStream::ObjectPathName for CodeView S_OBJNAME as well
// as for its cache commit. Keep the physical cache owner intact, but expose
// the same empty logical object name as ObjectStream to COFF code generation.
class CoffCacheStream : public CachedFileStream {
  std::unique_ptr<CachedFileStream> cached;
public:
  CoffCacheStream(std::unique_ptr<CachedFileStream> stream)
      : CachedFileStream(std::move(stream->OS)), cached(std::move(stream)) {}
#if LLVM_VERSION_MAJOR >= 21
  Error commit() override {
    if (Error error = CachedFileStream::commit()) return error;
    OS.reset();
    return cached->commit();
  }
#endif
  ~CoffCacheStream() override {
    // Close the generated stream before its original owner commits the file
    // and calls AddBuffer. That owner retains the real ObjectPathName.
    OS.reset();
    cached.reset();
  }
};
// Forward LLVM's sequential linked-object list writes to the Rust-owned file.
// LLVM requires this concrete stream type but only uses sequential writes.
// A negative descriptor disables native file ownership; Rust owns all I/O.
class LinkedStream : public raw_fd_ostream {
  std::function<void(StringRef)> write;
  uint64_t position = 0;
  void write_impl(const char *data, size_t size) override {
    write(StringRef(data, size)); position += size;
  }
  uint64_t current_pos() const override { return position; }
public:
  LinkedStream(std::function<void(StringRef)> write)
      : raw_fd_ostream(-1, false, true), write(std::move(write)) {}
};
static Error run(const wire::Request &request, Inputs &inputs, void *context, Emit emit, EmitObject emitObject) {
  const bool coff = !inputs.files.empty()
      && Triple(inputs.files.front()->getTargetTriple()).isOSBinFormatCOFF();
  lto::Config config;
  config.Options = codegen::InitTargetOptionsFromCodeGenFlags(Triple());
  config.CPU = codegen::getCPUStr();
  config.MAttrs = codegen::getMAttrs();
  config.OptLevel = request.opt;
  config.CGOptLevel = static_cast<CodeGenOptLevel>(request.cgo);
  config.PTO.LoopVectorization = config.OptLevel > 1;
  config.PTO.SLPVectorization = config.OptLevel > 1;
  if (request.has(wire::PreserveRelocationModel)) config.RelocModel = std::nullopt;
  else if (request.has(wire::Pic)) config.RelocModel = Reloc::PIC_;
  // Native targets need their default model (notably x64 COFF's image base).
  else if (!request.has(wire::Native) && !request.has(wire::PreserveRelocationModel)) config.RelocModel = Reloc::Static;
  config.DisableVerify = request.has(wire::DisableVerify);
  config.DebugPassManager = request.has(wire::DebugPassManager);
  config.DwoDir = request.dwo_dir.str();
  config.SampleProfile = request.sample_profile.str();
  config.CSIRProfile = request.cs_profile.str();
  config.RunCSIRInstr = request.has(wire::CSProfileGenerate);
  config.AlwaysEmitRegularLTOObj = !request.native_object.empty();
  config.Options.FunctionSections = true;
  config.Options.DataSections = true;
  // ld64's final ARC contraction is required even when optimization leaves
  // clang.arc.noop.use markers behind. Instruction selection cannot lower them.
  if (!inputs.files.empty() && Triple(inputs.files.front()->getTargetTriple()).isOSBinFormatMachO())
    config.PreCodeGenPassesHook = [](legacy::PassManager &passes) {
      passes.add(createObjCARCContractPass());
    };
  std::mutex diagnostics;
  config.DiagHandler = [&](const DiagnosticInfo &d) {
    std::lock_guard<std::mutex> lock(diagnostics);
    std::string text;
    raw_string_ostream stream(text);
    DiagnosticPrinterRawOStream printer(stream);
    d.print(printer);
    emit(context, 3 + uint32_t(d.getSeverity()), text.data(), text.size());
  };
  struct Completed {
    SmallVector<char, 0> bytes;
    std::unique_ptr<MemoryBuffer> cached;
    bool emitted = false;
  };
  std::vector<Completed> completed;
  bool deferObjects = false;
  auto object = [&](unsigned task, SmallVector<char, 0> &&bytes) {
    std::lock_guard<std::mutex> lock(diagnostics);
    if (deferObjects) {
      completed[task].bytes = std::move(bytes);
      completed[task].emitted = true;
    } else {
      emitObject(context, task, bytes.data(), bytes.size());
    }
  };
  // As lld's --lto-emit-llvm: each task's optimized module, not its code.
  if (request.has(wire::EmitLlvm))
    config.PreCodeGenModuleHook = [&](unsigned task, const Module &module) {
      SmallVector<char, 0> bytes;
      raw_svector_ostream stream(bytes);
      WriteBitcodeToFile(module, stream);
      object(task, std::move(bytes));
      return false;
    };
  // As lld's --lto-emit-asm: each task's assembly.
  if (request.has(wire::EmitAsm)) {
#if LLVM_VERSION_MAJOR >= 18
    config.CGFileType = CodeGenFileType::AssemblyFile;
#else
    config.CGFileType = CGFT_AssemblyFile;
#endif
    config.Options.MCOptions.AsmVerbose = true;
  }
  std::string temps = request.temps.str();
  SmallVector<StringRef, 0> selectedTemps;
  request.save_temps_stages.split(selectedTemps, ',', -1, false);
  DenseSet<StringRef> saveTempsArgs(selectedTemps.begin(), selectedTemps.end());
  if (!temps.empty())
    if (auto e = config.addSaveTemps(temps + ".", true, saveTempsArgs)) return e;
  if (!temps.empty() && request.has(wire::StageWasmTemps)) {
    // Keep actual module identities in resolutions, indexes and the optimizer.
    // Only the save-temp filename lookup sees these link-owned private paths.
    std::map<std::string, std::string> paths;
    for (size_t i = 0; i < inputs.files.size(); ++i) {
      StringRef name = inputs.files[i]->getName();
      SmallString<256> path(sys::path::parent_path(temps));
      sys::path::append(path, "modules", std::to_string(i), sys::path::filename(name));
      paths.emplace(name.str(), path.str().str());
    }
    auto stage = [&](lto::Config::ModuleHookFn &hook) {
      if (!hook) return;
      hook = [saved = std::move(hook), paths](unsigned task, const Module &module) {
        auto path = paths.find(module.getModuleIdentifier());
        if (path == paths.end()) return saved(task, module);
        Module &mutableModule = const_cast<Module &>(module);
        std::string original = module.getModuleIdentifier();
        mutableModule.setModuleIdentifier(path->second);
        bool result = saved(task, module);
        mutableModule.setModuleIdentifier(original);
        return result;
      };
    };
    stage(config.PreOptModuleHook);
    stage(config.PostPromoteModuleHook);
    stage(config.PostInternalizeModuleHook);
    stage(config.PostImportModuleHook);
    stage(config.PostOptModuleHook);
    stage(config.PreCodeGenModuleHook);
  }
  bool indexOnly = request.has(wire::IndexOnly);
  bool imports = request.has(wire::EmitImports);
  std::unique_ptr<LinkedStream> linked;
  if (!request.linked_objects.empty())
    linked = std::make_unique<LinkedStream>([&](StringRef bytes) {
      std::lock_guard<std::mutex> lock(diagnostics);
      emit(context, 7, bytes.data(), bytes.size());
    });
  unsigned threads = request.threads;
  auto onIndex = [&](const std::string &name) {
    // LLVM may call from worker threads. Serialize callbacks into Rust; all
    // index notifications finish before generator.run returns.
    std::lock_guard<std::mutex> lock(diagnostics);
    if (request.has(wire::EmitIndexes)) emit(context, 2, name.data(), name.size());
  };
  auto backend = indexOnly
      ? lto::createWriteIndexesThinBackend(
#if LLVM_VERSION_MAJOR >= 20
          hardware_concurrency(threads),
#endif
          request.old_prefix.str(), request.new_prefix.str(),
          request.native_prefix.str(), imports, linked.get(), onIndex)
      : lto::createInProcessThinBackend(hardware_concurrency(threads), onIndex,
          request.has(wire::EmitIndexes), imports);
  unsigned partitions = request.partitions;
  auto &files = inputs.files;
  auto ownedGenerator = std::make_unique<lto::LTO>(std::move(config), backend, partitions);
  auto &generator = *ownedGenerator;
  // Rust has matched and validated resolutions against this exact input set.
  for (size_t i=0; i<files.size(); ++i) {
    std::vector<lto::SymbolResolution> resolutions;
    for (uint8_t bits : request.resolutions[i]) resolutions.push_back(resolution(bits));
    if (auto e = generator.add(std::move(files[i]), resolutions)) return e;
  }

  deferObjects = request.has(wire::ProcessLifetime) && !request.has(wire::Native)
      && threads != 1 && generator.getMaxTasks() > 1;
  if (deferObjects) completed.resize(generator.getMaxTasks());
  auto taskName = [&](unsigned task, const Twine &name) {
    if (request.has(wire::EmitAsm) || !temps.empty()) {
      std::string record = std::to_string(task) + '\0' + name.str();
      std::lock_guard<std::mutex> lock(diagnostics);
      emit(context, 8, record.data(), record.size());
    }
  };
  auto add = [&](unsigned task, const Twine &name) -> Expected<std::unique_ptr<CachedFileStream>> {
    taskName(task, name);
    return std::make_unique<ObjectStream>([&, task](SmallVector<char, 0> &&bytes) { object(task, std::move(bytes)); });
  };
  auto cachePath = request.cache.str();
  auto policy = parseCachePruningPolicy(request.cache_policy.str());
  if (!policy) return policy.takeError();
  FileCache cache;
  if (!cachePath.empty()) {
    auto c = localCache("bald ThinLTO", "bald-cache", cachePath,
      [&](unsigned task, const Twine &name, std::unique_ptr<MemoryBuffer> buffer) {
        taskName(task, name);
        std::lock_guard<std::mutex> lock(diagnostics);
        if (deferObjects) {
          completed[task].cached = std::move(buffer);
          completed[task].emitted = true;
        } else {
          auto bytes = buffer->getBuffer();
          emitObject(context, task, bytes.data(), bytes.size());
        }
    });
    if (!c) return c.takeError();
    if (coff) {
      auto wrapped = [original = std::move(*c)](unsigned task, StringRef key, const Twine &name)
          mutable -> Expected<AddStreamFn> {
        auto stream = original(task, key, name);
        if (!stream) return stream.takeError();
        if (!*stream) return AddStreamFn(); // A hit keeps LLVM's buffer path.
        return [create = std::move(*stream)](unsigned task, const Twine &name)
            -> Expected<std::unique_ptr<CachedFileStream>> {
          auto result = create(task, name);
          if (!result) return result.takeError();
          return std::make_unique<CoffCacheStream>(std::move(*result));
        };
      };
#if LLVM_VERSION_MAJOR >= 20
      cache = FileCache(std::move(wrapped), cachePath);
#else
      cache = std::move(wrapped);
#endif
    } else {
      cache = std::move(*c);
    }
  }
  if (auto e = generator.run(add, cache)) return e;
  // All LLVM workers have joined. Keep Rust object copies on the caller's
  // allocator magazine, rather than first-touching one per backend worker.
  for (unsigned task = 0; task < completed.size(); ++task) {
    auto &result = completed[task];
    if (!result.emitted) continue;
    auto bytes = result.cached ? result.cached->getBuffer()
        : StringRef(result.bytes.data(), result.bytes.size());
    std::lock_guard<std::mutex> lock(diagnostics);
    emitObject(context, task, bytes.data(), bytes.size());
    result = Completed{};
  }
  // Release cache mappings before pruning, including on Windows.
  completed.clear();
  if (!cachePath.empty())
    if (auto e = pruningError(pruneCache(cachePath, *policy))) return e;
  // As with Bald's ProcessLifetime owners, a one-shot CLI can let exit reclaim
  // the completed graph. It is unreachable afterward: all streams, callbacks,
  // cache writes and diagnostics have finished. Reusable embedded callers keep
  // normal destruction, including the repeated-call library tests.
  if (request.has(wire::ProcessLifetime)) (void)ownedGenerator.release();
  return Error::success();
}
BALD_EXPORT const char *bald_lto_version() { return LLVM_VERSION_STRING; }
BALD_EXPORT uint32_t bald_lto_abi_version() { return BALD_LTO_ABI_VERSION; }
// Consumes the InputFiles; Rust destroys the handle afterward, even on failure.
BALD_EXPORT uint32_t bald_lto_run_configured(
    const RunRequest *request, Inputs *inputs, void *context, Emit emit, EmitObject emitObject) {
  return report(run(wire::adapt(*request), *inputs, context, emit, emitObject), context, emit);
}

// Rust owns paths and files; LLVM only serializes the distributed skip marker.
BALD_EXPORT void bald_lto_skip_index(void *context, Emit emit) {
  SmallVector<char, 0> bytes;
  raw_svector_ostream stream(bytes);
  ModuleSummaryIndex index(false);
  index.setSkipModuleByDistributedBackend();
  writeIndexToFile(index, stream);
  emit(context, 0, bytes.data(), bytes.size());
}
