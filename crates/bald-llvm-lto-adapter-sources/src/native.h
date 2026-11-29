// Opaque LLVM inputs. Rust owns their lifetime and orchestrates compilation;
// LLVM objects and rewritten bitcode buffers never cross the C boundary.
struct Inputs {
  std::vector<std::unique_ptr<MemoryBuffer>> buffers;
  std::vector<std::unique_ptr<lto::InputFile>> files;
};
static lto::SymbolResolution resolution(uint8_t value) {
  lto::SymbolResolution r;
  r.Prevailing = value & 1;
  r.VisibleToRegularObj = (value >> 1) & 1;
  r.FinalDefinitionInLinkageUnit = (value >> 2) & 1;
  r.LinkerRedefined = (value >> 3) & 1;
  r.ExportDynamic = (value >> 4) & 1;
  return r;
}
static uint32_t report(Error error, void *context, Emit emit) {
  if (!error) return 0;
  auto message = toString(std::move(error));
  emit(context, 1, message.data(), message.size());
  return 1;
}
// The caller keeps the original bitcode alive until inputs_destroy, including
// failures. Declaration order ensures files die before their backing buffers.
BALD_EXPORT Inputs *bald_lto_inputs_create(const ModuleInput *modules, size_t count,
                                          void *context, Emit emit) {
  InitializeAllTargetInfos(); InitializeAllTargets(); InitializeAllTargetMCs();
  InitializeAllAsmPrinters(); InitializeAllAsmParsers();
  auto inputs = std::make_unique<Inputs>();
  for (size_t i=0; i<count; ++i) {
    auto buffer = MemoryBuffer::getMemBuffer(wire::view(modules[i].bytes),
                                            wire::view(modules[i].identifier), false);
    auto file = lto::InputFile::create(buffer->getMemBufferRef());
    if (!file) { report(file.takeError(), context, emit); return nullptr; }
    inputs->buffers.push_back(std::move(buffer));
    inputs->files.push_back(std::move(*file));
  }
  return inputs.release();
}
BALD_EXPORT void bald_lto_inputs_destroy(Inputs *inputs) { delete inputs; }
BALD_EXPORT uint32_t bald_lto_inputs_inspect(const Inputs *inputs, void *context, Inspect inspect) {
  const auto &files = inputs->files;
  std::vector<std::vector<NativeGroup>> groups(files.size());
  std::vector<std::vector<NativeSymbol>> symbols(files.size());
  std::vector<NativeFile> descriptors;
  auto bytes = [](StringRef s) -> RunInputBytes { return {s.data(), s.size()}; };
  for (size_t i=0; i<files.size(); ++i) {
    for (auto [name, kind] : files[i]->getComdatTable())
      groups[i].push_back({bytes(name), uint32_t(kind != Comdat::Any)});
    for (const auto &s : files[i]->symbols())
      symbols[i].push_back({bytes(s.getName()), s.isCommon() ? s.getCommonSize() : 0,
          s.getComdatIndex(), uint32_t(s.isUndefined()) | (uint32_t(s.isWeak()) << 1) |
          (uint32_t(s.isCommon()) << 2) | (uint32_t(s.isUsed()) << 3) |
          (uint32_t(Triple(files[i]->getTargetTriple()).isOSBinFormatCOFF()) << 4)});
    descriptors.push_back({{groups[i].data(), groups[i].size()}, {symbols[i].data(), symbols[i].size()}});
  }
  return inspect(context, descriptors.data(), descriptors.size());
}
