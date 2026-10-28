// Remove rejected bodies before either full-LTO merging or ThinLTO importing.
// Non-prevailing alone can leave a body available for optimization, which is
// incorrect for non-ODR COMDATs selected by native section size/content.
#include "llvm/Analysis/ModuleSummaryAnalysis.h"
#include "llvm/Analysis/ProfileSummaryInfo.h"
#include "llvm/Transforms/IPO/FunctionImport.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Mangler.h"
static void discardValue(void *opaque, RunInputBytes name) {
  auto *value = static_cast<GlobalValue *>(opaque);
  if (name.size) value->setName(wire::view(name));
  if (!convertToDeclaration(*value)) value->eraseFromParent();
}
static Error discardComdats(size_t input,
    std::unique_ptr<lto::InputFile> &file,
    std::vector<std::unique_ptr<MemoryBuffer>> &buffers, void *policy, Rewrite rewrite) {
  LLVMContext context;
  auto &bitcode = file->getSingleBitcodeModule();
  auto info = bitcode.getLTOInfo();
  if (!info) return info.takeError();
  auto parsed = bitcode.parseModule(context);
  if (!parsed) return parsed.takeError();
  auto &module = **parsed;
  std::map<const Comdat *, std::string> names;
  Mangler mangler;
  for (auto &entry : module.getComdatSymbolTable()) {
    auto *leader = module.getNamedValue(entry.getKey());
    if (!leader || leader->hasLocalLinkage()) continue;
    SmallString<128> name;
    mangler.getNameWithPrefix(name, leader, false);
    names.emplace(&entry.getValue(), name.str().str());
  }
  // Alias membership can change when its aliasee is rewritten. Snapshot all
  // descriptors before invoking any mutations, including names and linkage.
  struct Value { GlobalValue *value; std::string group, name; bool local; };
  std::vector<Value> values;
  for (auto &value : module.global_values()) {
    auto group = names.find(value.getComdat());
    if (group != names.end())
      values.push_back({&value, group->second, value.getName().str(), value.hasLocalLinkage()});
    else if (!value.hasLocalLinkage() && !value.isDeclaration()) {
      SmallString<128> name;
      mangler.getNameWithPrefix(name, &value, false);
      values.push_back({&value, std::string("\0", 1) + name.str().str(), value.getName().str(), false});
    }
  }
  for (auto &value : values)
    if (rewrite(policy, input, {value.group.data(), value.group.size()},
                {value.name.data(), value.name.size()}, value.local, value.value, discardValue))
      return fail("Rust COMDAT rewrite callback failed");
  std::optional<ModuleSummaryIndex> summary;
  ProfileSummaryInfo profile(module);
  if (info->HasSummary) summary.emplace(buildModuleSummaryIndex(module, nullptr, &profile));
  SmallVector<char, 0> bytes;
  raw_svector_ostream stream(bytes);
  WriteBitcodeToFile(module, stream, false, summary ? &*summary : nullptr, true);
  auto buffer = MemoryBuffer::getMemBufferCopy(StringRef(bytes.data(), bytes.size()),
                                             bitcode.getModuleIdentifier());
  auto replacement = lto::InputFile::create(buffer->getMemBufferRef());
  if (!replacement) return replacement.takeError();
  buffers.push_back(std::move(buffer));
  file = std::move(*replacement);
  return Error::success();
}

BALD_EXPORT uint32_t bald_lto_inputs_discard(Inputs *inputs, size_t module,
    void *context, Emit emit, void *policy, Rewrite rewrite) {
  return report(discardComdats(module, inputs->files[module], inputs->buffers,
                              policy, rewrite), context, emit);
}
