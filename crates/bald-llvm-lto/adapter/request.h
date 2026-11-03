// Rust supplies validated settings and ordered resolution bytes.
#include "abi.h"
namespace wire {
enum Flag : uint32_t { ProcessLifetime=2, Pic=4, DisableVerify=8,
  DebugPassManager=16, IndexOnly=32, EmitIndexes=64, EmitImports=128, Native=256,
  EmitLlvm=512, EmitAsm=1024, CSProfileGenerate=8192, PreserveRelocationModel=32768,
  StageWasmTemps=131072 };
struct Request {
  uint32_t flags, opt, cgo, threads, partitions;
  StringRef temps, linked_objects, cache, cache_policy, old_prefix,
      new_prefix, native_prefix, suffix_replace, dwo_dir, save_temps_stages, sample_profile, cs_profile, native_object;
  std::vector<StringRef> resolutions;
  bool has(Flag bit) const { return flags & bit; }
};
static StringRef view(RunInputBytes bytes) { return {bytes.data, bytes.size}; }
static Request adapt(const RunRequest &r) {
  Request q;
  q.flags=r.settings[0]; q.opt=r.settings[1]; q.cgo=r.settings[2];
  q.threads=r.settings[3]; q.partitions=r.settings[4];
  StringRef *strings[] = {&q.temps, &q.linked_objects, &q.cache, &q.cache_policy,
    &q.old_prefix, &q.new_prefix, &q.native_prefix, &q.suffix_replace, &q.dwo_dir, &q.save_temps_stages,
    &q.sample_profile, &q.cs_profile, &q.native_object};
  for (size_t i=0; i<13; ++i) *strings[i]=view(r.strings[i]);
  for (size_t i=0; i<r.resolutions.size; ++i) q.resolutions.push_back(view(r.resolutions.data[i]));
  return q;
}
}
