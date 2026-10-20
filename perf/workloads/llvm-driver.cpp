// The W6/W8 benchmark program: an opt+llc in one, linked statically against
// LLVM's own libraries (llvm-18-dev). Its link is a real, template-heavy C++
// release link of about 1,300 archive members, and it builds from this one
// file in seconds. scripts/bench-setup.sh compiles it and captures the link.
//
//   llvm-driver FILE.ll [TRIPLE]   optimize at -O2 and print assembly
//   llvm-driver --version          what the benchmark harnesses run
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Module.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/TargetParser/Host.h"

#include <cstring>

using namespace llvm;

// Three targets size the link close to the former C++ mold self-link; the
// matching component list is in bench-setup.sh.
#define DRIVER_TARGETS TARGET(X86) TARGET(AArch64) TARGET(RISCV)

int main(int argc, char **argv) {
  if (argc == 2 && std::strcmp(argv[1], "--version") == 0) {
    outs() << "llvm-driver (LLVM " << LLVM_VERSION_STRING << ")\n";
    return 0;
  }
  if (argc < 2) {
    errs() << "usage: " << argv[0] << " FILE.ll [TRIPLE]\n";
    return 2;
  }
#define TARGET(T)                                                              \
  LLVMInitialize##T##TargetInfo();                                             \
  LLVMInitialize##T##Target();                                                 \
  LLVMInitialize##T##TargetMC();                                               \
  LLVMInitialize##T##AsmPrinter();                                             \
  LLVMInitialize##T##AsmParser();
  DRIVER_TARGETS
#undef TARGET
  LLVMContext context;
  SMDiagnostic error;
  std::unique_ptr<Module> module = parseIRFile(argv[1], error, context);
  if (!module) {
    error.print(argv[0], errs());
    return 1;
  }
  std::string triple = argc > 2 ? argv[2] : sys::getDefaultTargetTriple();
  std::string message;
  const Target *target = TargetRegistry::lookupTarget(triple, message);
  if (!target) {
    errs() << message << "\n";
    return 1;
  }
  std::unique_ptr<TargetMachine> machine(target->createTargetMachine(
      triple, "generic", "", TargetOptions(), std::nullopt));
  module->setDataLayout(machine->createDataLayout());
  LoopAnalysisManager loops;
  FunctionAnalysisManager functions;
  CGSCCAnalysisManager cgscc;
  ModuleAnalysisManager modules;
  PassBuilder builder(machine.get());
  builder.registerModuleAnalyses(modules);
  builder.registerCGSCCAnalyses(cgscc);
  builder.registerFunctionAnalyses(functions);
  builder.registerLoopAnalyses(loops);
  builder.crossRegisterProxies(loops, functions, cgscc, modules);
  builder.buildPerModuleDefaultPipeline(OptimizationLevel::O2)
      .run(*module, modules);
  legacy::PassManager codegen;
  if (machine->addPassesToEmitFile(codegen, outs(), nullptr,
                                   CodeGenFileType::AssemblyFile)) {
    errs() << "the target cannot emit assembly\n";
    return 1;
  }
  codegen.run(*module);
  return 0;
}
