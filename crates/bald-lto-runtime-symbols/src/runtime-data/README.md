Runtime libcall membership is stored as packed text. Each `membership.txt` row
has a symbol name and a hexadecimal bitset; bit N selects profile line N in
`profiles.txt`. Zero masks deliberately exclude target-specific compiler names.
New profiles are appended, so existing bits never change.

Candidate names come from llvm-tblgen expansion of LLVM 22's
[RuntimeLibcalls.td](https://github.com/llvm/llvm-project/blob/ca7933e47d3a3451d81e72ac174dcb5aa28b59d1/llvm/include/llvm/IR/RuntimeLibcalls.td)
and RuntimeLibcallsImpl.td, plus five LLVM 23 additions
(`__safestack_unsafe_stack_ptr` and ARM's `__aeabi_uread4`/`uread8`/`uwrite4`/`uwrite8`).
The names are LLVM ABI identifiers (LLVM is Apache-2.0 WITH LLVM-exception).

Membership was measured with the pinned LLD 23.1.1: one lazy bitcode input
per candidate, no references, then `--trace --lto-emit-llvm --lto-O0 -r`
(COFF: lld-link `/lldemit:llvm /verbose`; Wasm: wasm-ld `--trace --lto-O0`),
with real target data layouts; only selected lazy inputs enter the set.
Microsoft/MinGW, wasm32/64 and Emscripten/WASI/unknown are measured
separately; Android and OpenHarmony ARM have their own profiles (their libc
and SafeStack ABIs differ from GNU/Linux). z/OS names starting with `@@` are
excluded: ELF version parsing aliases their empty base names. 32-bit
RISC-V/Fuchsia is omitted because the reference rejects it.

Regenerate, with an LLVM C library installed:

```
python3 scripts/generate-lto-runtime-membership.py --libllvm /usr/lib/llvm-18/lib/libLLVM.so.18.1
```

At link time Bald prefers `lto_runtime_lib_symbols_list` when that compiler
library is already loaded; these profiles supply target exclusions and
additions, and the fallback.
