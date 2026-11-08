Runtime libcall membership is stored as packed text. Each `membership.txt` row
has a symbol name and a hexadecimal bitset; bit N selects profile line N in
`profiles.txt`. Zero masks deliberately exclude target-specific compiler names.
No per-symbol pointers or dynamic relocations are required by this data.

The candidate names were expanded with llvm-tblgen from LLVM 22's
[RuntimeLibcalls.td](https://github.com/llvm/llvm-project/blob/ca7933e47d3a3451d81e72ac174dcb5aa28b59d1/llvm/include/llvm/IR/RuntimeLibcalls.td)
and RuntimeLibcallsImpl.td. Five additions from pinned LLVM 23's
[RuntimeLibcalls.td](https://github.com/llvm/llvm-project/blob/1b9c0d5ff9bbe7634aead059efe6b11a7eeba145/llvm/include/llvm/IR/RuntimeLibcalls.td)
are also included: `__safestack_unsafe_stack_ptr` and the four ARM unaligned
`__aeabi_uread4`/`__aeabi_uread8`/`__aeabi_uwrite4`/`__aeabi_uwrite8` helpers.
Their membership was re-probed across all 156 original profiles, including COFF and
Wasm, with `memcpy` and an unknown name as positive/negative controls.
The names are LLVM ABI identifiers; LLVM source is
under Apache-2.0 WITH LLVM-exception. Actual membership was measured with the
repository's pinned LLD 23.1.1: one lazy bitcode input per candidate, no references,
then `--trace --lto-emit-llvm --lto-O0 -r`. Only selected lazy inputs enter the set. COFF profiles use real target data
layouts and lld-link `/lldemit:llvm /verbose` with one archive member per
candidate. Microsoft and MinGW profiles remain separate. Wasm profiles use
wasm-ld `--trace --lto-O0` with real target data layouts and one archive
member per candidate; wasm32/64 and Emscripten/WASI/unknown are measured
separately. z/OS names starting
with `@@` are excluded from these profiles: ELF version parsing aliases their
empty base names and cannot measure them with the ELF probe.
LLVM <=21's two ARM half-conversion ABI names are added only to ARM profiles.
32-bit RISC-V/Fuchsia is omitted because the reference rejects that combination.

Seventeen Android profiles are appended after the original 156 profiles, one
for each existing ELF architecture. Every candidate's Android membership was
measured with the same pinned LLD 23; all original 156 low-order bits remain
unchanged. Android ARM uses AEABI names, and Android profiles retain their
own SafeStack and libc ABI rather than the generic GNU/Linux profile.
Compiler architecture aliases and OS/API version suffixes select these
canonical profiles without adding per-symbol pointers or dynamic relocations.

OpenHarmony ARM has one further appended profile, `armv7-unknown-linux-ohos`.
Its 473 names were measured with the same pinned LLD 23 and all 2,729 candidates.
It uses AEABI helpers but excludes GNU/Linux's three `sincos` names and Android's
`__safestack_pointer_address`; no earlier profile's membership bits change.

Regenerate, with an LLVM C library installed for this development step:

```
python3 scripts/generate-lto-runtime-membership.py --libllvm /usr/lib/llvm-18/lib/libLLVM.so.18.1
```

At link time, Bald uses the stable `lto_runtime_lib_symbols_list` only when that
compiler library is already loaded. These profiles supply target exclusions and
additions, and the fallback when no such library is present. Links without selected IR never
read or query this data.
