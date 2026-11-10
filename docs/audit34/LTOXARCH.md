# Audit 34 — LTOXARCH (LTO on targets other than x86-64)

Repair update (2026-11-10): the filed round-16 findings below are addressed;
see [repair details and rebuilt validation](round16-repairs.md). Discovery
statuses and older coverage notes describe their original baselines.

Round 16 strict criteria.

Method: random multi-file C and C++ programs (2–6 files) with a random
subset compiled with clang 18 `-flto`, `-flto=thin` or
`-flto -ffat-lto-objects`, or GCC 13/14 cross `-flto` (with and without
`-ffat-lto-objects`), mixed with clang/GCC native objects; archives with IR
members, `-r` with bitcode, `-shared` LTO libraries (with `local: *`
version scripts, `-Bsymbolic(-functions)`, `-z now`), static, static-PIE,
PIE and non-PIE executables, `--gc-sections`, `--export-dynamic`; features:
cross-file function pointers between IR and native code, TLS (incl. GCC
`-mtls-dialect=trad|desc|gnu2`), IFUNC, weak/strong definitions and weak
undefined references, COMMON blocks of differing size and alignment,
prioritised and plain constructors with an order log, destructors, C++
COMDAT inline/template statics, vtables, exceptions. Per-file target
variants (ARM `-mthumb`/`-marm`, `-mlong-calls`; AArch64
`-mbranch-protection`, outline atomics; RISC-V `-mno-relax`, `medany`/`medlow`;
ppc64le `-mlongcall`, `-fno-plt`, `-mcpu=power8/9`, code models; s390x
`-march`, `-mbackchain`). Linked by bald in the GNU personality against GNU
ld 2.44 cross (Ubuntu `binutils-*-linux-gnu` 2.44-3ubuntu1.3) with LLVMgold
18 / the cross `liblto_plugin`, and in the ld.lld personality against LLD
23.1.1, all through the compiler drivers, then run under qemu-user with
Ubuntu glibc 2.39 cross sysroots and compared value by value (each printed
value on its own line, not a checksum).

| ID | Cat | Title | Location | Test | Status |
|----|-----|-------|----------|------|--------|
| A34-LTOXARCH-01 | A | GNU mode: with LLVMgold as the loaded plugin, a clang fat LTO object (`-flto -ffat-lto-objects`) is linked from its machine code; GNU ld 2.44 lets LLVMgold claim it from `.llvm.lto`, so constructors run in a different order (any target; seen on x86-64 and aarch64) | crates/bald-elf-prepare/src/lib.rs (`fat::extract` only under `--fat-lto-objects`) | crates/bald/tests/audit34_ltoxarch.rs::gnu_llvmgold_claims_clang_fat_lto_objects_from_their_bitcode | failing at 3dee9e1b84; repair a2ed5ef53f landed meanwhile (not re-run here on a rebuilt binary) |
| A34-LTOXARCH-02 | D | GNU mode, GCC LTO: an IR COMMON that a shared library's initialized definition overrides is reported to the plugin as `PREVAILING_DEF_IRONLY_EXP` (GNU ld 2.44: `RESOLVED_DYN`), so `lto1` addresses it PC-relatively and bald then refuses the AArch64 `-fPIE` link it binds to the library | crates/bald-lto-resolution/src/lib.rs `resolve_one` | crates/bald/tests/audit34_ltoxarch.rs::gnu_gcc_lto_common_overridden_by_an_initialized_library_definition_links_on_aarch64 | failing |

Clean under strict criteria (no bald-only run-time divergence), about 2,600
compared programs: aarch64 ≈ 900 (C and C++), arm/thumb ≈ 300, riscv64 250,
ppc64le 250, s390x ≈ 400, i386 ≈ 330, loongarch64 ≈ 330, ppc64 ELFv1 (GNU
personality only: LLD 23 has no ELFv1) ≈ 120. Where the reference link
failed or the reference program crashed, the same sources were rebuilt
without LTO and linked by the reference, by the other reference, and by
bald, and compared (ignoring constructor order and weak-function choice,
which LTO legitimately changes). Also checked by hand: `-fno-pie`/`-fPIE`
IR in `-pie`/`-no-pie`/`-static` links and `-fno-pic` IR in `-shared`
(relocation model taken from the output type, as LLVMgold/LLD do) on
aarch64, arm, riscv64, ppc64le, i386, s390x; `-mllvm -code-model=large`,
`--plugin-opt=-code-model=`, `-plugin-opt=mcpu=`, `--lto-O0` and
`--plugin-opt=O0` in both personalities (AArch64 code inspected); e_machine,
e_flags (ARM EABI5 hard-float, RISC-V double-float, ppc64 ELFv1/v2,
LoongArch) of bitcode-only `-shared` links without `-m`; IR-defined
libcalls (`memcpy`, `__aeabi_memcpy*`) in bitcode archives (GNU: not
extracted before LTO; ld.lld: extracted, as LLD 23); GCC fat objects in both
personalities and with `--fat-lto-objects`; `-fembed-bitcode` objects (not
claimed, as GNU ld 2.44); AArch64 BTI/PAC/GCS property notes of LTO
`-shared` outputs.

Not counted:
- Reference failures: GNU ld 2.44 arm + LLVMgold 18 dynamic links abort
  (BFD internal error, elfcode.h:224; static links work); LLD 23 ARM PIE /
  `-shared` LTO programs and s390x static-PIE programs with IFUNCs (also
  without LTO) segfault; GNU ld 2.44 ppc64le static/PIE LTO IFUNC calls and
  ppc64 ELFv1 PIE/`-shared` IFUNCs return garbage; s390x GNU PIE/static-PIE
  GCC-LTO programs with IFUNCs segfault; LLD 23 rejects clang-18 ppc64le
  `-fPIC` IR in `-shared` (`R_PPC64_REL16_HA` against `.TOC.`), and its LLVM
  23 back end turns clang-18 ppc64 BE IR into ELFv2 code.
- GNU ld 2.44 + GCC LTO keeps an executable COMMON at the IR size when a
  shared library (or a larger native/IR COMMON) defines it larger (writes
  past the end); bald uses the larger size, as GNU ld does without LTO.
  Likewise LLD 23 / GNU ld 2.44 sometimes drop a larger COMMON alignment
  after LTO while bald keeps it (and vice versa on s390x GCC IR): differing
  `aligned` attributes across translation units are undefined behaviour.
- Documented: i386 `R_386_TLS_LE` and s390x PC-relative references to
  preemptible symbols in `-shared` are refused (GNU ld writes text
  relocations); bald's GNU-mode GCS "shared library lacks the property"
  warnings without `-z gcs` are diagnostics only.
