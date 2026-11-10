# Audit 34 — LTOXARCH (LTO on targets other than x86-64)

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
| A34-LTOXARCH-01 | A | GNU mode: with LLVMgold as the loaded plugin, a clang fat LTO object (`-flto -ffat-lto-objects`) is linked from its machine code; GNU ld 2.44 lets LLVMgold claim it from `.llvm.lto`, so constructors run in a different order (any target; seen on x86-64 and aarch64) | crates/bald-elf-prepare/src/lib.rs (`fat::extract` only under `--fat-lto-objects`) | crates/bald/tests/audit34_ltoxarch.rs::gnu_llvmgold_claims_clang_fat_lto_objects_from_their_bitcode | failing |
| A34-LTOXARCH-02 | D | GNU mode, GCC LTO: an IR COMMON that a shared library's initialized definition overrides is reported to the plugin as `PREVAILING_DEF_IRONLY_EXP` (GNU ld 2.44: `RESOLVED_DYN`), so `lto1` addresses it PC-relatively and bald then refuses the AArch64 `-fPIE` link it binds to the library | crates/bald-lto-resolution/src/lib.rs `resolve_one` | crates/bald/tests/audit34_ltoxarch.rs::gnu_gcc_lto_common_overridden_by_an_initialized_library_definition_links_on_aarch64 | failing |
