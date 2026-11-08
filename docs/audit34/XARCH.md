# Audit 34 — XARCH (whole-program runtime differential testing, non-x86-64 ELF)

Method: random multi-file C programs (uint32 checksum; globals, pointer tables,
function-pointer tables, jump tables, weak/hidden/static functions, TLS incl.
over-aligned TLS, big BSS, string merging, optional 17 MiB padding sections
to force range-extension thunks), plus glibc C/C++ programs (exceptions,
vtables, thread_local with dynamic init, IFUNC, constructor priorities,
`__start_`/`__stop_`) on aarch64/riscv64 sysroots and an i386 dynamic mode
against /usr/lib32 glibc. Compiled with clang (freestanding `_start`/syscall
shims, own TLS setup and own static-PIE self-relocator) or the gcc cross
toolchains; linked by bald as `ld.lld` and as `ld`, and by LLD 23 / GNU ld;
run under qemu-user; outputs compared with a native x86-64 oracle build.
Targets: aarch64, riscv64, loongarch64, arm, thumb (armv4t..v8 mixes),
i386, ppc32, ppc64 (ELFv2), ppc64le (incl. pwr10 pcrel/TOC mixes), s390x,
sparc64; m68k only at -O0 (clang's m68k backend miscompiles above -O0).

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-XARCH-01 | Input sections after a range-extension thunk group lose their `sh_addralign` (shifted by the raw stub bytes); POWER10 `pli` then straddles a 64-byte line and traps; same on ARM veneers | wrong-output (medium) | `bald-layout-veneer/src/lib.rs` `Islands::apply` (+ `bald-veneer-calls` `group_bytes`) | `crates/bald/tests/audit34_xarch.rs::ppc64_sections_after_long_branch_stubs_keep_their_alignment`, `::arm_sections_after_veneers_keep_their_alignment` | failing |

## Coverage that came back clean

~2,000 random programs, each linked by bald in both personalities and by
the reference linkers, then run. Outside A34-XARCH-01, every bald output
gave the oracle checksum. The modes covered:

- static non-PIE with `-fno-pic`, `-fPIC` and `-fPIE` objects (GOT, TLS
  GD/LD/IE→LE relaxation);
- static PIE with a self-relocator, RELA and `-z pack-relative-relocs`;
- `--gc-sections`, `-z separate-code`, `--no-relax`;
- `ld -r` partial links, crossed between bald and LLD both ways;
- `--shuffle-sections` and `--icf=all`;
- RISC-V/LoongArch relaxation mixes;
- ppc64 TOC/pcrel mixes, ELFv1 and ELFv2;
- ARMv4t–v8 ARM/Thumb interworking, BE8 (`armeb`) and `aarch64_be`;
- AArch64 BTI/PAC enforced under `qemu -cpu max`;
- glibc PIE/non-PIE/static/static-pie/shared-library programs with C++
  exceptions, thread_local, IFUNC, init priorities and `__start_`/`__stop_`
  (aarch64, riscv64);
- i386 dynamic executables and libraries against the real ld.so.

Divergences that were not bald bugs:

- LLD 23 crashes or miscompiles on ppc32 relocatable (`-r`) inputs and on
  some pwr10 links;
- LLD 23 has unknown-relocation gaps (AArch64 543, SPARC 67/68, LoongArch 87);
- bald does no ppc64 TOC-indirect→direct relaxation, which GNU ld and LLD do.
  This is not a correctness issue.
- Thunk naming differs (bald's ARM ld.lld mode uses PI thunks where LLD uses
  ABS thunks).
- Rejections that are documented: BE32 ARM, and i386 `R_386_TLS_LDO_32`
  against another module's TLS (F1528).
