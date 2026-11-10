# Audit 34 (round 10) — FIXREGRESS7: regressions in fixes landed after FIXREGRESS6

Round 10 strict criteria: only (A) run-time divergences, (B) linker
crashes, (C) output a real consumer misreads, and (D) valid links refused
are counted.

Method (as FIXREGRESS–FIXREGRESS6): for the source-changing commits on main
after FIXREGRESS6's base (`8a565b92a7`) up to `8956e35152` — `cfda1ecd6e`
(PE resources), `b472526376` (PE incremental imports), `3e375755f9`
(omnibus ELF script/symbol/TLS/arch repairs: i386 TLS and GOT32X, lazy GNU
x86-64 TLS descriptors, AArch64/LoongArch IE→LE, RV32 PC-relative values,
ppc64 PIC absolute fields, partial-link CFI pruning, ...), `01620f150f`,
`d97809969b`, `b2f657f1ca`, `f6ebb044fe`, `f92b1bc851`, `9af75898e5`,
`bd6d745145`, `e6924b7a6a`, `918b3f60b0`, `cf5b70c055` — (1) run the
round-9 and nearby audit34 files against the shared debug binary (built
from `8956e35152`, 2026-11-09 19:27 UTC), (2) try each changed rule on
neighbouring inputs and RUN the result (native x86-64/i386, qemu-user for
AArch64, ARM, LoongArch, RISC-V, ppc64, wine for PE) against GNU ld 2.44
(Ubuntu cross binutils 2.44; 2.42 for native x86) and LLD 23.1.1, and (3)
probe the run-time/crash audit-34 repairs of the last three days with
neighbour inputs (other arch, personality, output kind).

Tests: `crates/bald/tests/audit34_fixregress7.rs` (e2e).

| ID | Title | Category | Severity | Location | Test | Status |
|----|-------|----------|----------|----------|------|--------|
| A34-FIXREGRESS7-01 | GNU mode x86-64 `-shared` (lazy binding): the new lazy `R_X86_64_TLSDESC` records (`.rela.plt`, `DT_TLSDESC_PLT/GOT`) name descriptors allocated in `.got`, inside `PT_GNU_RELRO`; GNU ld 2.44/2.42 put them in `.got.plt` after the jump slots, outside RELRO. glibc <= 2.33's lazy TLSDESC resolver rewrites the descriptor on first use, after RELRO is read-only: SIGSEGV. Regression from the A34-TLSLAYOUT-02 repair (`3e375755f9`) | A (run time on glibc <= 2.33) / C | crash | GOT placement of `bald-layout-dyn-options` `lazy_tlsdesc` descriptors (`GotEntry::TlsDesc` in `.got`); `bald-output-dyn-records/src/tls.rs` `write_lazy` | `audit34_fixregress7.rs::gnu_lazy_tls_descriptors_stay_outside_relro` | [fixed](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md) |
| A34-FIXREGRESS7-02 | GNU mode ARM: `R_ARM_ABS32`/`REL32`/`MOVW_ABS_NC`/`MOVT_ABS` (ARM and Thumb) against a Thumb function with an odd addend add the addend to the Thumb-bit address (`.word th+1` → `th+2`) instead of `(S + A) \| T` (GNU ld 2.44: `th+1`); `bx` to the word enters the function in ARM state (SIGBUS under qemu-arm). Pre-existing (LLD 23 behaves like bald), found probing the A34-TLSLAYOUT-07 repair's Thumb neighbours | A | wrong-output (run time) | `crates/bald-output-apply-arm/src/lib.rs` `apply` (`R_ARM_ABS32 \| R_ARM_TARGET1 => s + a` with `s` carrying the Thumb bit; REL32, MOVW/MOVT likewise) | `audit34_fixregress7.rs::gnu_arm_thumb_function_with_an_odd_addend_is_s_plus_a_or_t` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

Final verification on `15e53a1287db8943203a0333402ac1974db674c8`: FIXREGRESS7-01 passes the descriptor-placement/RELRO check. This is structural verification, with no runtime claim for glibc <= 2.33; [evidence](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md). FIXREGRESS7-02 remains open, and this neighbour does not enlarge the selected 100.

Both tests fail on `8956e35152` for the stated reason (run through
`/home/user/bald`: descriptor at 0x2128 inside RELRO [0x2000, 0x3000);
the ARM program dies with SIGBUS instead of exiting 42).

A34-FIXREGRESS7-01 cannot be demonstrated by running here: the host's
glibc 2.39 (like every glibc since 2.34) resolves TLS descriptors eagerly,
so the library runs (C/C++ with `-mtls-dialect=gnu2`, threads and
`dlopen`, plain, `-z now`, `-z ibtplt`, `-z ibt`, `--hash-style=sysv`:
identical output to GNU ld 2.42). Running an older glibc was not possible
in this environment. On glibc 2.10–2.33, `elf_machine_lazy_rel` points
each descriptor at `DT_TLSDESC_PLT` and `_dl_tlsdesc_resolve_rela_fixup`
later stores the resolved entry/argument into it.

## First checks on `8956e35152`

Round-9 files: `audit34_x86_64` 1/6, `audit34_fixregress6` 1/4,
`audit34_optcombo` 0/4, `audit34_machokinds` 0/10, `audit34_pearm64` 1/9,
`audit34_wasmfeat` 0/1 (their fixed entries are tested in unit crates or
pass elsewhere) — as recorded. Round-8
files unchanged (`audit34_aarch64` 0/12, `audit34_riscv` 0/8,
`audit34_minorarch` 0/7, `audit34_arm32` 2/5). `audit34_i386` now 10/10,
`audit34_leads`, `audit34_tlslayout`, `audit34_reloc` all pass.

## Repairs checked against neighbours (clean at run time)

- i386 TLS (A34-I386-01/-02/-08 and the `@gottpoff`/GD/LD/descriptor
  rewrites in `3e375755f9`): 28 accessors (GD direct/`nop`/indirect, IE,
  `@gotntpoff` with `addl`, `@gottpoff` with `subl` and `movl`,
  descriptors, LD) against an executable's own and a library's
  thread-locals, non-PIE and PIE, bald library with GNU executable and
  vice versa, ld.lld mode: run results equal GNU ld 2.42 / 2.44.
- A34-ELFIN-15 / A34-I386-04 (GOT32X relaxation): `movl/addl/subl/cmpl/
  testl x@GOT(%ebx)` of global and hidden `SHN_ABS`, `--defsym` and
  script symbols, local data, `call/jmp *f@GOT` to executable, hidden and
  library functions; non-PIE, PIE (ASLR off) and `-shared`: values equal
  GNU ld 2.44 (which itself asserts in `-shared`) and LLD 23.
- A34-TLSLAYOUT-02 descriptor PLT/resolver stub on modern glibc (see -01).
- AArch64 IE→LE (`local_ie`): C programs with GD/IE/LE/LD/trad TLS,
  default, `-no-pie`, `-static`, `-static-pie`, GNU and ld.lld modes under
  qemu-aarch64: equal to GNU ld 2.42 / LLD 23.
- LoongArch IE (`ld.d`/`ld.w` low halves, relaxed and `-mno-relax`,
  library and own thread-locals, non-PIE and PIE): equal to GNU ld 2.44 /
  LLD 23 under qemu-loongarch64.
- RV32 PC-relative values: `lla`/`call` across the 2 GiB wrap: run results
  equal GNU ld 2.42 / LLD 23 under qemu-riscv32.
- Partial-link CFI pruning (`-r`, `-r --gc-sections`, with
  `-ffunction-sections`, `-fPIC`, no async tables) of C++ exception code on
  x86-64, AArch64, RISC-V, final link by GNU ld: same output (GNU 2.42's
  own RISC-V `-r --gc-sections` output loses its `.eh_frame_hdr` and aborts).
- A34-TLSLAYOUT-07 neighbours: ARM-state `R_ARM_TLS_CALL` and Thumb
  `R_ARM_THM_TLS_CALL` descriptor sequences for `armv5te`, `armv6`,
  `armv6k`, `armv7-a` on arm926/arm1136/arm1176/cortex-a8: same results
  as GNU ld 2.44 (except -02, which the harness exposed).
- A34-RELOC-05 neighbours (negative and extreme TLS GOT, GD, LD, desc,
  TPOFF, DTPOFF addends, x86-64 and i386, exe/PIE/`-shared`, both
  personalities): no panic.
- A34-LAYOUT-01/-02/-03 neighbours (`-Ttext`, `-Tdata`, `-Tbss`,
  `--section-start` of `.rodata/.data.rel.ro/.tdata/.bss/.text`,
  `-Ttext-segment`, `--image-base`, huge page sizes, `-n`, `-N`, `-pie`,
  `-shared`, `-z separate-code`, binary output): errors, no panic.
- A34-FIXREGRESS2-05 neighbours (RELR of odd addresses on x86-64, i386,
  AArch64, GNU and ld.lld modes): odd words stay in RELA.
- A34-RELOCPACK-07 neighbours (sparc64, ppc64le, ppc32 `-shared`, local and
  global, symbol plus addend, `.data.rel.ro`): unaligned word-size types as
  GNU ld 2.44 (records against the null symbol where GNU names the section
  symbol; glibc computes `l_addr + addend` for both).
- A34-UNWIND-10 neighbours (clang `__builtin_unreachable` bodies,
  `_Unwind_Backtrace`): ld.lld mode with no ICF, `--icf=safe`,
  `--icf=all`, `--gc-sections`, and GNU mode: frame counts equal LLD 23 and
  GNU ld 2.42 respectively (LLD 23 itself loses the frames without ICF).
- A34-PEGNU-10 neighbours (`x.dll`, `x.ocx`, `x-1.2.dll` import libraries
  from `--out-implib`, x86-64 and i386 MinGW, run under wine): 321 as
  GNU ld.

## Re-run of older suites

`audit34_{elfdyn,archdyn,dsoin,gnuopts,lldopts,riscv,aarch64,minorarch,
ppc64,arm32,relocpack,unwind,layout,elfin,relax,fixregress,fixregress2,
fixregress3,fixregress4,pe,pegnu,pearm64,machokinds,wasmfeat,scriptlayout,
script3,scriptdyn,leads,symval,coffin,implib,i386,tlslayout,reloc,
x86_64,optcombo}`, `pe_resource_magic`, `audit5_pe`, `audit6_pe`,
`elf_dynamic_relaxation`, `elf_dso_notype_tls`, `audit_elf_arches`, `arm`,
`audit3_arches`, `audit11_arm_neighbors`, `elf_partial_cfi_ranges`, and the
unit suites of `bald-output-dyn-tables`, `bald-i386-tls`,
`bald-eh-frame-policy`, `bald-pe-resources`, `bald-macho-section-renames`,
`bald-wasm-parse`, `bald-resolve-dso-types`, `bald-layout-dyn-imports`,
`bald-pe-image-relocations`, `bald-args-parse-c`,
`bald-layout-relax-loongarch64`, `bald-output-apply-{riscv64,arm,i386}`,
`bald-reloc-scan-i386`, `bald-pe-section-placement`.

Every failure is one already recorded, except
`audit34_archdyn::ppc64_elfv1_non_pie_ifunc_data_word_uses_irelative`
(A34-ARCHDYN-08, recorded fixed): not counted, see below.

## Seen, not counted

- A34-ARCHDYN-08's test fails again on `8956e35152`: the ELFv1 non-PIE
  data word naming a local IFUNC now holds the address of its `.iplt`
  descriptor, which `R_PPC64_JMP_IREL` fills, instead of carrying
  `R_PPC64_IRELATIVE` itself (GNU ld 2.44). At run time this is correct:
  under qemu-ppc64 with glibc (ELFv1) the call through the word returns
  the right value, the neighbouring words are intact, and the word equals
  the TOC's `.tc m_ifn` address, non-PIE and PIE, as with GNU ld 2.44.
  The test's expectation is stale under the strict criteria.
- ld.lld mode accepts `R_386_TLS_IE_32` (LLD 23: "unknown relocation
  (33)"); the result runs correctly.
- sparc64 `-shared` refuses a misaligned `R_SPARC_UA32` against a local
  (GNU ld 2.44 writes a dynamic `R_SPARC_UA32`), and ppc32/ppc64 refuse
  `R_PPC_ADDR16`/`R_PPC64_ADDR16` words (GNU: dynamic `UADDR16`/`ADDR16`):
  narrow absolute addresses in a library, which glibc rejects as
  overflowing unless the library lands below 64 KiB / 4 GiB; outside the
  A34-RELOCPACK-07 rule (word-size records), pre-existing.
- x86-64/i386 RELR may hold even but misaligned words (as before); the
  loader's word store works on these targets.
