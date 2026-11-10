# Audit 34 (round 16) — RELRO extents and segment permissions, every back end (RELROALL)

Repair update (2026-11-10): the filed round-16 findings below are addressed;
see [repair details and rebuilt validation](round16-repairs.md). Discovery
statuses and older coverage notes describe their original baselines.

Round 16 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

Method. References: GNU ld 2.44 (Ubuntu `binutils-*-linux-gnu`
2.44-3ubuntu1.3) for 17 back ends — x86-64, i386, AArch64 LE/BE, ARM/armeb
(`--be8`), RISC-V 64/32, ppc64le, ppc64 ELFv2 BE, ppc64 ELFv1, ppc32
(secure-PLT objects), s390x, LoongArch 64, sparc64, m68k, SuperH — and LLD
23.1.1 (`target/reference-lld/*/ld.lld`) for the 14 of them it links. bald
was the shared debug build of 3dee9e1b84. Each case links an assembler
program (GOT references, a PLT call into a shared library for the dynamic
kinds, `.data.rel.ro`, `.init_array`/`.fini_array`, `.tdata`/`.tbss`,
`.data`, `.data1`, `.sdata`, `.sbss`, `.bss`, an orphan writable `.wtab`,
`.toc`/`.got2` where they exist) with the reference and with bald (as `ld`
or `ld.lld`), and classifies every writable allocated section and every
lazy `JUMP_SLOT`/`JMP_SLOT` as writable or protected at run time (in a
`PF_W` PT_LOAD and outside PT_GNU_RELRO with glibc's rounding: start and end
rounded down to the page; 8 KiB pages on sparc64; also 64 KiB with
`-z common-page-size=0x10000 -z max-page-size=0x10000`). A section writable
in the reference but protected in bald's output is flagged, as is a refused
link. Matrix: {exe, pie, shared, static, static-pie} x {`-z relro`,
`-z norelro`} x {lazy, `-z now`} x {`-z separate-code`,
`-z noseparate-code`} x layout source:
1. the built-in layout (no `-T`), also with `-z max-page-size=0x10000` and
   with both page sizes 64 KiB (GNU and LLD; 17 + 14 targets);
2. `-T` of `ld --verbose` for the same options, and (30 per target) `-T` of
   the `--verbose` script of every other output kind and of `-z now`,
   `-z norelro`, `-z separate-code`, `-z noseparate-code` defaults, i.e.
   a dumped script reused with different options (20,400 links);
3. `SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT BEFORE|AFTER <statement>`
   for every data-segment statement of the matching 2.44 script (~27,000
   links);
4. full user scripts: 78 edits per `--verbose` script (`DATA_SEGMENT_RELRO_END`
   removed or moved after `.data`/`.got`/`.dynamic`/`.data.rel.ro`/
   `.got.plt`/`.bss`/`.tdata`/`.init_array`; `.got`, `.got.plt`, `.data`,
   `.dynamic`, `.data.rel.ro`, `.bss`, `.init_array`, `.toc`, `.sdata`,
   `.plt`, `.got2`, `.tdata`, `.tbss` moved after other statements; a
   writable `.w` before/after each of them and around
   `DATA_SEGMENT_ALIGN`/`RELRO_END`; `DATA_SEGMENT_ALIGN` replaced by a plain
   page `ALIGN`; ~28,000 links), and 240 hand-written scripts per target
   (no page alignment / plain `ALIGN` / `DATA_SEGMENT_ALIGN` +
   `DATA_SEGMENT_RELRO_END` at each of 14 positions, a writable section at
   each of 15 positions), against GNU (17 targets, 40,800 links) and LLD
   (14 targets, 33,600 links);
5. copy relocations: a library's writable and read-only objects referenced
   by absolute/PC-relative code from non-PIE and PIE executables (the copy
   of the writable one must stay writable), GNU and LLD.
Runtime oracle: glibc C programs (`gcc -B`) that fork a child per object
and store into it (`.data`, `.bss`, orphan `.wtab`, `.data1`, a
`.data.rel.ro` pointer, an `.init_array` slot), reporting writable or
SIGSEGV, then write and print every value: x86-64 native, AArch64 and
RISC-V 64 under qemu-user with Ubuntu glibc 2.39 (four executable kinds x
relro x now x separate-code x {built-in, `-T --verbose`, 7 `INSERT`s}: 288
cases per target against GNU, 32 per target against LLD). Every outcome
matched. The ARM crash below was confirmed with qemu-arm and Ubuntu's armhf
glibc 2.39 ld.so.

Tests: `crates/bald/tests/audit34_relroall.rs`,
`crates/bald-layout-script-order/tests/relroall_got_plt_anchor.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-RELROALL-01 | GNU mode x86-64 / i386 `-z norelro -z now -z noseparate-code`: `INSERT BEFORE/AFTER .got.plt` refused (".got.plt not found for insert", every output kind); GNU ld 2.44 picks its `.got.plt`-less `-z now` script on the five separate-`.got.plt` targets only for `-z relro` or `-z separate-code`, so it links and the glibc program prints `13` (PIE and non-PIE). bald also ignored `-z separate-code` on AArch64/RISC-V/LoongArch (accepted where GNU refuses) | D (valid link refused) | `crates/bald-layout-script-order/src/lib.rs` `insert_order` | `a34_relroall_01_gnu_x86_norelro_now_noseparate_code_insert_at_got_plt_links`, `a34_relroall_01_gnu_norelro_now_noseparate_code_keeps_got_plt_anchor` | fixed (unit test passes; e2e test fails on the pre-fix shared binary, passes once bald is rebuilt) |
| A34-RELROALL-02 | GNU mode ARM / armeb, lazy binding, a full script with a `.got.plt` statement after `DATA_SEGMENT_RELRO_END` (the x86/AArch64 default-script shape: `.got : { *(.got) *(.igot) } . = DATA_SEGMENT_RELRO_END (0, .); .got.plt : { *(.got.plt) *(.igot.plt) }`): bald folds the PLT header and `R_ARM_JUMP_SLOT` slots into its `.got` output whatever the script says, so the slots end up inside PT_GNU_RELRO (slot 0x2fffc, RELRO 0x2ff60..0x30000) and ld.so's lazy-binding store faults: the assembler program calling `f` from a shared library through the PLT gets SIGSEGV under qemu-arm with glibc 2.39's ld.so, while GNU ld 2.44 keeps the slots in `.got.plt` (writable) and its program exits 13 (`-z now` programs exit 13 in both). PIE, non-PIE and shared outputs | A (crash) | `crates/bald-layout-dyn/src/sections.rs` (`arm_got` ignores the script) and `crates/bald-layout-dyn-plt/src/lib.rs` `configure_plt_relocations` (`table_name` `.got`) | `a34_relroall_02_gnu_arm_script_got_plt_statement_keeps_lazy_slots_writable` | failing |

Counted: 2 distinct strict-criteria bugs (1 A: A34-RELROALL-02; 1 D:
A34-RELROALL-01, fixed).

Clean (bald gives every section the reference's run-time writability):
the built-in layout of all 17 GNU back ends and 14 LLD targets, every
output kind and option combination (also with 64 KiB pages); `-T` of
`ld --verbose`, matched or reused with other options; hand-written full
scripts against GNU (except -02) and LLD; copy relocations; the runtime
probe matrix.

Still failing, not counted (the IDs this round was asked to re-check):
- A34-INSERTRUN-07 (ARM static `INSERT AFTER .got`): passes (fixed).
- A34-INSERTRUN2-04 (sparc64 `INSERT AFTER .got` lazy / `BEFORE .data`
  `-z now`): still fails — static and non-PIE, both separate-code settings.
- A34-INSERTRUN3-01 (SuperH `INSERT BEFORE/AFTER .got`): still fails, every
  output kind, lazy and `-z now`.
- A34-INSERTRUN3-02 (ppc64): the `INSERT BEFORE .plt` part now keeps `.w`
  writable; `INSERT BEFORE/AFTER .tocbss` still puts `.w` in RELRO (ELFv1,
  ELFv2 LE/BE, every kind).
- A34-INSERTRUN3-05 (m68k `INSERT AFTER .got`, lazy): still fails.
- A34-INSERTRUN3-07 (`.tbss` + `ALIGN` before `.data`): still fails (RISC-V
  static: `.w` 0x12048, RELRO 0x11ff0..0x13000; GNU 0x12000 writable).
- A34-SCRIPTRUN2-04 (ppc64 `-z now` `INSERT BEFORE .data`): passes.
- A34-INSERTRUN3-03 (ppc32 `.branch_lt` anchor refused): still fails.

Not counted:
- Static (non-PIE) links: bald makes a GOT that nothing relocates at run
  time read-only (`SHF_ALLOC` only, in the read-only segment) where GNU keeps
  it writable (i386, RISC-V, s390x, ppc*, m68k, SuperH with `-z norelro`;
  in RELRO on ARM/sparc64/m68k/SuperH); deliberate
  (`crates/bald-layout-dyn-got` `configure_got_section`), IRELATIVE slots go
  to a writable `.igot`; a RISC-V/AArch64 static glibc program with IFUNCs,
  TLS and `-z norelro` runs and prints the same values.
- Linker-made GOT words that only the loader writes before
  `mprotect` (GOT headers, `-z now` jump slots, sparc64/m68k/SuperH `.got`)
  protected in bald but not in GNU: hardening only.
- GNU dropping PT_GNU_RELRO because an `INSERT`ed writable section lands in
  the text segment (one RWX PT_LOAD): the class INSERTRUN/INSERTRUN2 left
  uncounted.
- x86-64 static, `-T` of an edited `--verbose` script with a writable
  section placed between `DATA_SEGMENT_RELRO_END (SIZEOF (.got.plt) >= 24 ?
  24 : 0, .)` and `.got.plt` (or `.got.plt` moved): GNU 2.44 relaxes even
  plain `R_X86_64_GOTPCREL` `mov` to `lea`, so it has no GOT and no
  `.got.plt` and the offset is 0; bald keeps the GOT and a 24-byte
  `.got.plt`, so the section lands in RELRO. With a GOT that cannot be
  relaxed (`movabs $x@GOT`) GNU lays it out exactly as bald. A relaxation
  difference on non-default (`-mrelax-relocations=no`) objects.
- LLD mode ppc64 hand-written scripts that end RELRO after `.bss`: LLD's
  orphan `.toc` lands past the rounded-down RELRO end by layout luck; `.toc`
  holds load-time constants.
- Outside the area: GNU mode ppc32 PIE with absolute (`lis`/`@ha`)
  references to shared data refused ("unsupported-feature") where GNU
  emits text relocations; ld.lld mode PIE with absolute references to
  shared data refused where LLD 23 links a copy relocation into a PIE whose
  absolute code addresses are not relocated (LLD's output is broken under
  ASLR).
