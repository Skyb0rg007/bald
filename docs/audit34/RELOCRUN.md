# Audit 34 — RELOCRUN (round 11 strict criteria)

Round 11 strict criteria (same as round 10): only (A) wrong run-time
behaviour, (B) linker crash, (C) output a real consumer rejects, (D) valid
link refused.

Method: a generator of random-but-valid assembly programs per target
(`_start` + raw syscalls, no libc) that exercise rarely emitted relocation
types with negative, large and odd addends against local labels, globals in
other objects, section symbols, merged-string labels, far symbols behind
large PROGBITS/NOBITS padding, absolute symbols and weak undefined symbols,
from code and from `.data`/`.rodata`/`.data.rel.ro`. Each probe recomputes
the expected value through an independent addressing path at run time and
marks a byte; the program writes the marks. Every program is assembled with
GNU as 2.44 (clang for the ARM/Thumb near-literal forms), linked by bald as
`ld` and as `ld.lld` and by GNU ld 2.44 and LLD 23 as static exe, PIE (run
through the target's ld.so), shared library + driver, and `-r` then final
link, and run natively or under qemu-user.

| ID | Cat | Title | Severity | Location | Test | Status |
|----|-----|-------|----------|----------|------|--------|
| A34-RELOCRUN-01 | B | GNU-mode static link with an undefined weak symbol panics (index out of bounds) when no `.symtab` is written: `-s`, or the stripped stub-sizing retry of a large output (ARM with 8 MiB of `.text`; AArch64 and ppc64 with a 5 GiB NOBITS section) without `-s`. Regression from `3e375755f9` | crash | `crates/bald-layout-assign-records/src/lib.rs` `apply_locality` (omitted-weak loop indexes an empty `records`) | `crates/bald/tests/audit34_relocrun.rs::gnu_strip_all_with_an_undefined_weak_symbol_links_and_runs` | fixed (bounds guard; test failed on `7541a69b0b`) |
| A34-RELOCRUN-02 | D | GNU mode refuses `R_PPC64_REL16DX_HA` (246, `addpcis rT, (sym-.)@ha`, POWER9) that GNU ld 2.44 links (program runs, exit 42). ppc32 `R_PPC_REL16DX_HA` is missing as well (not counted separately) | build break | `bald-reloc-scan-ppc64` / `bald-output-apply-ppc64` (no arm; "relocation type 246 ... is not supported") | `crates/bald/tests/audit34_relocrun.rs::gnu_ppc64_rel16dx_ha_addpcis_links_and_runs` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-RELOCRUN-03 | D | GNU mode refuses the absolute 34-bit prefixed-immediate family, e.g. `R_PPC64_D34` (128, `pli rT, sym`, POWER10), that GNU ld 2.44 links (program runs, exit 42); `D34_LO`/`D34_HI30`/`D34_HA30`/`ADDR16_HIGHER34`... likewise absent | build break | `bald-reloc-scan-ppc64` / `bald-output-apply-ppc64` (no arm; "relocation type 128 ... is not supported") | `crates/bald/tests/audit34_relocrun.rs::gnu_ppc64_d34_pli_links_and_runs` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-RELOCRUN-04 | D | ld.lld mode LoongArch: a `GOT_PC_HI20`/`GOT_PC_LO12` load of a non-preemptible symbol beyond the 32-bit `pcalau12i` reach (behind 5 GiB of NOBITS) is refused ("out of range") instead of staying a GOT load as in LLD 23 (program runs, exit 42). Regression from the A34-LLDOPTS-09 repair | build break | `crates/bald-output-apply-loongarch64/src/lib.rs` `apply` (`R_LARCH_GOT_PC_HI20 if rebase_got && (lld_got_low.is_some() \|\| pcala_reaches(..))`) | `crates/bald/tests/audit34_relocrun.rs::lld_loongarch_got_load_of_a_far_symbol_stays_a_got_load` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-RELOCRUN-05 | A | GNU mode i386 non-PIE: a `.data` word (`R_386_32`) naming a shared library's function while code takes its address PC-relatively (`R_386_PC32`) stays a dynamic `R_386_32` the loader binds to the library's function, but the PC32 resolves to a non-canonical PLT entry: the two addresses of the function differ (exit 1). GNU ld 2.44 resolves the word to the PLT entry, LLD 23 makes the entry canonical (both exit 42); x86-64 is correct | wrong-output (run time) | `crates/bald-reloc-scan-i386/src/lib.rs` `pc32_import` (`Pc32::Plt`) + the absolute-word path | `crates/bald/tests/audit34_relocrun.rs::gnu_i386_data_pointer_to_a_library_function_equals_its_pc_relative_address` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

Category summary: 1 A (failing), 1 B (fixed), 3 D (failing). No category C
bug was found.

## Coverage that came back clean

About 9,000 program links per linker (14 targets, 30–150 seeds each per
mode). Targets and the relocation families the generator exercised:

- x86-64 (also with `-mrelax-relocations=no` + `--no-relax`): `8/16/32/32S/64`,
  `PC8/PC16/PC32/PC64`, `GOTPC32/GOTPC64`, `GOTOFF64` (code and data),
  `GOT32/GOT64/GOTPLT64`, `GOTPCREL`/`GOTPCRELX`/`REX_GOTPCRELX` in `mov`,
  `movl`, `call *`, `jmp *` and every relaxable ALU form (`add/sub/and/or/xor/
  adc/sbb/cmp/test/imul`), `GOTPCREL64`, `PLT32` in data, `PLTOFF64`,
  `SIZE32/SIZE64`.
- i386 (also no-relax): `8/16/32`, `PC8/PC16/PC32`, `GOTOFF` (code, data),
  `GOTPC`, `GOT32`/`GOT32X` (with and without base register, ALU forms),
  `PLT32`, `SIZE32`.
- AArch64: `ABS16/32/64`, `PREL16/32/64`, `MOVW_UABS_G0..G3(_NC)`,
  `MOVW_SABS_G0..G2` (MOVN/MOVZ flips), `MOVW_PREL_G1..G3(_NC)`, `ADR_PREL_LO21`,
  `ADR_PREL_PG_HI21(_NC)`, `ADD_ABS_LO12_NC`, `LDST8..128_ABS_LO12_NC`,
  `LD_PREL_LO19` (`ldr`, `ldrsw`), `TSTBR14`, `CONDBR19`, `JUMP26`, `CALL26`
  (incl. `+4` into a function), `ADR_GOT_PAGE`/`LD64_GOT_LO12_NC`,
  `LD64_GOTPAGE_LO15`, `LD64_GOTOFF_LO15`, `MOVW_GOTOFF_G0/G1`.
- ARM/Thumb (gas and clang objects): `ABS8/16/32`, `REL32`, `MOVW_ABS_NC/
  MOVT_ABS`, `MOVW_PREL_NC/MOVT_PREL` and Thumb forms, `ALU_PC_G0_NC/G1_NC/G2`,
  `LDR_PC_G2`, `LDRS_PC_G2`, `LDR_PC_G0`, `ALU_PC_G0`, `LDRS_PC_G0`,
  `THM_PC12`, `THM_ALU_PREL_11_0`, `GOTOFF32`, `BASE_PREL`, `GOT_BREL`,
  `GOT_PREL`, `TARGET1`, `TARGET2`, `CALL`/`JUMP24`/`THM_CALL`/`THM_JUMP24`/
  `THM_JUMP19` with ARM<->Thumb interworking.
- RISC-V 64 and 32 (relax and `--no-relax`): `HI20/LO12_I/LO12_S`,
  `PCREL_HI20/LO12_I/LO12_S` (loads and stores), `GOT_HI20`, `ADD/SUB8..64`,
  `SET_ULEB128/SUB_ULEB128` across relaxed calls and alignment, `32_PCREL`,
  `CALL_PLT`, `JAL`, GP relaxation.
- LoongArch64: `ABS_HI20/LO12/64_LO20/64_HI12`, `PCALA_HI20/LO12`,
  `PCALA64_LO20/HI12`, `GOT_PC_HI20/LO12`, `GOT64_PC_LO20/HI12`,
  `GOT_HI20/LO12/64_*`, `PCREL20_S2`, `B16/B21/B26`, `CALL36`, `ADD/SUB8..64`,
  `ULEB128` across relaxed sequences.
- ppc64 ELFv2 (LE all modes, BE static): `ADDR16_HIGHEST/HIGHER(A)/HIGH(A)/
  HA/LO/LO_DS`, `ADDR16`, `ADDR32/64`, `REL16/REL32/REL64`, `REL16_HA/LO`,
  `TOC16_HA/LO/LO_DS`, `GOT16_HA/LO_DS`, `REL14`/`REL24` (incl. weak near
  definitions), `PCREL34` (`pla`, `plbz`, `pld`), `GOT_PCREL34`.
- ppc32: `ADDR16_HA/HI/LO`, `ADDR16/32`, `REL16_HA/LO`, `REL32`, `REL24`/
  `REL14` calls, `PLTREL24`, `GOT16`, `GOT16_HA/LO`.
- s390x: `8/16/32/64`, `12`, `20`, `PC32/PC64`, `PC32DBL` (`larl`, every
  `*rl` load), `PC16DBL`/`PC32DBL` branches, `GOTENT`, `GOT12/GOT20/GOT64`,
  `GOTOFF32/64`, `GOTPCDBL`, `PLT32DBL`.
- SPARC64: `8/16/32/64`, `UA32/UA64`, `DISP8..64`, `HI22/LO10`, `HH22/HM10/
  LM22`, `H44/M44/L44`, `HIX22/LOX10`, `13`, `PC22/PC10`, `WDISP30/22/19/16`,
  `GOTDATA_OP_HIX22/LOX10/OP`.
- m68k: `8/16/32`, `PC8/PC16/PC32` (data and `(d,%pc)`), `GOT32O`, `PLT32`.
- SH4: `DIR32`, `REL32`, `GOT32`, `GOTOFF`, `GOTPC`, `PLT32`.

Targets: local labels (section symbols), globals in other objects (hidden and
default), merged-string labels (dereferenced, with tail merging), far symbols
behind 4 MiB PROGBITS/NOBITS padding and behind 5 GiB of NOBITS, absolute
symbols (small, 32-bit, negative 64-bit), weak undefined symbols, functions
(called, branched to and address-taken). Modes: static exe, PIE through the
target ld.so, shared library + driver, executable/PIE against a shared library
holding the targets (copy relocations, canonical PLT, the library's own GOT
view of the same symbols), `-r` then final link with the same linker and
crossed both ways between bald and GNU ld / LLD, and PIE with
`-z pack-relative-relocs --gc-sections -z separate-code`.

## Not counted

- Weak undefined symbols in PC-relative AArch64 code: GNU ld resolves `S` to
  the place, LLD to 0; bald's GNU mode follows GNU for `ADR*`/`PREL*` words
  but uses 0 for `MOVW_PREL_*` (LLD 23 crashes on that input). References
  disagree; not filed.
- ARM Thumb functions with odd addends (`(S + A) | T`): already
  A34-FIXREGRESS7-02 (also hits `ALU_PC_G*`).
- `ppc64` `ADDR16_HI` (overflow-checked) with out-of-range values and
  misaligned `PC32DBL` (s390x) are accepted by bald and refused by the
  references: accepts-invalid without a wrong program.
- Reference failures, not bald's: GNU ld 2.44 relocates absolute symbols in
  PIEs on SPARC64, m68k, SH4 and ARM (`TARGET2`), computes `@ha` of a
  negative weak-undefined value wrongly on ppc64, refuses backward Thumb
  `PC12` literals (LLD 23 reads them wrong); LLD 23 lacks many of the types
  above (x86-64 `GOTPCREL64`/`GOTPLT64`/i386 `SIZE32`, ARM `ABS8/16`,
  AArch64 GOTOFF forms, ppc64 `REL16`, ...).
- `R_PPC_SDAREL16`, SH `DIR16`/`DIR8`, and other types documented as
  unsupported in `docs/compatibility.md`.
- An ld.lld-mode PIE `R_X86_64_SIZE64` of a DSO function that also has a
  canonical PLT entry is the PLT symbol's size (0), as in LLD 23.
- RISC-V/LoongArch label differences (`ADD64`/`SUB64`) against a library's
  data symbol that a PIE copies: LLD 23 resolves them through the copy, bald
  refuses in both personalities; the scan comment documents this as the
  deliberate GNU-ld behaviour (`bald-reloc-scan-riscv64` `label_difference`).
- ppc64 executables taking a library function's address through `TOC16`/
  `REL16`: GNU ld refuses, LLD 23 links programs that crash; bald refuses.
- i386 `R_386_SIZE32` of a library function with a canonical PLT entry (LLD 23
  lacks `SIZE32`; x86-64 behaves as LLD).
