# Audit 34 — ELFREL (ELF relocatable output, `-r`)

References: GNU ld 2.42 (x86-64 host, aarch64/riscv64 cross) and 2.44
(`GNUDEFAULT/b244` cross set for arm, i386, ppc64, s390x, sparc64,
loongarch64), ld.lld 23.1.1. Each entry names the reference it was compared
against.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-ELFREL-01 | GNU `-r` writes no `STT_FILE` for an input that has locals but no `STT_FILE` (GNU ld 2.42 names it after the input, as bald does in final links), so its locals are attributed to the previous input's source file | wrong-output (low) | `bald-output-rel-plan/src/lib.rs` `plan` (per-file local loop) | `crates/bald/tests/audit34_elfrel.rs::gnu_partial_link_names_inputs_without_a_file_symbol` | failing |
| A34-ELFREL-02 | ld.lld mode accepts `-r --export-dynamic`/`-E`; LLD 23 refuses "-r and --export-dynamic may not be used together" | accepts-invalid (low) | `bald-args-state/src/lib.rs` `ParseState::finish_options` | `crates/bald-args/tests/audit34_elfrel.rs::a34_elfrel_02_lld_refuses_relocatable_export_dynamic` | fixed |
| A34-ELFREL-03 | ld.lld mode `-r` concatenates `SHF_MERGE` sections; LLD 23 deduplicates them in `-r` (also at `-O0`), e.g. `.rodata.str1.1`, `.debug_line_str` | wrong-output (low) | relocatable path never builds merge sections (`bald-layout-bin-classify` `PreSec::Merge` is final-link only; `bald-output-rel`) | `crates/bald/tests/audit34_elfrel.rs::lld_partial_link_merges_mergeable_strings` | failing |
| A34-ELFREL-04 | ppc64 ELFv1 `-r` (both personalities) writes the synthetic HIDDEN `.f` code-entry aliases into the partial object; GNU ld 2.44 does not, and a GNU `-shared` link of the result with an object defining `f`/`.f` then exports neither | wrong-output | `bald-input-ppc64-opd/src/lib.rs` `dot_entries` (runs for `-r`) | `crates/bald/tests/audit34_elfrel.rs::ppc64_elfv1_partial_link_adds_no_synthetic_dot_symbols` | failing |
| A34-ELFREL-05 | ld.lld mode links `-b binary` blobs with no `-m` and no object (`-r` and final); LLD 23 refuses "target emulation unknown: -m or at least one .o file required" | accepts-invalid (low) | ld.lld machine inference for the `bald-input-binary-object` `binary_object` synthetic input (host fallback) | `crates/bald/tests/audit34_elfrel.rs::lld_binary_only_partial_link_without_emulation_is_refused` | failing |
| A34-ELFREL-06 | ld.lld mode `-r` of CREL inputs writes `SHT_RELA` tables; LLD 23 keeps the input encoding (`.crel.*`, `SHT_CREL`) | wrong-output (low) | `bald-output-rel` relocation-table writer (RELA/REL only) | `crates/bald/tests/audit34_elfrel.rs::lld_partial_link_keeps_crel_relocation_tables` | failing |
| A34-ELFREL-07 | `-r` (both personalities) leaves a script `. = ALIGN(N)`/`. += N` gap after the last input of an executable output section (to the section end or to script data) zero; GNU ld 2.42 fills it with NOPs and LLD 23 with `0xcc`, as bald does in final links | wrong-output (low) | `bald-elf-code-fill/src/lib.rs` `fill_gaps_for` (fills only before/between inputs; called from `bald-output-rel-copy`) | `crates/bald/tests/audit34_elfrel.rs::partial_link_fills_trailing_script_gaps_in_code_sections` | verified on 2026-11-09 |
| A34-ELFREL-08 | GNU `-r --compress-debug-sections`: compressed sections keep `sh_addralign` 1 at odd file offsets; GNU ld 2.42 uses the `Chdr` alignment (8/4) and aligned offsets (incomplete repair of A34-LAYOUT-04, which fixed final links only) | wrong-output (low) | `bald-output-rel-compress/src/lib.rs` `compress_impl` | `crates/bald/tests/audit34_elfrel.rs::gnu_partial_link_aligns_compressed_debug_sections` | failing |
| A34-ELFREL-09 | GNU `-r` keeps `.stub` and `.gnu_extab.*` inputs as their own sections; GNU ld 2.42's `-r` script puts them in `.text` and `.gnu_extab` (bald does in final links) | wrong-output (low) | `bald-layout-bin-core/src/serial.rs` (`-r` naming keeps the input name; `gnu_extra_output_name` unused there) | `crates/bald/tests/audit34_elfrel.rs::gnu_partial_link_renames_stub_and_gnu_extab_inputs` | verified on 2026-11-09 |

Notes:

- A34-ELFREL-01: a candidate repair (push a `STT_FILE` named after
  `obj.origin.file_names(obj.name)`'s basename before the first kept local of
  a file without one, GNU mode only, and not under `-x`/`-s`, where GNU ld
  drops `STT_FILE` symbols too) is in the audit scratchpad as
  `ELFREL/file-symbol.patch`; it compiles but was not run against a rebuilt
  binary, so it is not applied.
- Checked and clean (matched the reference of each personality): `-r` round
  trips (bald `-r` + GNU/LLD final link and the reverse, run natively or
  under qemu) for C and C++ (EH, COMDAT, TLS incl. TLSDESC, `-g`) on
  x86-64, aarch64, riscv64, and symbol/disassembly comparison on i386, arm,
  ppc64 (ELFv1/ELFv2), ppc32, s390x, sparc64 (incl. `R_SPARC_OLO10`),
  loongarch64 (incl. `R_LARCH_ALIGN` with max-skip), m68k and SH-4; REL
  addend folding (i386, ARM/Thumb); RISC-V/LoongArch relax and ALIGN
  preservation (incl. synthesized ALIGN, norelax mixes, ULEB pairs); COMDAT
  group rewriting (members, rela members, signatures incl. section-symbol
  signatures, `--force-group-allocation`, `--unique`); SHF_LINK_ORDER
  `sh_link` rewriting incl. `--gc-sections`; symbol table order, visibility
  merging, IFUNC/UNIQUE/TLS/versioned names; `-x/-X/-s/-S/--strip-debug`;
  `-d` commons; `.note.gnu.property` (x86 ISA/feature, AArch64 BTI/PAC/GCS);
  `.note.GNU-stack`; `.gnu.warning*`; `.init_array.N`/`.ctors.N`; `-b
  binary`; `--wrap`; `-R`; `--build-id`; `--compress-debug-sections`
  contents; SHN_XINDEX outputs (160k sections); `-T` scripts in `-r`
  (addresses, ALIGN/SUBALIGN, FILL/`=fill`, HIDDEN/PROVIDE, ASSERT,
  `/DISCARD/`); 25k header/symbol/group/relocation mutations of `-r` inputs
  (no crash in either personality).
- Not filed: GNU ld trims `.eh_frame` FDE `DW_CFA_nop` padding to 4-byte
  alignment (final links too, not `-r` specific); GNU's `.stab`/`.stabstr`
  merge (F524 accepted concatenation); LLD 23 `-r` of
  section-symbol COMDAT signatures (deduplicated as ""), of `-r
  --gc-sections` C++ objects (GNU cannot read the output) and `-r --be8`
  (both references write an object they then refuse or double-swap) are
  reference defects bald does not copy; GNU 2.42 `-r -d` puts TLS commons in
  `.bss` (bald uses `.tbss`); `ld -r --relax` loops forever in GNU 2.42.

## Selected latest-hundred revalidation — 2026-11-09

The selected findings already have source repairs in `dedf037007` and
`43e59f5ed1`; they are inherited fixes, not new repairs in this run.
The complete `audit34_elfrel` integration suite is queued for
revalidation. Its result must be recorded before these findings are qualified.

Selected latest-hundred findings were revalidated on 2026-11-09 against the
integrated debug binary. See [the frozen inventory](latest100-2026-11-09.md)
for scope; existing source repairs are inherited rather than claimed as new.
