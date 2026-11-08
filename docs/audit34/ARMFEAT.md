# Audit 34 — ARMFEAT (ARM/AArch64-specific linker features)

Method: differential links against arm-linux-gnueabihf-ld 2.42 (Ubuntu
binutils-arm-linux-gnueabihf 2.42), aarch64-linux-gnu-ld 2.42 and LLD 23.1.1,
both bald personalities; a semantic `.ARM.exidx` decoder (per-function unwind
description, terminator, sort order, PT_ARM_EXIDX, `__exidx_start/end`) over
randomized multi-file inputs (ARM/Thumb, CANTUNWIND/inline/extab entries,
undescribed code), with `--gc-sections`, `-r` then final link, reordering
scripts, `--symbol-ordering-file`, `--icf=all`, thunks and BE8; qemu runs for
v6-M veneers.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-ARMFEAT-01 | GNU mode: undescribed code at the start of a section whose `.ARM.exidx` begins later inherits the previous function's unwind entry; GNU ld 2.42 inserts EXIDX_CANTUNWIND at the section start | wrong-output (low) | `bald-arm-exidx/src/lib.rs` `uncovered`/`finish` (coverage is per whole section) | `crates/bald/tests/audit34_armfeat.rs::gnu_mode_undescribed_code_at_section_start_is_cantunwind` | failing |
| A34-ARMFEAT-02 | ld.lld mode: every AArch64 BTI PLT entry starts with `bti c`; LLD 23 (and 18) add it only to canonical/IPLT/thunk-reached entries (none in a PIE) | wrong-output (low, bytes) | `bald-output-plt/src/lib.rs` `write_plt_aarch64` | `crates/bald/tests/audit34_armfeat.rs::lld_mode_bti_plt_entries_only_where_lld_puts_them` | failing |
| A34-ARMFEAT-03 | ld.lld mode synthesizes CMSE SG veneers (`.gnu.sgstubs`, entry symbols redirected) without `--cmse-implib`; LLD 23 makes none | wrong-output (low) | `bald-arm-cmse/src/lib.rs` `append` (not gated on personality/`--cmse-implib`) | `crates/bald/tests/audit34_armfeat.rs::lld_mode_makes_no_sg_veneers_without_cmse_implib` | failing |
| A34-ARMFEAT-04 | ld.lld mode `--icf=all`: the most-aligned class member survives, so a described function folded into an undescribed one becomes EXIDX_CANTUNWIND (LLD keeps the first member and its unwind entry) | wrong-output (low) | `bald-icf/src/lib.rs` leader selection by `sh_addralign` | `crates/bald/tests/audit34_armfeat.rs::lld_mode_icf_keeps_the_unwind_entry_of_the_folded_class` | failing |

## Clean / not filed

- EXIDX: sorting after scripts, ordering files and ICF; CANTUNWIND synthesis
  for undescribed sections; duplicate CANTUNWIND/inline merging; terminator;
  `-r` round trips; `--gc-sections`; BE8 tables; malformed inputs (bad
  `sh_link`, odd sizes) give errors, no panics. bald keeps redundant entries
  in spare slots rather than shrinking the table (documented design;
  semantically equivalent). bald gives thunks/veneers their own CANTUNWIND
  where GNU ld and LLD let the preceding entry cover them (deliberate).
- CMSE (`--cmse-implib`, `--in-implib`, moved `.gnu.sgstubs`, removed/added
  entries, weak entries): matches GNU ld semantics. GNU orders new veneers by
  stub-hash traversal, bald by input order (not filed: any order is valid).
  LLD 23 itself moves existing veneers on `--in-implib` relinks (LLD bug).
- BE8 code/literal-pool/mapping-symbol bytes match GNU ld; v6-M long-branch
  veneers (ABS and `--pic-veneer`) run correctly under qemu cortex-m0;
  Cortex-A8 erratum detection/patching matches GNU ld and LLD; TARGET1/TARGET2
  options match both references.
- AArch64 PAuth: AUTH_ABS64 dynamic relocations, AUTH RELR packing, PAuth
  GNU-property merging and `-z pauth-report` match LLD 23. MTE globals
  descriptors match LLD 23 for `-shared` (LLD 23 crashes on the `-pie` case).
- Handed to ATTRS (attribute area, not filed here): GNU mode leaves
  `EF_ARM_ABI_FLOAT_SOFT` (0x200) out of `e_flags` when no input has
  `.ARM.attributes`; GNU ld 2.42 and LLD 23 set it.
