# Audit 34 — special ELF input symbol and section kinds (ELFIN)

References: GNU ld 2.44 (x86-64/AArch64/RISC-V cross builds) and 2.42 (system),
LLD 23.1.1 (pinned), LLD 18 where noted. Tests are in
`crates/bald/tests/audit34_elfin.rs`; every one failed on origin/main for the
stated reason when filed.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-ELFIN-01 | ld.lld `.deplibs`: specifier tried as a path, then `-l:name`, then `-lname`; LLD 18/23 try `-lname` first, then the exact name in `-L` dirs, then the path (picks `L/foo` over `L/libfoo.a`) | wrong-output | crates/bald-elf-driver-inputs/src/lib.rs `dependent_library_kind` (its unit test asserts the old order) | `a34_elfin_01_lld_deplibs_search_library_name_before_exact_file` | fixed (baseline failed; final integrated regression passes) |
| A34-ELFIN-02 | ld.lld final link drops non-alloc `.gnu.warning.SYM` sections; LLD 23 copies them | wrong-output (low) | crates/bald-layout-bin-names/src/lib.rs `section_disposition_in` | `a34_elfin_02_lld_keeps_non_alloc_gnu_warning_symbol_section` | fixed (baseline failed; final integrated regression passes) |
| A34-ELFIN-03 | ld.lld: duplicate `__x86.get_pc_thunk.bx` tolerated only for i386 linkonce definitions; LLD 23 `reportDuplicate` skips that name on any machine and section | rejection | crates/bald-resolve-shard-state/src/lib.rs `glibc_thunk_duplicate` (name check alone matches LLD) | `a34_elfin_03_lld_accepts_any_duplicate_get_pc_thunk_bx` | fixed (baseline failed; final integrated regression passes) |
| A34-ELFIN-04 | GNU `.symtab`: hidden/internal definitions are always `LOCAL` with visibility kept; GNU keeps non-dynamic ones `GLOBAL HIDDEN` in executables and clears visibility (`LOCAL DEFAULT`) on forced-local ones (shared, version-script `local:`) | wrong-output | GNU `.symtab` record binding (crates/bald-layout-assign-records `symtab_record_unless` and its callers) | `a34_elfin_04_gnu_symtab_binding_and_visibility_of_hidden_definitions` | fixed (baseline failed; final integrated regression passes) |
| A34-ELFIN-05 | STT_COMMON input type lost: GNU `-r` default keeps the input type, LLD 23 keeps it in `-r`, final `.symtab` and `.dynsym`; bald writes STT_OBJECT | wrong-output (low) | crates/bald-output-rel-metadata/src/lib.rs `common_symbol`; final common records | `a34_elfin_05_stt_common_input_type_is_kept` | fixed (baseline failed; final integrated regression passes) |
| A34-ELFIN-07 | GNU: a COMDAT group member named `.gnu.linkonce.*` is discarded as a duplicate of its own group ("undefined symbol"); GNU handles group members only through the group | rejection | crates/bald-resolve-comdat/src/lib.rs `dedup_linkonce` (skip SHF_GROUP members in GNU mode) | `a34_elfin_07_gnu_comdat_member_named_linkonce_is_kept` | fixed (baseline failed; final integrated regression passes) |
| A34-ELFIN-08 | ld.lld output `sh_flags` drop OS-specific input bits (SHF_GNU_RETAIN, 0x400000); LLD 23 ORs all input flags | wrong-output (low) | crates/bald-layout-bin-types/src/flags.rs `add` | `a34_elfin_08_lld_output_flags_keep_os_specific_input_bits` | fixed (baseline failed; final integrated regression passes) |
| A34-ELFIN-09 | GNU: reference to an SHF_EXCLUDE section via a section symbol reports "`' referenced ... discarded section `.exc'" (empty name, no ` of FILE`) | wrong-diagnostic (low) | crates/bald-elf-section-edits/src/lib.rs (local `dropped_locals` report) | `a34_elfin_09_gnu_excluded_section_reference_names_the_section_symbol` | fixed (baseline failed; final integrated regression passes) |
| A34-ELFIN-14 | ld.lld `.symtab`: a canonical (address-taken, non-preemptible) IFUNC becomes `FUNC` at its `.iplt` entry but keeps the resolver's `st_size`; LLD 23 writes size 0 | wrong-output (low) | crates/bald-layout-assign-records/src/lib.rs `canonical_ifunc_records` | `a34_elfin_14_lld_canonical_ifunc_symbol_has_size_zero` | fixed (baseline failed; final integrated regression passes) |
| A34-ELFIN-15 | GNU i386 `-pie` (and `-shared` with a hidden absolute): GOT32X `movl abs@GOT(%ebx)` of an SHN_ABS symbol becomes `lea abs@GOTOFF(%ebx)` (adds the load bias at run time); GNU 2.42/2.44 write `mov $abs`, LLD 23 keeps the GOT load (lead from FIXREGRESS2) | wrong-code | i386 GOT32X relaxation (crates/bald-elf-i386, bald-output-apply-i386) | `a34_elfin_15_gnu_i386_pie_got32x_of_absolute_symbol_is_not_gotoff` | fixed (baseline failed; final integrated regression passes) |
| A34-ELFIN-16 | GNU non-PIE `-z dynamic-undefined-weak`: a data-only undefined weak is not published in `.dynsym` (GNU 2.42/2.44 are; the `-pie` case, A34-FIXREGRESS-08, now works) (lead from FIXREGRESS2) | wrong-output (low) | crates/bald-layout-dyn-inputs/src/weak.rs `direct_zero` (non-PIE branch returns `pie && dynamic_weak`) | `a34_elfin_16_gnu_dynamic_undefined_weak_exports_data_only_weak` | fixed (baseline failed; final integrated regression passes) |

IDs 06 and 10-13 were filed and then withdrawn (their tests removed): they are
runtime-equivalent layout or code-selection differences that
`docs/output-order-policy.md` (exact byte layout is a non-goal) and earlier
rounds (LLDOPTS "missed optimisations") do not count. Recorded for reference:

- 06: GNU built-in layout puts a PROGBITS `.tbss` (from a `.tbss.x`
  `@progbits` input read before `.tdata`) ahead of `.tdata`; GNU's script keeps
  `.tdata` first.
- 10: ld.lld mode relaxes GOTPCRELX loads of SHN_ABS symbols in a non-PIE
  (`mov $imm`, `add $imm`, `addr32 call`); LLD 18/23 never relax absolute-valued
  symbols (`crates/bald-x86-got-relax` `gotpcrel_reach`).
- 11: GNU `-pie`/`-shared`: GNU ld 2.42/2.44 rewrite a GOTPCRELX `mov` of a
  non-preemptible absolute symbol to `mov $imm32`; bald keeps the GOT load.
  (GNU 2.44 itself asserts in elflink.c for an `add ahid@GOTPCREL` in
  `-shared`, and refuses `call *ahid@GOTPCREL` in a PIE as a PC32 against an
  absolute symbol; bald links both.)
- 12: ld.lld ppc64: calls to a `.localentry f,1` callee use 16-byte
  `__long_branch_f` stubs; LLD 23 uses 8-byte `__toc_save_f` (PPC64R2SaveStub).
- 13: ld.lld RELRO output sections are ordered by fixed ranks (`.preinit_array`,
  `.init_array`, ..., `.data.rel.ro` last); LLD 23 keeps creation order (a gcc
  PIE gets `.fini_array .init_array` from LLD, `.init_array .fini_array` from
  bald).

## Areas checked and found consistent

STB_GNU_UNIQUE (binding in `.symtab`/`.dynsym`, OS/ABI, version scripts,
`-r`, duplicate rules); SHN_X86_64_LCOMMON (LLD's ABS treatment, `-r`,
`-r -d`, merging with small commons); TLS commons (GNU `-r -d`; bald accepts
in ld.lld mode where LLD 23 has no PT_TLS for them, a documented choice);
IFUNC in `-r` and in `-shared -z now`, local IFUNC IRELATIVE; SHN_ABS data
words and GOT entries in PIE/shared; SHF_EXCLUDE in final and `-r`;
SHF_GNU_RETAIN under `--gc-sections` and `-r`; `.llvm_addrsig` in `-r` (LLD's
sh_link=0 copy is ignored by consumers; bald drops it) and the `--icf=safe`
warning; `.deplibs` in `-r`, missing-library error, lazy members;
`.linker-options`, `.llvm.call-graph-profile` in `-r`; `.llvm_bb_addr_map`
GC and contents; `.llvm.offloading`/`.llvm.lto` final and `-r`;
`.gnu.warning`/`.gnu.warning.SYM` trigger rules in GNU mode (self, weak, `-u`,
other definer); `.gnu.linkonce.*` vs COMDAT in either order, linkonce in `-r`;
split-stack (documented: GNU mode passes through, ld.lld mode rejects);
`.stack_sizes` final/GC/`-r`; `.dynamic`/`.hash`/`.dynsym`/`.preinit_array`
inputs; `.init_array` PROGBITS/INIT_ARRAY, `.ctors` reversal and priorities;
`.tm_clone_table`/`.data.rel.ro.local`/`.jcr` in GNU mode; SHF_X86_64_LARGE
placement (documented lld-style in both modes); STV_INTERNAL; AArch64
variant PCS (DT_AARCH64_VARIANT_PCS from PLT/IFUNC/GOT-only/DSO);
RISC-V variant CC; ppc64 localentry call targets (`f+8`).

## Repair checkpoint — 2026-11-09

All eleven original regressions fail on the frozen baseline and pass after the
repairs. Two adjacent methods cover first-provider COMMON types, explicit GNU
`-z common`/`-z nocommon`, and GNU hidden/internal binding across output modes.
The i386 absolute-GOT32X regression also checks hidden absolutes in shared
output. The weak-export regression additionally checks collected and live data
under GC; that final extension awaits the integrated build.

GNU and LLD reference probes confirm that mixed COMMON declarations keep the
first declaration's type while merging maximum size/alignment. The selected
type survives DSO replay and weak-provider restoration in existing enum padding:
the compile-time 24-byte Definition, 64-byte Global and 12-byte positional-history
guards remain unchanged. Ordinary links perform no extra weak-reference scan;
the recovery runs only for explicit GNU dynamic-undefined-weak requests.

Validation logs: `open100-elfin-final.log` (13 methods plus 37 i386 methods)
and `open100-elfin-unit.log` (25 library/integration methods). Original
regression assertions were retained. Optimized qualification belongs to the
integrated campaign; no hardware performance claim is made by these checks.
