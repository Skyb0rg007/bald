# Audit 34 (round 8) — FIXREGRESS6: regressions in fixes landed after FIXREGRESS5

Method (as FIXREGRESS–FIXREGRESS5): for the source-changing commits on main
after FIXREGRESS5's base (`0d6ae9922b`) up to `8a565b92a7` —
`50d7912f3b`, `e1b1219e0d`, `d91d8011bc` (script / partial-unwind / static
weak-reference closeouts of FIXREGRESS3-01..05 and FIXREGRESS4), `07bb9e944b`,
`8d5018ecdc`, `ce78122023`, `5ebaf6b22e`, `4fa4809a36`, `c8a89e9ed8`,
`7706ee6fef` (parallel archive/wrap/extraction work, huge-page advice),
`e009f0bc22` (A34-ARM32-01), `e1fb797d8c` (A34-MINORARCH-03), `3e415860f1`
(A34-ARM32-04), `12281c015d` (PE resources), `bf9c68a376` (A34-DSOIN-08/-13),
`ee6b1b0ea7` (PE incremental imports) and `c21096a366` (A34-DSOIN-09/-10/-11,
`SHN_XINDEX` `.dynsym`, code-fill index) — (1) run the round-8 audit34 files
against the shared debug binary (built from `8a565b92a7`, 2026-11-09 18:15
UTC), (2) try each repaired rule on neighbouring cases against GNU ld 2.44
(Ubuntu cross binutils 2.44) and 2.42 (Ubuntu), and (3) re-run the older
suites for the changed crates. A failure counts only when the test passed
before and the reference still agrees with it.

Tests: `crates/bald/tests/audit34_fixregress6.rs` (e2e),
`crates/bald-args/tests/audit34_fixregress6.rs` (unit).

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-FIXREGRESS6-01 | GNU mode warns "type and size of dynamic symbol `x' are not defined" for undefined names no library defines (every `-shared` link with unresolved references; `--fatal-warnings` fails) and for a library's untyped definition reached through a PLT call (`call nt@PLT`, `jmp nt`, AArch64 `bl`/`b`, also beside a GOT load); GNU ld 2.44/2.42 warn only for a library's own definition with no PLT reference; over-reach of the A34-DSOIN-08 repair (`bf9c68a376`) | wrong-diagnostic (rejection under `--fatal-warnings`) | `crates/bald-layout-dyn-imports/src/lib.rs` `classify` (`is_import` includes `DynamicSource::UNRESOLVED`; `RefFlags::PLT_CALL` not consulted) | `audit34_fixregress6.rs::gnu_untyped_dynamic_symbol_warning_skips_unresolved_and_called_names` | fixed |
| A34-FIXREGRESS6-02 | GNU mode "NAME.so.1, needed by L, may conflict with NAME.so.2" is given for an entry a command-line library answers (GNU: silent), for one not found (GNU: only "not found"), and once per needing library (GNU: once per name); over-reach of the A34-DSOIN-09 repair (`c21096a366`) | wrong-diagnostic (rejection under `--fatal-warnings`) | `crates/bald-layout-dyn-refs/src/lib.rs` `version_conflicts` | `audit34_fixregress6.rs::gnu_needed_version_conflict_warning_follows_the_search` | [fixed](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md) |
| A34-FIXREGRESS6-03 | GNU mode "type of symbol `foo' changed from 2 to 1" is given when the regular definition is weak or common, or the library's is weak (GNU `_bfd_elf_merge_symbol`: `type_change_ok`), and missing for a kept `--as-needed` library; incomplete A34-DSOIN-11 repair (`c21096a366`) | wrong-diagnostic (low) | `crates/bald-resolve-dso-types/src/lib.rs` `apply` (`conflict(..) && !libraries[provider].as_needed`) | `audit34_fixregress6.rs::gnu_shared_type_change_warning_follows_weakness_and_kept_as_needed_libraries` | [fixed](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md) |
| A34-FIXREGRESS6-04 | GNU mode: a non-PIC reference to a library's weak object whose strong alias is protected is refused on ppc64 (and m68k, LoongArch), copied without GNU's "copy reloc against protected `pv' is dangerous" on ARM/RISC-V/s390x/SPARC64, and still copied on ppc32; GNU ld 2.44 treats it as the protected name itself per back end (refusal only on x86/AArch64; ppc keeps dynamic text relocations), as bald does for `pv`; incomplete A34-DSOIN-13 repair (`bf9c68a376`) | rejection (ppc64) / wrong-diagnostic (low) | `crates/bald-layout-dyn-info/src/aliases.rs` `build_copy_aliases` (no `protected::gnu(arch)` policy) | `audit34_fixregress6.rs::gnu_weak_alias_of_a_protected_library_object_follows_the_back_end` | [fixed](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md) |
| A34-FIXREGRESS6-05 | GNU m68k `--got single` / `--got target` (separate argument, `required_argument` in GNU's `getopt_long`) refused "unknown flag: --got"; incomplete A34-MINORARCH-03 repair (`e1fb797d8c`, joined spelling only) | rejection (low) | `crates/bald-args-parse-c/src/lib.rs` `handle` | `crates/bald-args/tests/audit34_fixregress6.rs::a34_fixregress6_05_gnu_m68k_got_takes_a_separate_argument` | fixed |

Final verification on `15e53a1287db8943203a0333402ac1974db674c8`: all five FIXREGRESS6 checks pass with pinned tools and GNU ld 2.44. These neighbour completions are outside the selected 100; [evidence](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md).

Suggested repairs (not applied; they need a rebuilt binary to verify e2e):
-01 — warn only when `metadata.source.dso().is_some()` and
`!flags.plt_call()`; -02 — skip names a non-indirect command-line library
answers or that `kept.missing` holds, and keep a seen-set per name; -03 —
require `rank == RANK_STRONG && !symbol.weak`, and skip an `--as-needed`
provider only when `selection.used_dsos` does not hold it.

## First checks on `8a565b92a7`

Round-8 e2e files: `audit34_aarch64` 0/12, `audit34_riscv` 0/8,
`audit34_s390sparc` 0/5, `audit34_minorarch` 0/7, `audit34_arm32` 2/5
(-01 and -04 pass, the two fixed in round 8) — nothing else repaired. Unit
files: `bald-args` `audit34_minorarch` 1/1, `bald-output-apply-arm` `v4bx`
1/1, `bald-elf-reserved-symbols` `gnu_local_bounds` 1/1,
`bald-output-apply-aarch64` `audit34_gnu_abs_unsigned` 1/1.

Other audit34 files: `audit34_dsoin` 5/9 (-08, -09, -10, -11, -13 now pass;
-01, -04, -05, -07 fail), `audit34_fixregress4` 1/4, `audit34_scriptdyn`
3/15, `audit34_leads` 1/9 (one more passing each than FIXREGRESS4/5
recorded), `audit34_symval` 2/12 and `audit34_libsearch` 0/5 (unchanged).

## Round-8 self-landed fixes, end to end

- **A34-ARM32-01** (`--fix-v4bx-interworking`, `bx pc`): GNU 2.44 vs bald,
  little-endian and `-EB --be8`, executable, `-shared` and `-r`, with
  `bx pc`, `bxne pc`, `bx r0`, `bxeq lr`: instruction words identical
  (`mov pc, pc`, `movne pc, pc`, branches to `__bx_rN` glue with the same
  bytes). Only difference: GNU names the glue `__bx_r0`/`__bx_r14` in
  `.symtab`, bald writes no glue symbols (pre-existing, local names only).
  BE32 is refused as documented.
- **A34-ARM32-04** (`PROVIDE_HIDDEN` bounds local): x86-64 static,
  dynamic, `-shared` (`__rela_iplt_*`, `__init/fini/preinit_array_*`,
  `__ehdr_start`) and ARM static/`-shared`/`-T` scripts (`__exidx_*` with
  `PROVIDE`, `PROVIDE_HIDDEN` and plain assignments), `-pie` (GNU and bald
  both leave `__rela_iplt_*` undefined): `.symtab` bindings and visibility
  equal GNU 2.44.
- **A34-MINORARCH-03** (`--got=`): `-m m68kelf --got=single`,
  `--got=target`, `-got=single` link with GNU's GOT contents; the separate
  form is -05 above (fixed); `--got=negative`/`multigot` are refused by name
  (GNU builds them; documented as not implemented).

## Repairs checked against neighbours (clean)

- A34-DSOIN-08's repaired case (GOT load or data word of a library's bare
  label or `SHN_ABS` `.set`, exe/PIE/`-shared`, x86-64 and AArch64; weak
  library definitions) warns as GNU 2.44.
- A34-DSOIN-09's repaired case (entry found under `-rpath-link`, or with the
  other version `--as-needed` or first on the line) warns as GNU 2.44.
- A34-DSOIN-11: strong/strong FUNC↔OBJECT in both orders, NOTYPE either
  side, executable and `-shared`, plain `--as-needed` library left out:
  as GNU 2.44.
- A34-DSOIN-13 on x86-64, i386 and AArch64 (refusal) and plain weak/strong
  unprotected aliases (x86-64, i386, AArch64, RISC-V, s390x, ppc64le): as
  GNU 2.44.

## Re-run of older suites

49 suites: `audit34_fixregress{,2,3,4}`, `audit34_gnudefault`,
`audit34_scriptlayout`, `audit34_reports`, `audit34_scriptdyn`,
`audit34_elfdyn`, `audit34_archdyn`, `audit34_versions`, `audit34_symval`,
`audit34_libsearch`, `audit34_leads`, `audit34_pe`, `audit34_pegnu`,
`audit34_coffin`, `audit34_unwind`, `audit34_script3`, `audit10_dynopts`,
`audit11_version_neighbors`, `audit14_dso_neighbors`, `audit_elf_dynamic`,
`elf_backlog_dynamic`, `elf_cold_copy_aliases`, `elf_copy_alias_binding`,
`elf_dso_notype_tls`, `elf_dynamic_relaxation`, `elf_dynamic_round2`,
`elf_version_folding`, `elf_version_followups`, `elf_symbol_name_copy`,
`riscv_import_addresses`, `weak_definitions`, `elf_partial_cfi_ranges`,
`elf_positional_insert_prefix`, `explicit_script_input_paths`,
`audit31_wrap`, `audit9_wrap`, `elf_archive_backlog`, `audit8_archives`,
`arm`, `audit3_arches`, `audit_elf_arches`, `pe`, `pe_resource_magic`,
`audit5_pe`, `audit6_pe`, `elf_link_order_and_markers`.

Every failure is one already recorded: `audit31_wrap::lld_mingw_lto_wrapped_definitions_are_auto_exported`
(round 4), `elf_dso_notype_tls`, `elf_dynamic_relaxation` (2) (stale, as
FIXREGRESS2–4). No baseline, not counted:
`elf_version_folding::matching_tls_versions_still_link` (`-shared` with
`foo` and `.symver foo,foo@@V` in one object: bald now refuses "multiple
definition of `foo`", and GNU ld 2.44 and 2.42 refuse the same way — stale
expectation).

## Seen, not counted

- GNU `-r`: an undefined `__ehdr_start` is written `GLOBAL HIDDEN UND`
  (GNU 2.44: `GLOBAL DEFAULT UND`); not in the ARM32-04 change
  (`__exidx_start` beside it stays `DEFAULT`), pre-existing.
- GNU static non-PIE: a weak-only undefined `__rel_iplt_start` is listed
  `WEAK UND` in `.symtab` (GNU omits it) — already noted in FIXREGRESS4.
- m68k: a direct non-PIC reference to a library's protected object is
  refused (GNU 2.44 copies it with "dangerous"); bald's documented general
  rule ("a copy relocation against a library's protected variable is an
  error", docs/compatibility.md).
- LoongArch GNU 2.44 makes no copy for a non-PIC `pcalau12i`/`ld.w` of a
  library object at all; not examined further.
