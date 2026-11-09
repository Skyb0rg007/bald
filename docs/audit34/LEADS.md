# Audit 34 (round 7) — LEADS (items earlier ledgers left outside their area)

Every ledger's "not filed" / "seen, not counted" / "outside this area" notes
were harvested (plus the leads the round brief named). Items the ledger
itself classed as documented, deliberate, reference-linker defects,
cosmetic or diagnostic-wording only, size-only or missed optimisations, or
already filed elsewhere were dropped; the rest were re-checked on the
shared debug binary (built from `a198615c9e`; later main commits change
tests only) against GNU ld 2.44 (Ubuntu cross binutils 2.44, x86-64 /
i386 / AArch64 / LoongArch / s390x / m68k) and 2.42 (system), and LLD
23.1.1 (`target/reference-lld`). Tests: `crates/bald/tests/audit34_leads.rs`.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-LEADS-01 | ld.lld mode `--exclude-libs`: excluded members' definitions written `LOCAL HIDDEN` in `.symtab`; LLD 23 makes them `LOCAL` with their own visibility (`DEFAULT`, `PROTECTED`) (lead from FIXREGRESS4) | wrong-output (low, `.symtab`) | `crates/bald-elf-common-policy/src/lib.rs` `hide_excluded` (sets `STV_HIDDEN` in both personalities) | `lld_exclude_libs_keeps_the_members_own_visibility` | failing |
| A34-LEADS-02 | ld.lld mode `PHDRS`: sections before the first `:phdr` (or with none anywhere) get GNU's forward-scanned list or no segment ("not in segment", nothing loaded); LLD 23 assigns them to the first `PT_LOAD` (lead from FIXREGRESS4) | wrong-output | `crates/bald-layout-script-phdr-members/src/lib.rs` `collect` (initial `current`) | `lld_sections_before_any_phdr_go_to_the_first_load` | failing |
| A34-LEADS-03 | GNU mode `PHDRS`: when the first `:phdr` list sits on an `ONLY_IF_RW`/`ONLY_IF_RO` statement whose constraint failed, earlier sections are mapped in no segment; GNU's forward scan (`lang_record_phdrs`) does not skip failed constraints and maps them there (lead from FIXREGRESS4, whose "GNU refuses" was wrong: GNU 2.44/2.42 link) | wrong-output | `crates/bald-layout-script-phdr-members/src/lib.rs` `collect` (forward scan filters `sc.dropped`) | `gnu_forward_phdr_scan_sees_a_failed_constraint_statement` | failing |
| A34-LEADS-04 | GNU non-PIE executables (static or dynamic, x86-64 and AArch64): a referenced undefined weak symbol resolved to zero is listed `WEAK UND` in `.symtab`; GNU 2.44/2.42 force it local and omit it (lead from FIXREGRESS4; distinct from A34-FIXREGRESS4-04's `-u` case) | wrong-output (low, `.symtab`) | `crates/bald-layout-assign-values/src/lib.rs` `resolve_general` (`Definition::WeakUndef` drop needs `strong_ref`) | `gnu_non_pie_zero_resolved_weak_undefined_is_not_in_symtab` | failing |
| A34-LEADS-05 | GNU `--gc-sections`: the CIE used only by collected functions' FDEs is kept, with its personality pointer, so `DW.ref.__gxx_personality_v0` and the personality stay live and a link without the personality fails "undefined symbol: __gxx_personality_v0"; GNU 2.44/2.42 drop the CIE and link (LLD 23 errors, as bald's ld.lld mode) (lead from FIXREGRESS3) | rejects-valid / wrong-output | GNU-mode `.eh_frame` GC (`crates/bald-eh-frame-live` dead-CIE ranges vs GC marking and the undefined check) | `gnu_gc_drops_the_cie_and_personality_of_collected_functions` | failing |
| A34-LEADS-06 | lld-link `-lldmingw` i386: an image with pseudo-relocations links when only the undecorated `_pei386_runtime_relocator` exists; LLD 23 needs the decorated `__pei386_runtime_relocator` (x64: the undecorated one) and refuses (lead from FIXREGRESS3) | accepts-invalid | `crates/bald-pe-image-relocations/src/pseudo_reloc.rs` `write`, `crates/bald-pe-driver-load/src/lib.rs` `runtime_relocator_known` (either spelling on any machine) | `lld_mingw_i386_needs_the_decorated_runtime_relocator` | failing |
| A34-LEADS-07 | GNU mode accepts `ENTRY(0x1234)` / `ENTRY(1234)`; GNU 2.44/2.42 lex a number as INT there: "syntax error" (lead from SCRIPTLAYOUT) | accepts-invalid (low) | `crates/bald-script-parse-top/src/lib.rs` (`"ENTRY"` arms, `symbol_name`) | `gnu_entry_of_a_number_is_a_syntax_error` | failing |
| A34-LEADS-08 | GNU mode `--section-start=.far=X` for executable code below the default text start: the ELF headers share `.far`'s `R E` LOAD; GNU 2.44/2.42 keep a read-only header LOAD (`-z separate-code`) (found re-checking FIXREGRESS's `-Ttext`/`--section-start` lead) | wrong-output (hardening) | GNU built-in segment planning (`crates/bald-layout-builtin-segments`) | `gnu_section_start_code_below_text_keeps_headers_read_only` | failing |
| A34-LEADS-09 | GNU mode i386 `-shared -z nodynamic-undefined-weak`: `R_386_GOTOFF` against an undefined weak is accepted (the value becomes the load base, not 0); GNU 2.44/2.42 refuse it as against an undefined symbol (lead from ELFDYN, beside the repaired A34-ELFDYN-06) | accepts-invalid (wrong run-time value) | `crates/bald-reloc-scan-i386/src/lib.rs` (`R_386_GOTOFF` arm) | `gnu_i386_shared_gotoff_to_an_undefined_weak_is_refused` | failing |

## Leads rejected

Already filed or fixed:

- GNU `-pie --exclude-libs` keeps members `GLOBAL HIDDEN` (GNU: `LOCAL
  DEFAULT`) (FIXREGRESS4): GNU localizes hidden definitions it would
  otherwise make dynamic, here because a `call` (PLT32) in PIC output
  records them dynamic; a plain `.hidden` function called in `-pie` shows
  the same, a data-referenced one stays `GLOBAL HIDDEN` in GNU too. Same
  rule and offender as A34-FIXREGRESS4-02 (`localize_hidden` is link-wide);
  the PLT-referenced trigger should be covered by that repair.
- GNU static non-PIE `local: *` in `.symtab` (FIXREGRESS3): A34-SYMVAL-12.
- i386 `-pie` GOT32X of `SHN_ABS`, non-PIE `-z dynamic-undefined-weak`
  data-only names (FIXREGRESS2): A34-ELFIN-15/16.
- lld-link `SOURCE_DATE_EPOCH` (INCR): A34-PE-07.
- `EF_ARM_ABI_FLOAT_SOFT` (ARMFEAT): A34-ATTRS-15.
- LoongArch32 IE→LE, the incomplete A34-LLDOPTS-16 repair: A34-RELAX-04.
- PIE undefined weak without a DSO (GNUOPTS): A34-DIAG-20.
- `ld s.o p.ld` positional `y = .` 0x403000 (SCRIPT3 note): now 0x402000
  as GNU 2.44/2.42 (repaired with A34-SCRIPT3-02).
- `-Ttext=X --section-start=.far=<below X>` refused (brief): links now;
  the header-mapping difference found there is A34-LEADS-08.
- LoongArch / s390x dynamic links without a `.got` header (brief): both now
  write `_DYNAMIC` in `.got[0]` (s390x `.got[1]`) as GNU 2.44. m68k
  `-shared` without a PLT still has a 4-byte `.got` (GNU: 16 bytes with the
  `_DYNAMIC` header); with a PLT bald writes the header in `.got.plt` and
  `DT_PLTGOT` points at it, so no loader reads the missing words: not
  counted.
- ld.lld `-r` not merging `.comment` (brief): bald merges duplicate
  strings as LLD 23 does (order differs only).

Classified by their ledger, or confirmed here, as not bugs:

- A writable `.rodata.*` input moves `.rodata` after `.data` (GNUOPTS):
  confirmed (GNU 2.44/2.42 keep `.rodata .data`, both `WA` in the same RW
  LOAD), but runtime-equivalent layout only, like the withdrawn
  A34-ELFIN-06 (`.tbss` before `.tdata`).
- GNU AArch64 `-pie`/`-shared` export `.text`/`.data` section symbols in
  `.dynsym` (SCRIPT3): confirmed; unreferenced `LOCAL` entries, no loader
  effect; bald matches LLD.
- ld.lld `--target2=abs` in a PIE (LLDOPTS, left to DIAG): LLD refuses
  only because `R_ARM_TARGET2` is not its `symbolicRel`; bald's
  `R_ARM_RELATIVE` is correct.
- `--remap-inputs` of a missing `INPUT()`/`INCLUDE` name (LLDOPTS): LLD
  checks existence before remapping; bald remaps before opening, as
  `docs/compatibility.md` documents.
- GNU-mode `-pie` link reserving an extra `PT_NULL` (SCRIPTDYN, never
  reduced): not reproduced with gcc crt objects, `--build-id
  --hash-style=gnu` and an output-free SECTIONS.
- `-r -map` (MACHOREL): ld64.lld has no `-r` map to compare with.
- Diagnostic-only: ld.lld "did you forget -T?" for a positional script
  (FIXREGRESS3), GNU-mode LLD-worded executable-member warning (LIBSEARCH),
  build-id discard warning (SCRIPTDYN), missing lld-link/ld64 warnings
  (LLDLINKOPTS, MACHODYLIB).
- Size or layout only: `.eh_frame_hdr` zero tail (FIXREGRESS4), GNU
  `DW_CFA_nop` trimming (ELFREL), RELRO padded to max-page-size (LLDOPTS),
  `.relro_padding` absent under PHDRS (SCRIPTDYN), Mach-O x86_64
  `__eh_frame` FDEs beside compact unwind (OBJC), GNU `.rsrc` size
  (PEGNU/PERES), ELF patch `.comment` (INCR), MinGW crtend order (PEGNU,
  not reducible).
- Reference quirks or defects, deliberate or documented choices: the
  remaining notes of ARMFEAT, COFFIN, DSOIN, ELFDYN, ELFIN, GNUOPTS,
  LLDOPTS, MACHO, MACHODYLIB, MACHOREL, OBJC, RAWFMT, REALWORLD, RELOCPACK,
  SCRIPT3, SCRIPTDYN, SCRIPTLAYOUT, VERSIONS, WASM and XARCH, as their
  ledgers class them.
