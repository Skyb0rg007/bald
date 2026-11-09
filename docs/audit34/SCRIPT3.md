# Audit 34 (round 5) — top-level linker-script commands (SCRIPT3)

Differential checks of `INPUT`/`GROUP`/`SEARCH_DIR`/`STARTUP`/`OUTPUT`/`EXTERN`,
positional (implicit) scripts vs `-T`/`-dT`, `INSERT`, `/DISCARD/` of linker
sections and related commands against GNU ld 2.44 (x86-64 cross build; 2.42
where noted) and ld.lld 23, bald run as `ld` and `ld.lld`. Tests are in
`crates/bald/tests/audit34_script3.rs`.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-SCRIPT3-01 | GNU mode: a positional `SECTIONS` before a later `-T`, or with any `-dT`, is laid out ahead of that script (`.mine` at 0, first); GNU always appends positional output sections after the `-T`/`-dT` layout (ld.lld's source-order rule applied to GNU) | wrong-output | crates/bald-args-script/src/lib.rs (positional append order), crates/bald-args-script-command/src/lib.rs:finish_default | `gnu_positional_sections_follow_a_later_t_or_dt_script` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-02 | GNU mode: a positional `SECTIONS` script in a link with no `.rodata` moves `.data` to 0x402001 (code end's page offset kept); GNU's default script page-aligns the empty read-only segment start, 0x402000 | wrong-output | positional layout over the built-in script (bald-layout-builtin-reuse positional_snapshot / final dot) | `gnu_positional_sections_keep_page_aligned_data_without_rodata` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-03 | GNU mode: a positional script redescribing `.text` makes the empty default `.bss` (`. = ALIGN(. != 0 ? 8 : 1)`) survive as a 6-byte NOBITS section; GNU drops it | wrong-output (low) | positional layout over the built-in script (empty `.bss` retention) | `gnu_positional_text_redescription_keeps_no_empty_bss` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-04 | GNU mode: `INSERT AFTER/BEFORE` in a script read as an input file links; GNU 2.42/2.44 fail "`.text' not found for insert" (nested statement list) | accepts-invalid | crates/bald-args-script/src/lib.rs (positional INSERT) | `gnu_positional_insert_finds_no_anchor` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-05 | GNU mode `-shared`: `/DISCARD/` of `.got.plt` or `.dynsym` links into broken output (JUMP_SLOT into `.plt`, relocations without DT_SYMTAB); GNU fails ("discarded output section", "could not find section .dynsym") | accepts-invalid | crates/bald-layout-script-pass/src/lib.rs:check_discarded_plt | `gnu_discarding_got_plt_or_dynsym_fails` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-06 | GNU mode: an `EXTERN(name)`/`-u name` nothing defines is missing from an executable's `.symtab` (GNU keeps `U name`; bald does for `-shared`) | wrong-output (low) | executable `.symtab` emission of undefined roots | `gnu_unresolved_extern_stays_undefined_in_symtab` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-07 | ld.lld mode: `INPUT(-lf)` followed by `SEARCH_DIR(B)` in the same script finds B/libf.a; LLD opens INPUT files while parsing ("unable to find library -lf") | accepts-invalid | ld.lld-mode script INPUT/SEARCH_DIR application | `lld_input_library_before_search_dir_is_not_found` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-08 | ld.lld mode: script `INPUT(=/usr/lib/libsg.so)` records DT_NEEDED `<sysroot>/usr/lib/libsg.so`; LLD joins `sysroot + "/" + path` (`<sysroot>//usr/...`) | wrong-output (low) | crates/bald-args-values/src/lib.rs:expand_sysroot_path | `lld_sysroot_script_input_keeps_lld_separator` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-09 | GNU mode, `-T` script without the orphans' holds: read-only orphans out of ld's order — `.eh_frame,.foo` gives `.foo` first (GNU `.eh_frame .foo`), `.eh_frame,.rodata` gives `.rodata` first, `.note.x,.foo` gives `.note.x` first (GNU `.foo .note.x`); the last also puts a gcc object's `.note.gnu.property` ahead of its `.eh_frame` (GNU `.eh_frame` first) | wrong-output | crates/bald-layout-script-orphans/src/lib.rs:positions | `gnu_readonly_orphans_follow_ld_insertion_order` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-10 | GNU mode: `--section-start=.data=X` makes `SEGMENT_START("data", d)` return X; GNU names segments only for `-Ttext`/`-Tdata`/`-Tbss` (and `-T*-segment`) | wrong-output | crates/bald-args-script/src/lib.rs:set_address_overrides | `gnu_section_start_does_not_name_a_segment` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-11 | ld.lld mode `-shared`: globals defined in `/DISCARD/`ed sections are exported as SHN_ABS 0 (GNU's way); LLD demotes them and leaves them out of `.dynsym` | wrong-output | ld.lld-mode dynamic export of discarded definitions (bald-output-dyn-symbols) | `lld_discarded_definitions_are_not_exported` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-12 | GNU mode: a positional script's `NOCROSSREFS` is checked against objects read before it; GNU only records references noticed after the script is parsed (`ld n.o nx.ld` links) | rejects-valid (low) | crates/bald-args-implicit-directives/src/lib.rs:apply | `gnu_positional_nocrossrefs_skip_earlier_objects` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-13 | ld.lld mode: `TARGET(binary)` (positional or `-T`) does not switch later command-line inputs to binary; LLD's `formatBinary` flag applies to every file added after it (`blob` read as a linker script and rejected) | rejects-valid | ld.lld-mode `TARGET` handling | `lld_target_binary_applies_to_later_inputs` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-14 | Both modes: a script holding only `PHDRS` is rejected ("a PHDRS command without a SECTIONS command places nothing") even when another `-T`/positional script supplies the SECTIONS that use it; GNU and LLD compose first (GNU only fails a link with no SECTIONS at all) | rejects-valid | crates/bald-script-parse-state/src/lib.rs (per-file PHDRS check) | `phdrs_and_sections_may_come_from_separate_scripts` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-15 | GNU mode: a positional `SECTIONS` redescribing a built-in name (`.text : { *(.mytext) }`) is laid out straight after `.data` (0x403002, in the data LOAD); GNU makes a second `.text` at the default script's final dot (0x405008, own LOAD), as bald does for a new name. Possibly the same redescribed-name path as -03 | wrong-output | positional layout over the built-in script (redescribed names) | `gnu_positional_redescribed_name_follows_the_default_script` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-16 | GNU mode: a script named by `INPUT`/`GROUP` that holds output section statements links (with only the "did you forget -T?" warning; under `-T` its description is dropped); GNU 2.42/2.44 fail "file format not recognized" | accepts-invalid | GNU-mode nested script loading | `gnu_nested_script_rejects_output_sections` | fixed (baseline failed; final integrated regression passes) |
| A34-SCRIPT3-17 | GNU mode, script with `.interp`/`.text`/`.data` only: linker-made `.dynsym/.dynstr/.gnu.hash` go after `.text .plt .rela.dyn` in a non-PIE executable, and `.rela.dyn` leads them in `-shared`; GNU puts them after `.interp`, `.rela.dyn` after `.plt` (bald's `-pie` matches) | wrong-output | GNU-mode placement of claimed linker-made dynamic sections under a script | `gnu_dynamic_orphans_follow_interp_description` | fixed (baseline failed; final integrated regression passes) |

Notes.

- -03 and -15 may share one root (bald's handling of positional
  descriptions that reuse a built-in name). -02 may share the positional
  data-segment computation with an unfiled case: `ld s.o p.ld` with
  p.ld = `SECTIONS { .text : { *(.text) } } y = .;` and a text-only s.o
  gives `y` 0x403000 (GNU 0x402000).

These matched the references: `INPUT`/`GROUP` path search (script
directory, cwd, `-L`, sysroot-prefixed and absolute paths inside the sysroot,
`-l:`), `AS_NEEDED` scope, `-Bstatic`, `SEARCH_DIR` ordering against `-L` for
`-T` and positional scripts, `STARTUP` (also "multiple STARTUP files"),
`OUTPUT` and `-o`, `OUTPUT_FORMAT` with three arguments and `-EB`/`-EL`
(AArch64), `TARGET(binary)` in GNU mode, `EXTERN` extraction and GC
roots, `NOCROSSREFS`/`NOCROSSREFS_TO` (PLT, GOT, data, debug, local-label and
quoted names, GC'd or discarded referrers), `REGION_ALIAS` (chains, use
before MEMORY, redefinition, across scripts, GNU's alias quirks),
`LD_FEATURE("SANE_EXPR")` expression sections, `CONSTRUCTORS`,
`CREATE_OBJECT_SYMBOLS`, `SORT_NONE`, `REVERSE` and nestings,
`SORT_BY_INIT_PRIORITY` on `.ctors` and `.init_array`, `KEEP` with
`--gc-sections` and `/DISCARD/`, `DATA_SEGMENT_*` user scripts with
`-z relro/norelro/now` and several page sizes (x86-64 and AArch64),
`CONSTANT`, `SEGMENT_START` for `-T*` options, MEMORY expressions,
`INCLUDE` in MEMORY/SECTIONS/bodies and its search, multiple `-T`, `-dT`
with `-T` and INSERT, `ASSERT` outside SECTIONS, `PROVIDE` with `.`,
script symbols that a DSO also defines, `HIDDEN` with a version script,
quoted section names, `EXCLUDE_FILE` positions, `:phdr` without PHDRS, and
NOLOAD/`AT>` region LMAs.

Not filed: GNU `FORCE_COMMON_ALLOCATION` places commons in hash-table
order. `INHIBIT_COMMON_ALLOCATION` from a positional script under `-r`
works in GNU only because the check runs first; for an executable or
`-shared` GNU crashes with an internal error. LLD 23 accepts a
`/DISCARD/` of `.plt` or `.dynsym` and writes broken output, and errors on a
`.tbss` placed `> RAM AT> ROM` with a bogus region overflow. bald's
`ld -pie` writes no PT_PHDR without shared libraries, by design. GNU hangs
on a script that names itself in `INPUT`. Not in this area: GNU AArch64
`-pie` and `-shared` outputs export `.text` and `.data` section symbols in
`.dynsym`, and bald exports none.
