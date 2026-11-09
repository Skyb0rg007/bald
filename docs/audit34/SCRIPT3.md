# Audit 34 (round 5) — top-level linker-script commands (SCRIPT3)

Differential checks of `INPUT`/`GROUP`/`SEARCH_DIR`/`STARTUP`/`OUTPUT`/`EXTERN`,
positional (implicit) scripts vs `-T`/`-dT`, `INSERT`, `/DISCARD/` of linker
sections and related commands against GNU ld 2.44 (x86-64 cross build; 2.42
where noted) and ld.lld 23, bald run as `ld` and `ld.lld`. Tests are in
`crates/bald/tests/audit34_script3.rs`.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-SCRIPT3-01 | GNU mode: a positional `SECTIONS` before a later `-T`, or with any `-dT`, is laid out ahead of that script (`.mine` at 0, first); GNU always appends positional output sections after the `-T`/`-dT` layout (ld.lld's source-order rule applied to GNU) | wrong-output | crates/bald-args-script/src/lib.rs (positional append order), crates/bald-args-script-command/src/lib.rs:finish_default | `gnu_positional_sections_follow_a_later_t_or_dt_script` | failing |
| A34-SCRIPT3-02 | GNU mode: a positional `SECTIONS` script in a link with no `.rodata` moves `.data` to 0x402001 (code end's page offset kept); GNU's default script page-aligns the empty read-only segment start, 0x402000 | wrong-output | positional layout over the built-in script (bald-layout-builtin-reuse positional_snapshot / final dot) | `gnu_positional_sections_keep_page_aligned_data_without_rodata` | failing |
| A34-SCRIPT3-03 | GNU mode: a positional script redescribing `.text` makes the empty default `.bss` (`. = ALIGN(. != 0 ? 8 : 1)`) survive as a 6-byte NOBITS section; GNU drops it | wrong-output (low) | positional layout over the built-in script (empty `.bss` retention) | `gnu_positional_text_redescription_keeps_no_empty_bss` | failing |
| A34-SCRIPT3-04 | GNU mode: `INSERT AFTER/BEFORE` in a script read as an input file links; GNU 2.42/2.44 fail "`.text' not found for insert" (nested statement list) | accepts-invalid | crates/bald-args-script/src/lib.rs (positional INSERT) | `gnu_positional_insert_finds_no_anchor` | failing |
| A34-SCRIPT3-05 | GNU mode `-shared`: `/DISCARD/` of `.got.plt` or `.dynsym` links into broken output (JUMP_SLOT into `.plt`, relocations without DT_SYMTAB); GNU fails ("discarded output section", "could not find section .dynsym") | accepts-invalid | crates/bald-layout-script-pass/src/lib.rs:check_discarded_plt | `gnu_discarding_got_plt_or_dynsym_fails` | failing |
| A34-SCRIPT3-06 | GNU mode: an `EXTERN(name)`/`-u name` nothing defines is missing from an executable's `.symtab` (GNU keeps `U name`; bald does for `-shared`) | wrong-output (low) | executable `.symtab` emission of undefined roots | `gnu_unresolved_extern_stays_undefined_in_symtab` | failing |
| A34-SCRIPT3-07 | ld.lld mode: `INPUT(-lf)` followed by `SEARCH_DIR(B)` in the same script finds B/libf.a; LLD opens INPUT files while parsing ("unable to find library -lf") | accepts-invalid | ld.lld-mode script INPUT/SEARCH_DIR application | `lld_input_library_before_search_dir_is_not_found` | failing |
| A34-SCRIPT3-08 | ld.lld mode: script `INPUT(=/usr/lib/libsg.so)` records DT_NEEDED `<sysroot>/usr/lib/libsg.so`; LLD joins `sysroot + "/" + path` (`<sysroot>//usr/...`) | wrong-output (low) | crates/bald-args-values/src/lib.rs:expand_sysroot_path | `lld_sysroot_script_input_keeps_lld_separator` | failing |
