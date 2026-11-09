# Audit 34 (round 3) — RAWFMT: raw output formats, `-b binary`, embedded-style links

Differential checks of `--oformat binary|ihex|srec`, `--oformat elf*` names,
`-b`/`--format` inputs and `-N`/`-n`/script-placed bare-metal images against
GNU ld 2.42 (system and cross), GNU ld 2.44 (cross) and ld.lld 23, bald run as
`ld` and `ld.lld`.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-RAWFMT-01 | GNU `-N`: `.text` is ordered after `.rodata`/`.data` (raw image starts with data; `-N -Ttext=X` leaves data below the code); regression from the A34-GNUDEFAULT-01 repair, which sets SHF_WRITE on `.text` before ordering | wrong-output | crates/bald-layout-assign-sections/src/lib.rs:prepare | crates/bald/tests/audit34_rawfmt.rs::omagic_keeps_text_ahead_of_data | failing |
| A34-RAWFMT-02 | Raw `binary`/`ihex`/`srec` output warns "LOAD segment ... has RWX permissions" (GNU/LLD: no warning, a raw image has no segments) | wrong-output (diagnostic, low) | RWX-segment warning on the staged ELF image | crates/bald/tests/audit34_rawfmt.rs::raw_output_does_not_warn_about_rwx_segments | failing |
| A34-RAWFMT-03 | Built-in layout with no `.text` input section (only `-b binary` inputs, or data-only objects): first data placed in the header page (0x400078) instead of GNU's 0x401000 (x86-64) / 0x410078 (AArch64) / 0x11078 (RISC-V) | wrong-output (low) | bald-layout-builtin-segments (first segment not page-separated without code) | crates/bald/tests/audit34_rawfmt.rs::link_without_text_section_aligns_the_first_data_like_gnu | failing |
| A34-RAWFMT-04 | ld.lld mode: only `-b binary` inputs and no `-m` links; LLD 23 errors "target emulation unknown: -m or at least one .o file required" | accepts-invalid (low) | ld.lld-mode target selection | crates/bald/tests/audit34_rawfmt.rs::lld_binary_only_inputs_need_an_emulation | failing |
| A34-RAWFMT-05 | `--push-state`/`--pop-state` save and restore the `-b` input format (both personalities) and `--start-lib` (ld.lld); GNU ld and LLD save only as-needed/static/whole-archive(/copy-dt-needed) | wrong-output | crates/bald-args-state/src/lib.rs:InputScope::push_state/pop_state | crates/bald-args/tests/audit34_rawfmt.rs::a34_rawfmt_push_state_does_not_save_the_input_format | fixed |
| A34-RAWFMT-06 | GNU scripts: a description removed because all its inputs are empty ignores its address for `.` (`.s0 0x5000 : {empty} .s1 . + 0x30 :` → 0x1031, GNU 0x5030); correct when no input matches | wrong-output | GNU-mode script walk for descriptions emptied of zero-size inputs | crates/bald/tests/audit34_rawfmt.rs::removed_description_with_empty_inputs_still_sets_dot | failing |
| A34-RAWFMT-07 | GNU raw output: an addressed `(NOLOAD)` section after another NOLOAD section makes the next address-less section follow the first NOLOAD section (image 265 bytes, GNU 9) | wrong-output | crates/bald-layout-script-output/src/pass.rs:finish_empty_load / raw region cursor | crates/bald/tests/audit34_rawfmt.rs::raw_cursor_ignores_addressed_noload_after_noload | failing |
| A34-RAWFMT-08 | ld.lld mode `--oformat`: GNU name check applied — `elfxyz`/`elf_x86_64` refused, `default` accepted; LLD 23 ignores any `elf*` value and refuses everything else but `binary` | wrong-decision (low) | crates/bald-args-parse-c/src/optimization.rs (`--oformat` arms) | crates/bald-args/tests/audit34_rawfmt.rs::a34_rawfmt_lld_oformat_accepts_any_elf_prefix_and_refuses_default | fixed |
| A34-RAWFMT-09 | GNU raw output: `--section-start` of a RELRO section (`.init_array`, `.tdata`) drops the RELRO page step, `.data` follows at once (0x700008; GNU and bald's own ELF 0x701000) | wrong-output | GNU headerless layout of a `--section-start` restart | crates/bald/tests/audit34_rawfmt.rs::raw_output_keeps_relro_page_after_a_moved_relro_section | failing |
| A34-RAWFMT-10 | Raw output refused "TLS sections are not adjacent" (`--section-start=.tbss=`); GNU only checks this when mapping ELF segments and writes the raw image | rejects-valid (low) | TLS adjacency check not skipped for raw output | crates/bald/tests/audit34_rawfmt.rs::raw_output_does_not_require_adjacent_tls_sections | failing |

Notes. A34-RAWFMT-01 has a likely few-line repair (set `.text`'s SHF_WRITE for
`-N` after `order_sections` instead of before it); it was not applied because it
could not be checked against the whole-linker suite from this worktree.
