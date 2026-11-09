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
| A34-RAWFMT-08 | ld.lld mode `--oformat`: GNU name check applied — `elfxyz`/`elf_x86_64` refused, `default` accepted; LLD 23 ignores any `elf*` value and refuses everything else but `binary` | wrong-decision (low) | crates/bald-args-parse-c/src/optimization.rs (`--oformat` arms) | crates/bald-args/tests/audit34_rawfmt.rs::a34_rawfmt_lld_oformat_accepts_any_elf_prefix_and_refuses_default | verified on 2026-11-09 |
| A34-RAWFMT-09 | GNU raw output: no page step after a RELRO block that does not end on a page boundary — `--section-start` of a RELRO section (`.init_array`, `.tdata`) or an aligned `.init_array` — `.data` follows at once (0x700008 / 0x401ff1; GNU 0x701000 / 0x402000) | wrong-output | GNU headerless layout of a `--section-start` restart | crates/bald/tests/audit34_rawfmt.rs::raw_output_keeps_relro_page_after_a_moved_relro_section | verified on 2026-11-09 |
| A34-RAWFMT-10 | Raw output refused "TLS sections are not adjacent" (`--section-start=.tbss=`); GNU only checks this when mapping ELF segments and writes the raw image | rejects-valid (low) | TLS adjacency check not skipped for raw output | crates/bald/tests/audit34_rawfmt.rs::raw_output_does_not_require_adjacent_tls_sections | verified on 2026-11-09 |
| A34-RAWFMT-11 | GNU raw output: RELRO block start rounded down to the `.tbss` alignment (`.tdata` 0x401fc0 / 0x401000; GNU 0x401ff8 / 0x401f80) | wrong-output | GNU raw-output RELRO placement (bald-layout-builtin-reuse gaps::layout) | crates/bald/tests/audit34_rawfmt.rs::raw_output_relro_start_ignores_tbss_alignment | verified on 2026-11-09 |
| A34-RAWFMT-12 | GNU `--section-start` for a default-script section with no inputs (`.init_array`, `.tdata`, `.tbss`, `.got`, `.data.rel.ro`, `.eh_frame`) is ignored; GNU still sets `.` there (`.data` 0x500100, bald 0x402000) — only `.text`/`.rodata`/`.data` are handled | wrong-output | crates/bald-layout-builtin-segments/src/lib.rs:empty_starts_with_cursor | crates/bald/tests/audit34_rawfmt.rs::section_start_of_an_absent_default_section_moves_the_layout | verified on 2026-11-09 |
| A34-RAWFMT-13 | GNU raw output: after an empty `.rodata` placed by `--section-start=.rodata=0x500100`, `.data` stays at 0x500100; GNU (and bald's ELF) apply DATA_SEGMENT_ALIGN: 0x501100 | wrong-output | GNU headerless inherited empty-`.rodata` start (bald-layout-builtin-segments) | crates/bald/tests/audit34_rawfmt.rs::raw_output_keeps_data_segment_align_after_an_empty_rodata_start | verified on 2026-11-09 |
| A34-RAWFMT-14 | GNU raw output: no `lang_size_segment` page-saving re-size of `DATA_SEGMENT_ALIGN` (0x100 bytes `.rodata` + 4096-aligned `.data`: bald `.data` 0x403000, GNU 0x402000) | wrong-output | GNU headerless built-in layout (data-segment start) | crates/bald/tests/audit34_rawfmt.rs::raw_output_data_segment_align_saves_a_page_like_gnu | verified on 2026-11-09 |
| A34-RAWFMT-15 | GNU `-Ttext`/`-Tdata`/`--section-start` at an address below the input alignment: inputs placed at the address itself (`_start` 0x400008 for a 16-aligned input, `d` 0x600004 for an 8-aligned one, a page-aligned input at 0x7c00); GNU pads inside the section (0x400010 / 0x600008 / 0x8000); incomplete repair of F1845 | wrong-output | GNU built-in layout explicit section start (bald-layout-builtin-segments) | crates/bald/tests/audit34_rawfmt.rs::section_start_keeps_input_alignment_inside_the_section | verified on 2026-11-09 |
| A34-RAWFMT-16 | GNU: an orphan placed below the image (`--section-start=.foo=0x7c00`) with a leading SHT_NOTE and max page > 4 KiB (x86-64 `-z max-page-size=0x200000`, AArch64 by default) shifts the note and the whole image up one max page (`.text` 0x800000 / AArch64 0x410134; GNU 0x600000 / 0x400134) | wrong-output | GNU built-in layout, below-image orphan carrying the headers (bald-layout-builtin-segments) | crates/bald/tests/audit34_rawfmt.rs::orphan_below_the_image_keeps_a_leading_note_in_place | verified on 2026-11-09 |
| A34-RAWFMT-17 | `--oformat ihex`/`srec`: consecutive script data statements and fills (`BYTE(1) SHORT(2)`, `LONG(5) LONG(6)`, `. = ALIGN(4); LONG(5)`) merged into one record run; GNU writes (and breaks records at) each one | wrong-output (record layout, low) | crates/bald-output-records/src/lib.rs:pieces | crates/bald/tests/audit34_rawfmt.rs::ihex_records_break_at_each_data_statement | verified on 2026-11-09 |

Notes. A34-RAWFMT-01 has a likely few-line repair (set `.text`'s SHF_WRITE for
`-N` after `order_sections` instead of before it); it was not applied because it
could not be checked against the whole-linker suite from this worktree.

The patch suggested for -01 is in the round's scratch notes. A34-RAWFMT-05 and
-08 were fixed in the argument parser and checked with `cargo test -p bald-args`.

These areas agreed with the references. Raw `binary`/`ihex`/`srec` images from
SECTIONS scripts with AT()/LMA gaps, NOBITS, empty and NOLOAD sections, and
MEMORY/`AT>` firmware layouts (random-script differential, about 250 seeds against
GNU 2.42 and 150 against LLD 23; ARM Cortex-M script equal to `objcopy -O binary`).
Also: `-pie`/`-shared`/`--build-id` raw images on x86-64 and i386; ihex extended
segment/linear records and srec S1/S2/S3 selection; and `-r --oformat binary`
refused when the inputs have relocations.

On `-b binary`: symbol mangling of relative, `./`, absolute, `//` and space paths,
`-l:`/`-l` lookups, script `INPUT`, `TARGET(binary)`, archives read as blobs, and
`-b` persistence up to the next `-b`. Also `-b default`/`elf64-x86-64`, empty
files, duplicates, `--gc-sections`/`-s`, `-r -b binary`, and LLD's `--format`
value set.

On the ELF side: `--oformat` ELF names against GNU (class and machine conversions
are refused as documented), `OUTPUT_FORMAT` against `--oformat` precedence in
both personalities, and `--image-base` with raw output against GNU 2.44.

Not filed: GNU 2.42's "cannot change output format" refusal on AArch64, RISC-V
and ARM (bald accepts, an extension) and GNU `-r --oformat binary` with
relocation-free inputs (bald refuses, deliberately). Also not filed: `-T script
-EB` order sensitivity for three-name `OUTPUT_FORMAT` (GNU only honours `-EB`/`-EL`
given before `-T`; only contrived scripts show it) and the documented ld.lld-mode
page-separated layout.

## Latest-hundred revalidation — 2026-11-09

Selected findings A34-RAWFMT-08 through -17 already have source repairs in
`dedf037007` and `43e59f5ed1` (with -08 fixed earlier in the argument parser).
The inherited repairs cover generic absent default-section starts, raw-output
page and TLS rules, input alignment within explicit starts, low-address orphan
placement, and Intel HEX/S-record breaks at individual script writes. No new
production change was needed during inspection. The regression checks are
queued; pending status does not claim a passing test result.

Validation commands:

- `cargo test -p bald --test audit34_rawfmt -- --nocapture`
- `cargo test -p bald-args --test audit34_rawfmt`

Selected latest-hundred findings were revalidated on 2026-11-09 against the
integrated debug binary. See [the frozen inventory](latest100-2026-11-09.md)
for scope; existing source repairs are inherited rather than claimed as new.
