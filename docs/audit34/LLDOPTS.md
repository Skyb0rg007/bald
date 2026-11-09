# Audit 34 — ld.lld option effects (LLDOPTS)

Round 4. Effect on the output of ELF options in bald's `ld.lld`
personality against LLD 23.1.1 (`target/reference-lld/*/ld.lld`), on small
llvm-mc/clang inputs. Areas owned by earlier ledgers (DIAG warnings/errors,
RELOCPACK packing, LAYOUT gc/icf/merge basics, REPORTS maps, LTO) are
excluded.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-LLDOPTS-01 | `--package-metadata=` (empty last value) writes an empty `.note.package`; LLD writes no note | wrong-output (low) | `crates/bald-args-package-metadata/src/lib.rs` `parse_package_metadata` | `crates/bald-args-package-metadata/tests/package_metadata.rs::a34_lldopts_01_lld_empty_value_requests_no_note` | verified on 2026-11-09 |
| A34-LLDOPTS-02 | `-r --package-metadata=JSON` writes `.note.package` into the relocatable object; LLD adds it to final links only (GNU ld keeps it, so ld.lld mode only) | wrong-output (low) | `crates/bald-layout-bin/src/lib.rs` (package note creation) | `crates/bald/tests/audit34_lldopts.rs::lld_relocatable_link_writes_no_package_note` | verified on 2026-11-09 |
| A34-LLDOPTS-03 | `--reproduce` stores one file twice when two spellings reach it (`-L. -lz` → `./libz.a`, plus `libz.a`); LLD's TarWriter skips stored paths | wrong-output (low) | `crates/bald-reproduce/src/lib.rs` `write` (dedup on raw paths, before normalising) | `crates/bald/tests/audit34_lldopts.rs::lld_reproduce_stores_a_file_once` | verified on 2026-11-09 |
| A34-LLDOPTS-04 | ld.lld mode synthesizes `STT_FILE` symbols (named after an object without one, plus an empty one before demoted hidden symbols); LLD copies input locals only (GNU rule leaking into ld.lld mode) | wrong-output (metadata) | `crates/bald-layout-assign-locals/src/lib.rs` (FILE record from `origin.file_names`) | `crates/bald/tests/audit34_lldopts.rs::lld_symtab_has_no_synthesized_file_symbols` | verified on 2026-11-09 |
| A34-LLDOPTS-05 | `-z nocombreloc` still writes `DT_RELACOUNT` (and sorts); LLD writes it only under `-z combreloc` | wrong-output (metadata) | `crates/bald-output-dyn-tables/src/table.rs` | `crates/bald/tests/audit34_lldopts.rs::lld_nocombreloc_writes_no_relacount` | verified on 2026-11-09 |
| A34-LLDOPTS-06 | x86-64 `.ltext` is placed right after `.text`, between small code and `.rodata`/`.data`; LLD ranks `.ltext` first so large code never pushes small data out of PC32 reach | link failure on large inputs | built-in ld.lld order (`crates/bald-layout-builtin-order` `key`/`sort_lld`) | `crates/bald/tests/audit34_lldopts.rs::lld_large_text_is_placed_before_small_sections` | verified on 2026-11-09 |
| A34-LLDOPTS-07 | `-z lrodata-after-bss` is warned and ignored (documented); LLD 23 moves `.lrodata` after `.lbss` | wrong-output | `crates/bald-args-values` `handle_z`; built-in layout | `crates/bald/tests/audit34_lldopts.rs::lld_lrodata_after_bss_moves_lrodata_after_lbss` | verified on 2026-11-09 |
| A34-LLDOPTS-08 | `--unique` merges two mergeable inputs (`.rodata.str1.1`) into one `.rodata`; LLD gives each its own output section | wrong-output (low) | `--unique` orphan binning (`crates/bald-layout-bin`) | `crates/bald/tests/audit34_lldopts.rs::lld_unique_keeps_mergeable_inputs_apart` | verified on 2026-11-09 |
| A34-LLDOPTS-09 | LoongArch: an adjacent `GOT_PC_HI20`/`GOT_PC_LO12` pair against a non-preemptible symbol stays a GOT load without `R_LARCH_RELAX` markers or under `--no-relax`; LLD 23 rewrites it to `pcalau12i`+`addi.d` in both cases | wrong-output (extra GOT slot/load) | `crates/bald-reloc-scan-loongarch64/src/lib.rs` `relaxable_pair`/`relaxable_got_load` | `crates/bald/tests/audit34_lldopts.rs::lld_loongarch_got_pair_becomes_pc_relative_without_relaxation` | verified on 2026-11-09 |
| A34-LLDOPTS-10 | `--shuffle-sections` (e.g. `'.text*=-1'`) permutes sections already placed by `--symbol-ordering-file`/`--call-graph-ordering-file`; LLD shuffles the input list first and then applies the ordering priorities, so ordered sections stay first | wrong-output | `crates/bald-layout-bin-ordering/src/lib.rs` (shuffle/reverse pass after ordering) | `crates/bald/tests/audit34_lldopts.rs::lld_shuffle_sections_keeps_ordering_file_priorities` | verified on 2026-11-09 |
| A34-LLDOPTS-11 | ld.lld-mode `--print-gc-sections`, `--print-icf-sections` and `-y` lines carry a `bald: ` prefix and GNU's `'.sec' in file 'f.o'` quoting; LLD prints `removing unused section t.o:(.text.dead)` unprefixed | wrong-output (report format) | `crates/bald-gc-state/src/report.rs`, `crates/bald-elf-finish-resolution/src/post_resolution.rs`, `crates/bald-elf-reports/src/symbol_trace.rs` | `crates/bald/tests/audit34_lldopts.rs::lld_report_lines_use_lld_format` | verified on 2026-11-09 |
| A34-LLDOPTS-12 | ld.lld-mode `-y` omits `lazy definition of X` for an archive symbol later extracted, and `<internal>: reference to X` for `-u X` that extracts; LLD 23 prints both | wrong-output (trace lines missing) | `crates/bald-elf-reports/src/symbol_trace.rs` `visit` | `crates/bald/tests/audit34_lldopts.rs::lld_trace_symbol_reports_lazy_and_command_line_references` | verified on 2026-11-09 |
| A34-LLDOPTS-13 | `--shuffle-sections` is ignored under a `SECTIONS` script ("the script's order governs"); LLD 23 feeds each input-section description its matches in shuffled order (`*(.text.f*)` with `'*=-1'` reversed) | wrong-output | `crates/bald-layout-bin-ordering/src/lib.rs` (`scripted` branch) | `crates/bald/tests/audit34_lldopts.rs::lld_shuffle_sections_applies_under_a_script` | verified on 2026-11-09 |
| A34-LLDOPTS-14 | An input `.bss.rel.ro` (NOBITS RELRO) moves the whole RELRO run ahead of `.text`, into an RW first LOAD that also maps the ELF headers; a writable-executable input (`"awx"`) is likewise placed before `.text`. LLD keeps `.rodata .text RELRO .data` (and `.wx` after `.text`) | wrong-output (layout; writable headers) | `crates/bald-layout-builtin-order/src/lib.rs` `sort_lld` (raw ranks `30`/`27` against `small_rank`'s `rank * 4` keys) | `crates/bald/tests/audit34_lldopts.rs::lld_nobits_relro_input_keeps_relro_after_text` | verified on 2026-11-09 |
| A34-LLDOPTS-15 | `--icf=all -z keep-text-section-prefix` folds identical functions across `.text.hot`/`.text`/`.text.unlikely`; LLD folds only within one output section | wrong-output (hot/cold code merged) | `crates/bald-icf/src/lib.rs` (`separate_outputs` only with a script) | `crates/bald/tests/audit34_lldopts.rs::lld_icf_keeps_text_prefix_outputs_apart` | verified on 2026-11-09 |
| A34-LLDOPTS-16 | LoongArch `--no-relax` keeps initial-exec TLS (`pcalau12i`+`ld.d` from a GOT slot); LLD 23 still rewrites IE to LE under `--no-relax` | wrong-output (extra GOT slot/load) | `crates/bald-output-apply-loongarch64/src/lib.rs` (IE→LE arm gated on `layout.x86_relax`) | `crates/bald/tests/audit34_lldopts.rs::lld_loongarch_tls_ie_becomes_le_under_no_relax` | verified on 2026-11-09 |

A34-LLDOPTS-14's trigger is any NOBITS section the built-in layout treats as
RELRO (`.bss.rel.ro`, or NOBITS `.ctors`/`.init_array`/`.data.rel.ro*`
inputs): a section-kind fuzz against LLD found no other route to a writable
first LOAD.

## Coverage notes (not filed)

Compared with LLD 23 and found equivalent: `--symbol-ordering-file` with
several symbols per section, locals, weak/COMDAT copies, merge sections,
ICF-folded symbols, `.init`/`.init_array`, comments and CRLF in the file;
`--call-graph-ordering-file` and `.llvm.call-graph-profile` with
`--call-graph-profile-sort=cdsort|hfsort|none` (100 random graphs, also
across `-z keep-text-section-prefix` outputs and through `-r`);
`--print-symbol-order` for hfsort; `--icf=all|safe` with `--keep-unique`,
`.llvm_addrsig` present/absent, `-shared`/`-Bsymbolic`/`--export-dynamic`,
`--ignore-*-address-equality`; `--undefined-glob` (extraction, not a GC
root); `--discard-all|locals|none` (with `-save-temp-labels`), in `-r` and
`--emit-relocs`; `--strip-all`/`--strip-debug` with `-r`;
`--export-dynamic-symbol(-list)`/`--dynamic-list` (C++ patterns, binding
in `-shared`, GC roots); `-z nognustack`, `-z nosectionheader`,
`-z rodynamic`, `-z start-stop-visibility`, `-z keep-text-section-prefix`;
`--build-id` styles and hex forms; `--hash-style` (dlsym of 300 symbols at
run time with each style); `--remap-inputs(-file)` on command-line inputs;
`--print-archive-stats`; `--default-script`/`-dT` precedence; `--unique`
under a script; `--target2`; x86-64/i386/AArch64/RISC-V TLS rewrites under
`--no-relax`; RISC-V `--relax-gp`; `--package-metadata` percent decoding.

Divergences seen and not counted:

- Layout choices documented in `docs/compatibility.md` /
  `docs/output-order-policy.md`: `-z separate-loadable-segments` by
  default, `.rodata` after `.text`, SPARC's 8 KiB page size, no LLD
  `.comment` string, ICF-folded symbols dropped from `.symtab`.
- RELRO end is padded to `max-page-size` regardless of
  `-z common-page-size` (LLD uses the common page size); larger files only.
- `--shuffle-sections` uses bald's own permutation for a given seed (only
  `-1` reversal is comparable) and never moves `.init`/`.fini`/arrays.
- Missed optimisations with runtime-equivalent output: AArch64
  `adrp`+`add` → `adr`, PowerPC64 TOC-indirect → TOC-relative (as noted by
  XARCH); balanced partitioning (`--bp-compression-sort=function`) gives a
  different, still deterministic, order.
- `--print-symbol-order` is written for cdsort (LLD 23 writes it only for
  hfsort); `-t` lists extracted members in file order (LLD in extraction
  order); `--dependency-file` escapes the target and indents differently,
  and lists the `--call-graph-ordering-file`.
- Refused as not implemented (explicit errors, not silent): `-z rel`/
  `-z rela`, `--enable-non-contiguous-regions`,
  `--randomize-section-padding`. Ignored with a warning but with no visible
  LLD effect on small inputs: `-z keep-data-section-prefix`.
- Acceptance differences left to DIAG: `--remap-inputs` of a name that does
  not exist via `INPUT()`/`INCLUDE`/`--version-script` (LLD fails),
  `--target2=abs` in a PIE (LLD refuses), `--zero-to-bss`, `--mllvm`.

## Repair validation — 2026-11-09

All 17 methods in `audit34_lldopts` pass on the integrated debug binary
(`target/debug/deps/audit34_lldopts-a92d0af737e58a74 --test-threads=1`,
with the configured LLVM 18 tools). Entries 02–14 were already repaired on
the starting main; this change repairs 15 and 16.

ICF now mixes the built-in text-output identity into candidate seeds before
the initial refinement when `-z keep-text-section-prefix` is active. It does
so after recording reusable candidate proofs, preserving their option-neutral
identity. The ordinary no-script/no-prefix path retains its existing work.
The additional regression covers all seven text outputs, confirms identical
functions still fold within each output, and checks ordinary folding when
the option is absent.

LoongArch IE-to-LE rewriting is independent of `--no-relax`, as in LLD.
The existing complete-pair, executable, loader-binding and offset checks
remain in force. Additional coverage exercises PIE/non-PIE/shared outputs
with and without assembler relaxation markers: executables rewrite the
load while shared-library accesses retain it.

Crate-size, path-attribute and wildcard-import guards pass. Performance
qualification is recorded with the integrated latest-hundred campaign.

Selected latest-hundred findings were revalidated on 2026-11-09 against the
integrated debug binary. See [the frozen inventory](latest100-2026-11-09.md)
for scope; existing source repairs are inherited rather than claimed as new.
