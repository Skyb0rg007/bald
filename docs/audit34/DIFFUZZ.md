# Audit 34 — layout-independent differential fuzzing (DIFFUZZ)

Method: instead of diffing bytes or section tables (which legitimately
differ between linkers), each fuzzer makes the comparison
layout-independent or exact where the personality promises exactness:

- **Symbolizing data/code probes.** Random objects (1–5 per link) with
  local/global/hidden/protected/weak symbols, COMDAT groups, commons,
  `SHF_MERGE` strings, `.p2align` up to 4096, and probe tables of
  `.quad sym+addend` words plus code probes (`lea sym(%rip)`,
  `mov sym@GOTPCREL(%rip)`, `movabs $sym`). After linking, every probe is
  decoded (lea / GOT load / relaxed `mov $imm`) and mapped back to
  `symbol+offset` (or string contents for merged strings), so linkers with
  different layouts compare equal exactly when they resolve the same
  thing. Compared bald against GNU ld 2.42 and LLD 23.1.1 in both
  personalities over 23 modes (archives, `--start-group`, `-r` then link,
  `--gc-sections`, `--icf=all`, `--sort-section`, `-z separate-code`,
  `-pie`, `--no-relax`): 1,600 x86-64 seeds (600 with code probes and
  PIE modes); 60 seeds on each of AArch64,
  RISC-V 64/32, i386, ARM, ppc64/ppc64le, s390x, LoongArch64 and SPARC64
  (data probes; GNU cross ld where installed). The same idea on PE/COFF
  (`lld-link`, `/debug:symtab`, `$`-grouped sections, COMDAT selections,
  `/opt:ref`, `/opt:icf`, `/order`, archives; 300 seeds) and Mach-O
  (`ld64.lld`, `-no_fixup_chains` dylibs, `.subsections_via_symbols`,
  weak definitions, `-dead_strip`, `--icf=all`, `-order_file`, archives;
  320 seeds on arm64 and x86-64).
- **Exact script layouts.** Random `SECTIONS` scripts over random objects:
  assignments, `PROVIDE[_HIDDEN]`, `. = ALIGN`, `. +=`, data commands,
  `KEEP`, `SORT_BY_NAME`/`SORT_BY_ALIGNMENT`, `AT`, `: ALIGN`, `SUBALIGN`,
  address expressions with `ADDR`/`SIZEOF`/`LOADADDR`/`ALIGNOF`, `MAX`/`MIN`,
  `DEFINED() ?:`, forward references; every output-section address/size
  and every symbol value compared exactly (GNU ld 2.42 for the GNU
  personality, LLD 23 for ld.lld; 400 seeds).
- **Incremental relinks.** Lua 5.4 linked with `--incremental`, then 50–120
  random edits per run (new/removed/changed functions and data reached
  through weak references from an unchanged object, string and BSS
  growth, TLS, calls into other objects), each relinked incrementally and
  from scratch (`BALD_CACHE=0`) and run; patch-link outputs checked for
  byte identity. x86-64 (PIE, non-PIE, `--gc-sections`, `-z now`,
  `--icf=all`, RELR, `-g`; both personalities), RISC-V 64 and AArch64
  under qemu. Also library changes under an unchanged executable (copy
  relocation size, new versions, removed weak definitions).
- **Real programs.** Lua 5.4, SQLite 3 (FTS5, JSON) and zstd built with
  gcc 13 / clang 18, linked in nine modes (PIE, non-PIE, static,
  static-PIE, gc, ICF, hardened, no separate-code, shared library) by GNU
  ld, LLD, and bald in both personalities, on x86-64 natively and on
  AArch64 and RISC-V 64 under qemu; GCC LTO and Clang full/thin LTO;
  layout options (`-Ttext-segment`, `-Ttext`/`-Tdata`/`-Tbss`,
  `--section-start`, page sizes, `-N`/`-n`) and lld-only options
  (ordering files, `--shuffle-sections`, `--pack-dyn-relocs`,
  `-z rodynamic`, `--compress-debug-sections`, `--gdb-index`). The 240
  bald outputs checked with `scripts/verify-output.py` break no rule that
  GNU ld's own outputs do not break too (its `[relro]` rule flags the
  24-byte `.got.plt` head GNU puts in RELRO, in both).

Tests: `crates/bald/tests/audit3_scripts.rs`, `crates/bald/tests/audit34_dsoin.rs`.

Harnesses: `scripts/fuzz-symbolized-elf.py`, `fuzz-symbolized-pe.py`,
`fuzz-symbolized-macho.py` (shared code in `scripts/fuzz_probes.py`),
`scripts/fuzz-script-exact.py` (with `--reduce`) and
`scripts/fuzz-incremental-lua.py`; see `scripts/README.md`. All five run
in `scripts/test-all.sh --full` (and nightly's fuzz stage) under the
`FUZZ_SECS` budget; the script fuzzer gates only on crashes and hangs
there (`--strict` gates on every disagreement).

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-DIFFUZZ-01 | GNU mode warns "type and size of dynamic symbol `x' are not defined" for imports no library answers (gcc crtbeginS.o's weak `__cxa_finalize`/`_ITM_*` once `--as-needed` drops libc, so every ordinary `gcc -shared` link warned) and for untyped library definitions reached by a PLT call; GNU ld 2.42 warns only for a library's own uncalled definition. Same root cause as A34-FIXREGRESS6-01 and A34-X86_64-02, filed concurrently | rejection under `--fatal-warnings` | `crates/bald-layout-dyn-imports/src/lib.rs` `classify` | `audit34_dsoin.rs::gnu_does_not_warn_about_a_weak_import_no_library_answers` (also FIXREGRESS6-01, X86_64-02) | fixed |
| A34-DIFFUZZ-02 | ld.lld mode: a script whose addresses split more LOADs than lld's flag-based prediction (`.bss 0x300` below `.text` with an orphan `.data` between) reserved a program-header table one entry short; PT_PHDR no longer fitted and the link failed "internal error: planned and emitted real program-header counts differ" (3 of 400 fuzzed scripts; LLD 23 links them, one with a corrupt `p_memsz`) | rejection (internal error) | `crates/bald-layout-script-pass/src/lib.rs` (header count vs. real headers) | `audit3_scripts.rs::lld_script_with_more_loads_than_predicted_sizes_the_header_table` | fixed |
| A34-DIFFUZZ-03 | GNU mode: a symbol assigned from `.` outside every output section (or from `ABSOLUTE(.)`) took its final section while the script was still evaluated; GNU keeps it absolute until `ldexp_finalize_syms`, so inside a later output section (where absolute symbols read as numbers) `s = s1;`, `MAX(s1, .)`, `s1 & m`, `DEFINED(s1) ? s1 : 0` and `. - s1` all differed by a section base (e.g. 0x200008 vs GNU's 0x400108) | wrong-output | `crates/bald-layout-script-regions/src/lib.rs` `bind_value`, `crates/bald-script-symbol-types/src/offsets.rs` `DotSections` | `audit3_scripts.rs::gnu_top_level_dot_symbol_reads_as_a_number_inside_a_later_section` | fixed |
| A34-DIFFUZZ-04 | GNU mode: after an output section left empty but for assignments and removed, the next output section started at the `: ALIGN(n)`-moved `.`; GNU ld starts it where the removed section began (an intervening top-level statement still sees the moved `.`), as bald already did after an address expression | wrong-output (layout) | `crates/bald-layout-script-walk/src/walker.rs` absent-section path, `crates/bald-layout-script-empty/src/lib.rs` `resumes_next` | `audit3_scripts.rs::gnu_removed_aligned_empty_section_does_not_move_the_next_section` | fixed |
| A34-DIFFUZZ-05 | GNU mode: archive-extraction planning looped forever (100% CPU, the link never finished) on a script with a guarded read of a `PROVIDE`d symbol (`PROVIDE(s3 = s2); … DEFINED(s3) ? s5 : (s5 - s3)`): each fixed-point pass dropped the read before crediting the provider and restored it after, so every pass saw a change. GNU ld 2.42 reports the script's error at once. Found by `fuzz-script-exact.py` once it ran under a time budget | hang | `crates/bald-resolve-extract-expressions/src/lib.rs` `expand` (settles when a pass ends where it began; bounded) | `audit3_scripts.rs::gnu_guarded_read_of_a_provided_symbol_settles` | fixed |

Verification: each test fails on the code before its repair and passes
after; the repairs were checked against 53 script/layout suites (566
tests, identical results apart from the new tests; 12 pre-existing
failures, mostly `audit34_scriptdyn`) and by re-running the fuzzers. The
first version of the A34-DIFFUZZ-02 repair compared with the planned
header count (which includes convergence padding) and enlarged lld tables
in about 25 of 400 fuzzed scripts that had matched LLD 23; the follow-up
compares with the headers the pass produced, and per-seed results then
differ from the unrepaired code only in the three internal-error scripts
(and one where LLD 23 itself fails "output file too large").

Clean (no divergence found): symbolized data and code probes on every
architecture, format and mode above, including GOTPCRELX relaxation
targets, weak/COMDAT/common selection, archive extraction order and
merged-string addends; incremental relinks (in-place patches byte-identical
to scratch incremental links, re-placed images behaving like full links) on
x86-64, AArch64 and RISC-V 64; the real programs in every mode; output
determinism across `--threads=1..4`; objects with 70,000 sections
(`SHN_XINDEX`, `-r` round trips read back by GNU ld and LLD); C++ version
scripts with `extern "C++"` patterns.

Seen, not counted:
- GNU mode `LOADADDR(x)` for a section whose `AT()` reads `.`: GNU ld 2.42
  re-evaluates the `AT` expression with the current `.` at each
  `LOADADDR`, so it disagrees with its own p_paddr/LMA; bald returns the
  LMA. A reference quirk.
- GNU mode: a `PROVIDE`d symbol referenced only in the untaken branch of
  `?:` is defined by bald, not by GNU ld 2.42 (an extra `.symtab` entry).
- GNU mode: an orphan placed around a removed empty section can start 4
  bytes later in GNU ld (a script symbol defined there differs); and one
  random script (`.rodata ALIGNOF(.text) : { … } .data ALIGN(0x1000) : { }
  .data2 ALIGN(4) : { … }` with code orphans) puts `.data2` at the
  pre-`.data` `.` and is refused for overlapping LMAs, where GNU ld 2.42
  places it at 0x1000. Neither reduced to an orphan-free script.
- ld.lld mode applies `SUBALIGN(n)` to orphan inputs that join a
  same-named script section (`.text : SUBALIGN(8) { }` with plain `.text`
  inputs); LLD 23 places those at their own alignment (GNU ld applies
  it, as bald's GNU mode does). Layout only; found by
  `fuzz-script-exact.py` seed 11.
- GNU mode refuses a relocation that points 2 bytes past the end of a
  merged-string section ("does not fall inside any merge fragment");
  GNU ld 2.42 warns "access beyond end of merged section" and links.
- `--defsym=abd=1` (a name that lexes as a suffixed number in GNU's
  defsym grammar) is accepted; GNU ld 2.42 reports a syntax error.
- GNU ld 2.42 refuses a `-pie` text `R_X86_64_64` against a protected
  symbol defined in the executable itself ("copy relocation against
  non-copyable protected symbol"); bald links it with a text relocation.
  Not checked against 2.44.

## Backward-section reference limitation

Exact-script seed 107762 moves `.data2` back from the `0x10000` group to
`0x2000`. GNU ld 2.44 accepts; LLD 23 rejects with an unsigned-wrap-sized
"output file too large" diagnostic even after all addresses are made
numeric. Both bald personalities emit bounded ELF files with complete,
page-consistent LOAD coverage. A sorted, explicit-PHDR LLD control preserves
those exact allocated section fields and bytes, confirming this is a
reference file-offset failure rather than invalid requested allocations.
`script_backwards_load_pages.rs::fixed_backwards_sections_match_gnu_and_have_complete_load_coverage`
checks the reduced fixture's fields, bytes, physical extents and effective
page mappings, and compares bald's GNU result with genuine GNU ld when
available. It does not require future LLD versions to retain this failure;
the fuzzer continues to report rc differences without a blanket exemption.
