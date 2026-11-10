# Audit 34 (round 16) — FIXREGRESS13: regressions after FIXREGRESS12, and incremental-relink sanity checks

Repair update (2026-11-10): the filed round-16 findings below are addressed;
see [repair details and rebuilt validation](round16-repairs.md). Discovery
statuses and older coverage notes describe their original baselines.

Round 16 strict criteria: only (A) run-time divergences, (B) linker
crashes, (C) output a real consumer misreads, and (D) valid links refused
are counted. Every probe value was compared individually (exit codes and
printed values per case, no hashes).

**Result: 2 distinct strict-criteria bugs (both A), neither fixed.** One is a
regression from `e80881e8e8`, which predates FIXREGRESS12's base but was not
caught there. The other is an older gap in the ELF re-placing patch, found by
the incremental-relink sanity check. No source commit after `bee2597e37`
introduced a strict-criteria regression.

| ID | Cat | Title | Severity | File:function | Test | Status |
|----|-----|-------|----------|---------------|------|--------|
| A34-FIXREGRESS13-01 | A | ELF re-placing patch: a changed object that reads `__data_start`/`_edata`/`__bss_start`/`_end` sees the full link's values, while the patch has moved that object's own data above them. A Boehm-GC-style root check fails | wrong-output | `bald-elf-replace-relink/src/complete.rs`:`transitions` | `crates/bald/tests/audit34_fixregress13.rs::a34_fixregress13_01_replaced_object_reading_data_bounds_sees_its_own_data` | failing |
| A34-FIXREGRESS13-02 | A | Input bytes of an `.eh_frame_hdr` input section are zeroed in PIE links (GNU and ld.lld modes). A program reading them gets zeros, where GNU ld 2.42 and LLD 23.1.1 give the input bytes | wrong-output | `bald-output-apply-eh/src/lib.rs`:`write_eh_frame` (zero-fill added by `e80881e8e8`) | `crates/bald/tests/audit34_fixregress13.rs::a34_fixregress13_02_eh_frame_hdr_input_payload_survives_the_header_writer` | failing |

Both tests were compiled with rustc 1.99.0 against the shared
`target/debug/deps`, and run against `/home/user/bald/target/debug/bald`
(`3dee9e1b84`). Both fail for the stated reason.

## Part 1: commits after `bee2597e37`

`git log bee2597e37..origin/main -- 'crates/*/src/**'` lists 12 commits, all
by one author on 2026-11-10. None claims an audit repair. All are
performance work on cached and incremental links:

- `4f56dd4bd5`, `d112bd8fe0`: link-order grouping and `.symtab` global order
  computed in parallel.
- `dd827694c7`: `--incremental` full links stop punching out and re-reading
  their debug room.
- `3836bfe3fa`: extraction causes are ranked only when a report asks. A
  replayed archive closure now feeds the merge and GC scans.
- `a7f3ff84fd`: the ICF candidate store and `bald-icf-reuse` are removed.
  Each full link folds afresh, and `refine_classes` without a session is the
  same function the old `retained::refine(None)` called.
- `df25f7d3a9`: re-placing patches are allowed for links that export by
  policy.
- `001e3f61ff`, `730f9eca5a`: build-ID chunk digests are kept beside the
  cache.
- `2ebb341ea9`: re-placing patches read less. It adds the `bounds_unused`
  state, a shared parsed image and a narrower record lookup.
- `a0d007e42a`: a type alias.
- `ac082b4f41`: the local value slot is zeroed before it is read back.
- `3dee9e1b84`: the export-policy check runs before the unchanged inputs are
  read. Members pulled in afterwards are checked separately.

### Round 10–15 strict test files on `3dee9e1b84`

Every strict file was run under `strace -f -e execve` with `--nocapture`. The
files are BACKENDOPTS, BERUN, CCFLAGS, DEFSCRIPTT, DYNRUNARCH, EHRUN,
FARRUN, FIXREGRESS7/8/9/11, IFUNCRUN, IFUNCRUN2, INSERTRUN/2/3,
LLDSCRIPTRUN, LOADERSEM, LTORUN, MERGERUN, PERUN, PREEMPTRUN, RELOCRUN,
RRUN, SCRIPTRUN/2, SYMRUN/2, TLSRULES, TLSRUN and WEAKRUN.

- No tool was missing and nothing printed "skipping", with one exception.
  IFUNCRUN-01's ELFv1 PIE half skipped. It was re-run with
  `libc6-ppc64-cross 2.39` (Ubuntu) through `BALD_TEST_SYSROOT_PREFIX` and
  passes.
- PERUN's only unresolved execs are wine's own preloader probes.
- LLDSCRIPTRUN-01's unresolved exec is its own program, which the open bug
  never produces.
- The same tests still fail, for their recorded reasons: EHRUN-01,
  WEAKRUN-01, BACKENDOPTS-01..03, FIXREGRESS11-01/02, IFUNCRUN2-01,
  INSERTRUN2-01..04, INSERTRUN3-01..08, LLDSCRIPTRUN-01..03, MERGERUN-01,
  SCRIPTRUN-05 and TLSRULES-01/02.
- No test newly passes, so there were no repairs to probe for neighbour
  cases.

### Older program-executing tests for the touched crates

These targets ran under the same harness: `elf_replace`, `elf_fast_relink`,
`elf_fast_relink_safety`, `elf_relink_fuzz`, `elf_gc_icf`,
`elf_icf_address`, `elf_eh_frame`, `elf_icf_*` (5 targets),
`icf_relocation_values`, `incremental_archive_selection`,
`audit16_incrfuzz{,_nonelf}`, `macho_interior_relink`,
`pe_interior_relink`, `elf_metadata_relink`, `elf_nobits_relink`,
`macho_relink_fuzz`, `macho_fast_relink`, `macho_import_relink`,
`pe_relink_fuzz`, `pe_fast_relink`, `wasm_fast_relink`,
`wasm_relink_fuzz`, `audit10_incremental`, `audit27_incr` and
`elf_archive_speculative_replay`. All pass except:

- `elf_eh_frame::inputs_named_like_linker_sections_follow_its_contents` is
  A34-FIXREGRESS13-02.
- `elf_replace::edits_with_debug_information_are_re_placed` is a harness
  artefact: gdb cannot ptrace under strace. It passes when run without
  strace.
- `elf_relink_fuzz` (x86-64 PIE, x86-64 shared, AArch64 shared) is a
  harness artefact. Seed 1 passes `--pack-dyn-relocs=relr`, and glibc 2.39
  refuses the program at load time: "DT_RELR without GLIBC_ABI_DT_RELR
  dependency". LLD 23.1.1, given the same objects and flags, writes a program
  that fails the same way. That option adds no version dependency, unlike
  `-z pack-relative-relocs`.
- `elf_fast_relink_safety::renamed_inputs_whose_names_reach_the_output_relink`
  has a stale expectation. Its `INSERT AFTER .data` script names a section
  that does not exist once `a.o`'s `.data` moves to `.mine`. GNU ld 2.42
  refuses it in the same words (".data not found for insert"), and bald
  matches GNU.
- `macho_fast_relink::incremental_patches_keep_the_entry_and_init_and_trap_freed_code`
  has a stale expectation. It passes `-init` to an executable link, and
  bald now refuses that with ld64's rule ("-init can only be used with
  -dynamiclib", `7a035db710`).
- `macho_import_relink::new_imports_preserve_namespace_and_definition_strength`
  has a stale expectation. Its full-link fixture expects `_value` to bind to
  the later library when the earlier one re-exports it. Since the
  A34-MACHODYLIB-08 repair, bald binds through the first library in load
  order, as ld64 and ld64.lld do.
- `audit10_incremental::replaced_function_has_one_debugger_location` (two gdb
  locations after a re-place) is already recorded by FIXREGRESS2/4 and is not
  refiled.
- `pe_fast_relink::cold_members_keep_initializer_entries_in_place` and
  `merged_data_uses_destination_code_padding_after_incremental_edits`: the
  in-place patch declines ("the patch proofs belong to another cache
  generation or committed PE update"), and the full link that follows is
  correct. This is a missed optimisation, of the kind FIXREGRESS2 already
  recorded.
- The tests that need the coarse-time FUSE mount or `arm-linux-gnueabihf-as`
  print "skipping". The tools are absent.

## Part 2: incremental-relink sanity checks

Method: each relink of an edit sequence was compared with a cold
`--incremental` link of the same object files, made in a fresh directory
with the objects copied, so the objects' bytes are identical. The checks were
program output and exit code, byte identity, and which path the relink took
(`--stats`).

- **ELF x86-64** (native). Five scenario sets were run, about 150 relinks in
  all:
  - `--export-dynamic`, `--dynamic-list`, `--dynamic-list-data`,
    `--export-dynamic-symbol` and `--export-dynamic-symbol-list`, with a
    shared library that interposes and calls back. Edits made functions
    hidden, protected, weak or static, and added exported or hidden
    functions and data.
  - C++ exceptions, TLS and growing functions over 7 consecutive re-placing
    patches, with `-pie`, `-no-pie`, `--gc-sections`, `-z now` and
    `--export-dynamic`.
  - Archives with mergeable strings, under `--gc-sections`, `-O1`,
    `--icf=all` and `--export-dynamic`.
  - Boundary-symbol users.
  - gdb on a re-placed image: breakpoints, backtrace and values of globals
    and TLS.

  Every in-place patch and every cached full link, including those that
  follow re-placing patches (debug room reused), was byte-identical to the
  cold link. Every re-placed program behaved like the cold one, apart from
  A34-FIXREGRESS13-01. The export-policy path (`df25f7d3a9`, `3dee9e1b84`)
  only ever declined or re-placed safely. Every policy-visible new name,
  visibility change or removed export went to a full link.
- **PE x64** (wine 9.0, clang `x86_64-pc-windows-msvc`, `/incremental
  /debug:full`). Four edits, each re-placed (`pe-replace-*`). Exit codes
  equal the cold link's in each case.
- **Wasm** (node 22). An in-place patch and full relinks gave output
  byte-identical to the cold link and equal results.
- **Mach-O**: covered by `macho_relink_fuzz`, `macho_fast_relink`,
  `macho_interior_relink` and `macho_import_relink`, which pass. They use the
  harness's segment-mapping loader.

## Seen, not counted

- A gdb breakpoint by function name on a re-placed function gets two
  locations: the old address, now a `jmp` to the new body, and the new body.
  This is the documented design (function identity is kept). The program and
  backtraces are correct.
- The ELF export-policy path is conservative: it falls back to a full link
  for edits a re-placing patch could handle (for example "a pinned binding
  changed" after a revert). Those are missed optimisations, not bugs.

Downloaded references (scratch, deleted after use): `libc6-ppc64-cross 2.39`
(Ubuntu).
