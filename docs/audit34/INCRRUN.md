# Audit 34 (round 17) — INCRRUN: run-time differential of incremental relinks

Round 17 strict criteria: only (A) run-time divergences, (B) linker
crashes, (C) output a real consumer misreads, and (D) valid links refused
are counted. Each relink of an edit sequence was run and compared, value by
value (every printed value and the exit status or signal), with a cold link
of the same objects and flags (`--incremental` with `BALD_CACHE=0`). In-place
patches were also compared byte for byte with that cold link.

Every test is in `crates/bald/tests/audit34_incrrun.rs`, runs both programs,
and fails on `/home/user/bald/target/debug/bald` built from `bb60f0066a`.

| ID | Cat | Title | Severity | File:function | Test | Status |
|----|-----|-------|----------|---------------|------|--------|
| A34-INCRRUN-01 | A | Non-PIE re-placing patch: a changed object newly defines a name an unchanged object references weakly; the unchanged code keeps its binding to 0 (`hook ? hook() : -1` gives -1, cold link calls `hook`) | wrong-output | `bald-elf-replace-relink/src/complete.rs`:`transitions` | `a34_incrrun_01_newly_defined_weak_undefined_name_rebinds_unchanged_code` | failing |
| A34-INCRRUN-02 | A | Non-PIE `--export-dynamic`: an edit that drops an IFUNC is re-placed; the patch frees the resolver's code (`int3`) but keeps the `R_X86_64_IRELATIVE` naming it and the `.dynsym` entry. The program dies with SIGTRAP in ld.so | crash | `bald-elf-replace-old/src/lib.rs`:`from_cache` (canonical-PLT IFUNC left out of `Old::globals`), checks in `bald-elf-replace-relink/src/complete.rs` | `a34_incrrun_02_dropping_an_exported_ifunc_keeps_its_irelative_on_freed_code` | failing |
| A34-INCRRUN-03 | A | An unchanged object reading `__etext` is not treated as a bound-symbol reader; a re-placing patch moves code above it (`etext`/`_etext` decline correctly) | wrong-output | `bald-elf-replace-relink/src/complete.rs`:`transitions` (bounds list lacks `__etext`) | `a34_incrrun_03_unchanged_reader_of_dunder_etext_sees_moved_code_outside_text` | failing |
| A34-INCRRUN-04 | A | After a re-placing patch moves a function to another object (keeping its address), a later patch of either object frees the per-object old range it records, which holds the other object's live code, and fills it with `int3`: calls into it trap (donor and receiver variants) | crash | `bald-elf-replace-plan/src/lib.rs`:`plan` (`freed`), written by `bald-elf-replace/src/apply.rs`:`apply` | `a34_incrrun_04_repatching_an_object_traps_a_function_an_earlier_patch_moved_out_of_it` | failing |
| A34-INCRRUN-05 | A | A changed object newly defines a name that a linked shared library also defines; the re-placing patch does not export it, so the library's calls are not interposed (cold link, GNU ld and ld.lld export it) | wrong-output | `bald-elf-replace-relink/src/complete.rs`:`transitions` (only `dsos.undefined` checked; new names skipped in the `dsos.defined` loop) | `a34_incrrun_05_new_definition_of_a_library_defined_name_does_not_interpose` | failing |
| A34-INCRRUN-06 | A | A changed object drops its hidden undefined reference to a name that a shared library defines; the name becomes default but the re-placing patch does not export it (no interposition) | wrong-output | `bald-elf-replace-imports/src/lib.rs`:`Visibility::prove` (`eeecf5f0e6`) | `a34_incrrun_06_dropping_a_hidden_reference_does_not_export_a_library_defined_name` | failing |
