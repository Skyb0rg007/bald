# Audit 34 — ELF input and library discovery (LIBSEARCH)

Differential of `-l`/`-L` search, `-Bstatic`/`-Bdynamic` toggles, scripts and
archives found by search, archive containers and duplicate inputs, for bald's
GNU personality against GNU ld 2.42 (native `/usr/bin/ld`) and GNU ld 2.44
(`x86_64-linux-gnu-ld.bfd`), and its ld.lld personality against ld.lld 23.1.1.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-LIBSEARCH-01 | GNU x86-64 default search path omits `/usr/lib/x86_64-linux-gnu64` (GNU 2.42/2.44 `SEARCH_DIR` list; `-m elf_i386` on the same host also omits `/usr/lib/x86_64-linux-gnu32`, `/usr/lib/x86_64-linux-gnu`, `/usr/x86_64-linux-gnu/lib32`) | wrong-output (low) | `crates/bald-args-gnu-defaults/src/lib.rs` `search_paths` | `crates/bald-args-gnu-defaults/tests/audit34_libsearch.rs::a34_libsearch_01_x86_64_default_search_dirs_match_gnu_ld` | failing |
| A34-LIBSEARCH-02 | GNU mode accepts an archive with members but no symbol index; GNU 2.42/2.44 "archive has no index; run ranlib to add one" (same root: a stale index is not used for extraction) | accepts-invalid | GNU-mode archive expansion (`crates/bald-input-expansion-units/src/archive.rs` `expand`, `bald-input-archive`) never reads the armap | `crates/bald/tests/audit34_libsearch.rs::a34_libsearch_02_gnu_refuses_an_archive_without_an_index` | failing |
| A34-LIBSEARCH-03 | `-nostdlib` does not drop linker-script `SEARCH_DIR`s (positional or `-T` scripts), in both personalities; GNU 2.42/2.44 and LLD 23 ignore them ("cannot find -lfoo") | wrong-output / accepts-invalid | `crates/bald-args-script/src/lib.rs` (script `search_dirs`), `crates/bald-input-load/src/lib.rs` `note_search_dirs` | `crates/bald/tests/audit34_libsearch.rs::a34_libsearch_03_nostdlib_ignores_script_search_dirs` | failing |
| A34-LIBSEARCH-04 | GNU mode takes a directory named `libfoo.so` (or an `-l:` name that is a directory) as the library and fails "Is a directory"; GNU cannot open it and goes on to `libfoo.a` / later dirs (LLD 23 errors, as bald's ld.lld mode does) | rejection | `crates/bald-input-libsearch/src/lib.rs` `LibrarySearch::probe_compatible` / `probe` | `crates/bald-input-libsearch/tests/audit34_libsearch.rs::a34_libsearch_04_gnu_search_skips_a_directory_named_like_a_library` | failing |
| A34-LIBSEARCH-05 | GNU mode refuses a thin archive whose unneeded member file is missing; GNU 2.42/2.44 open only the members the index selects and link (LLD 23 errors, as bald's ld.lld mode does) | rejection | thin-member loading during archive expansion (`crates/bald-input-archive`) | `crates/bald/tests/audit34_libsearch.rs::a34_libsearch_05_gnu_thin_archive_tolerates_a_missing_unneeded_member` | failing |
| A34-LIBSEARCH-06 | ld.lld mode: no "archive member 'x' is neither ET_REL nor LLVM bitcode" warning for text, zero-length or nested-archive members (LLD 23 warns; fatal under `--fatal-warnings`) | missing-diagnostic | `crates/bald-input-expansion-units/src/archive.rs` `expand` (`foreign` members) | `crates/bald/tests/audit34_libsearch.rs::a34_libsearch_06_lld_warns_for_non_object_archive_members` | failing |
| A34-LIBSEARCH-07 | ld.lld mode: the "archive member ... is neither ET_REL nor LLVM bitcode" warning bald does print (ELF executable member) bypasses the warning counter, so `--fatal-warnings` still links (LLD 23 fails) | acceptance under `--fatal-warnings` | `crates/bald-input-expansion-units/src/archive.rs` `expand` (bare `eprintln!`) | `crates/bald/tests/audit34_libsearch.rs::a34_libsearch_07_lld_fatal_warnings_covers_non_relocatable_archive_member` | failing |

Notes (seen, not counted): in GNU mode bald prints the same LLD-worded
warning for an unneeded ELF-executable archive member, where GNU ld 2.42/2.44
say nothing (a needed one is "cannot use executable file ... as input to a
link" in GNU, "undefined symbol" in bald; both fail). A stale archive index is
the A34-LIBSEARCH-02 root (GNU extracts by the index, bald by member symbols).
Archives read before the objects that need them link in GNU mode by design
(docs/compatibility.md, reachability fixpoint).

## Areas checked and found consistent

`-l` search order over `-L` directories (`.so` preferred within a directory,
first directory with either), `-Bstatic`/`-Bdynamic`/`-static`/`-dn`/`-dy`/
`-non_shared`/`-call_shared` and their `--push-state`/`--pop-state` scoping
(including `--as-needed` and `--whole-archive`), `-r` skipping `.so`, static
link of a found `.so` or of a `.so` named by a script found via `-l`, scripts
found as `libfoo.so`/`libfoo.a` (`GROUP`, `INPUT(-l...)`, incompatible
`OUTPUT_FORMAT` skipped), a `.so` that is an archive or object and a `.a` that
is a DSO, garbage or empty `libfoo.so`, PIE executables as libraries,
incompatible-library skipping, `-l:` exact names (slashes, absolute, empty),
`-lsub/foo`, empty `-l`, `-L ''`, `--library-path`/`--library` spellings,
`LIBRARY_PATH` ignored, `-L` vs `-T`/positional `SEARCH_DIR` order, default
dirs dropped with a replacing `-T` and kept with `INSERT`, duplicate objects,
archives and DSOs (by soname, as-needed first copy, different files with one
soname), `--as-needed` with later or DSO-only references and weak references,
DT_NEEDED names for searched/`-l:`/script-named libraries without SONAME,
thin and flattened nested thin archives, non-object/zero-length/nested
members (lazy and `--whole-archive`), `--whole-archive` across `-l`, scripts
and groups, group nesting/stray-end errors, `--exclude-libs` name matching
(basename, `-l:`, thin, lists, `ALL`, position), ld.lld `--warn-backrefs`.
