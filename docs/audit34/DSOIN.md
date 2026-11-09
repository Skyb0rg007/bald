# Audit 34 (round 6) — DSOIN (linking against unusual shared objects)

References: GNU ld 2.42 (Ubuntu) and 2.44 (`i686-linux-gnu-ld -m elf_x86_64`),
LLD 23.1.1 (pinned). Libraries built with gcc/llvm-mc + GNU ld or bald and
edited with `llvm-objcopy` / small Python patches (`sh_info`, bindings,
`st_shndx`, versym); executables run under the host glibc where possible.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-DSOIN-01 | GNU mode accepts a shared library without section headers (as a library with no symbols, `DT_NEEDED` its path); GNU ld 2.42/2.44 refuse "file in wrong format" | accepts-invalid (low) | `crates/bald-dynamic/src/lib.rs` `SharedObject::parse_with_policy` (e_shnum 0 → empty section list) | `crates/bald/tests/audit34_dsoin.rs::gnu_refuses_a_shared_library_without_section_headers` | failing |
| A34-DSOIN-02 | `STB_GLOBAL` `.dynsym` entries before `sh_info` (the local part) are taken as definitions in both personalities; GNU ld (`extsymoff = sh_info`) and LLD 23 (`getGlobalELFSyms`) ignore them ("undefined reference") | wrong-output (binding) | `crates/bald-dynamic/src/lib.rs` `SharedObject::parse_with_policy` (loop from index 1) | `crates/bald-dynamic/tests/audit34_dsoin.rs::globals_before_dynsym_sh_info_are_not_definitions` | fixed |
| A34-DSOIN-03 | ld.lld mode accepts a library whose `.dynsym` `sh_info` is 0; LLD 23 refuses "invalid sh_info in symbol table" | accepts-invalid (low) | `crates/bald-dynamic/src/lib.rs` `SharedObject::parse_with_policy` (`sh_info > count` only) | `crates/bald-dynamic/tests/audit34_dsoin.rs::lld_refuses_dynsym_sh_info_zero` | fixed |
| A34-DSOIN-04 | GNU mode writes `R_X86_64_COPY` for an executable's non-PIC reference to a library's `SHN_ABS` object, so glibc copies from the absolute address (SIGSEGV before `main`); GNU ld 2.42/2.44 reserve `.bss` space with no COPY record | wrong-output (run-time crash) | `crates/bald-layout-dyn-copies/src/lib.rs` `allocate` (`copy.duplicate` ignores `DsoSym::is_absolute`) | `crates/bald/tests/audit34_dsoin.rs::gnu_absolute_library_object_gets_no_copy_relocation` | failing |
| A34-DSOIN-05 | ld.lld mode `--undefined-glob` matching a name the objects reference only weakly turns it into a strong import (`.dynsym` GLOBAL, `--as-needed` library kept); LLD 23 keeps it WEAK and drops the library | wrong-output (binding / DT_NEEDED) | ld.lld-mode `--undefined-glob` (`crates/bald-dso-selection-policy` `force_glob_providers`, A34-LTO-02 repair) | `crates/bald/tests/audit34_dsoin.rs::lld_undefined_glob_keeps_a_weak_reference_to_a_shared_symbol_weak` | failing |
| A34-DSOIN-07 | GNU mode takes a library's `SHN_COMMON` `.dynsym` entry for a definition at `st_value` (its alignment) and copy-relocates from there (the program reads ELF header bytes); GNU ld 2.42/2.44 allocate it as a common in the output, no COPY | wrong-output (low; hand-made library) | `crates/bald-dynamic` DSO definitions / GNU-mode resolution (no shared-COMMON rule) | `crates/bald/tests/audit34_dsoin.rs::gnu_shared_library_common_symbol_is_allocated_not_copied` | failing |
| A34-DSOIN-08 | GNU mode lacks "type and size of dynamic symbol `x' are not defined" for an imported untyped zero-sized library definition (label without `.type`/`.size`, or `SHN_ABS`); GNU ld 2.42/2.44 warn in executables, PIEs and shared libraries | acceptance under `--fatal-warnings` | GNU-mode dynamic import handling (no such check) | `crates/bald/tests/audit34_dsoin.rs::gnu_warns_about_an_untyped_unsized_dynamic_symbol` | failing |
| A34-DSOIN-09 | GNU mode lacks "libb.so.2, needed by liba.so, may conflict with libb.so.1" (`ldelf_stat_needed`'s `NAME.so.VERSION` heuristic) | acceptance under `--fatal-warnings` | `crates/bald-layout-dyn-common/src/needed.rs` (only "not found") | `crates/bald/tests/audit34_dsoin.rs::gnu_warns_when_a_needed_library_version_may_conflict` | failing |
| A34-DSOIN-10 | ld.lld mode exports an executable's `fb` (version script `V1`) because a library's undefined `fb@V1` names it, though its provider is not loaded; LLD 23 keeps the versioned reference a separate `fb@V1` symbol and exports nothing | wrong-output (export set, low) | ld.lld-mode export of definitions referenced by shared libraries (versioned reference matched to the base name) | `crates/bald/tests/audit34_dsoin.rs::lld_library_versioned_reference_does_not_export_an_unrelated_executable_definition` | failing |
| A34-DSOIN-11 | GNU mode lacks "type of symbol `foo' changed from 2 to 1 in c.o" when a regular definition replaces an earlier shared library definition of another type | acceptance under `--fatal-warnings` | GNU-mode resolution of a regular definition over a shared one (no such warning) | `crates/bald/tests/audit34_dsoin.rs::gnu_warns_when_a_definition_changes_a_library_symbol_type` | failing |
| A34-DSOIN-12 | GNU mode records an empty `DT_NEEDED` for a library whose `DT_SONAME` is the empty string; GNU ld 2.42/2.44 fall back to the name the library was given by (`./libse.so`, `libse.so` for `-lse`) | wrong-output (unloadable dependency) | `crates/bald-dynamic/src/lib.rs` `SharedObject::parse_with_policy` (`DT_SONAME` arm) | `crates/bald-dynamic/tests/audit34_dsoin.rs::gnu_empty_soname_falls_back_to_the_file_name` | fixed |
| A34-DSOIN-13 | GNU mode copy-relocates a library's weak object whose strong alias at the same address is protected (the library keeps its own storage: `wv = 9` vs `pv` 5 at run time); GNU ld 2.42/2.44 refuse "copy relocation against non-copyable protected symbol `pv'" | accepts-invalid (run-time split) | GNU-mode protected-copy check looks only at the referenced name | `crates/bald/tests/audit34_dsoin.rs::gnu_refuses_to_copy_a_weak_alias_of_a_protected_object` | failing |

A34-DSOIN-06 was filed and withdrawn (test removed): GNU mode refusing a
non-PIE `lea pf(%rip)` to a library's protected function, which GNU ld
2.42/2.44 bind to the PLT entry, follows bald's documented lld-style rule
that a PC-relative non-call reference to a library function takes a
canonical PLT entry (docs/compatibility.md).

A34-DSOIN-04 suggested repair (not applied: the binary cannot be rebuilt in
this round): in GNU mode give the slot an `absolute` flag from
`symbol.is_absolute()` and set `copy.duplicate` (and skip the alias
`copy_record`) for it.

Notes (seen, not counted):

- LLD 23 reads no symbols from a section-header-less library either; GNU
  ld refuses it (A34-DSOIN-01 is the GNU half only).
- Contrived, not filed: two same-name `.dynsym` entries in one library (LLD
  keeps the first, GNU the last, bald the strong one); which of several
  strong names at one address a GNU-mode weak copy follows (GNU: largest,
  then later `.dynsym` index; bald: the first copied); GNU `weakdef` copies
  the strong alias's size, not a larger weak alias's.
- GNU quirks bald does not follow, consistent with documented choices: a
  PC32 reference to a library function gets a canonical PLT address (GNU
  leaves `st_value` 0), a library's `STT_NOTYPE` data is refused (GNU
  copies it), lld-mode read-only copies go to `.data.rel.ro` (LLD
  `.bss.rel.ro`, layout only). GNU also exports a default-versioned `SHN_ABS`
  `NOTYPE` library symbol unversioned (`elflink.c` FIXME for version-name
  symbols) where bald and LLD import `absv@V1`.
- Clean (GNU 2.42/2.44 and LLD 23, both personalities, programs run where
  possible): weak/strong copy aliases (both names point at the copy), copy
  size/alignment from `st_size` / section alignment / `st_value`, zero-size
  and unsized copies, read-only copy placement with/without `-z relro` on
  x86-64, i386, AArch64, RISC-V, s390x, SPARC64, ARM, ppc32 (GNU 2.44
  cross), protected data/function copies and address-taking, TLS from
  libraries under GD/IE/TLSDESC in PIE/non-PIE/`-shared` (`DF_STATIC_TLS`),
  TLS copy and LE refusals, IFUNC exports (pointer equality at run time),
  `STB_GNU_UNIQUE` copies and overrides, FUNC/OBJECT type mismatches,
  hidden/internal executable definitions referenced by libraries,
  `DT_NEEDED` naming (paths as given, `-l`, `-l:`, scripts, `INPUT`/`GROUP`,
  `AS_NEEDED`, slashes in `DT_SONAME`), `--as-needed` with references only
  from other libraries / weak / GC'd sections, missing `DT_NEEDED`
  libraries and `--no-allow-shlib-undefined`, `DT_RUNPATH`/`$ORIGIN`
  search, incompatible (ELF32/x32/garbage) libraries in `-L` and
  `-rpath-link` searches, PIE / ET_EXEC / `-R` library inputs, `.dynamic`-
  or `.dynsym`-less ET_DYN inputs, foreign OSABI, verdef base-only /
  hidden / out-of-range versym values, verneed-only libraries,
  `.gnu.warning.SYM` in libraries, CET properties of libraries,
  `DT_FILTER`/`DT_AUXILIARY`.
