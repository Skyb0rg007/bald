# Audit 34 — LTORUN (LTO run-time behaviour)

Round 11 strict criteria.

Method: random multi-file C and C++ programs (2–5 files) with a random
subset compiled with `-flto` (clang full/thin, GCC with liblto_plugin,
clang-LTO + GCC-native and GCC-LTO + clang-native, both plugins at once),
archives with IR members (`--whole-archive`, `--start-lib`), weak / strong /
common symbols, aliases, weakrefs, IFUNCs, TLS, constructors with
priorities and `.init_array` entries, module-asm and inline-asm references,
`used`/`retain` sections with `__start_`/`__stop_`, C++ COMDAT inline
functions, inline and template static data, vtables, RTTI, exceptions,
`thread_local` with dynamic init; `--wrap`, `--defsym`, `--gc-sections`,
`--icf=all`, `--export-dynamic`, `-static`, LTO partitions; `-shared`
libraries built with LTO and version scripts (`local: *`). Linked by bald
(GNU and ld.lld personalities) and by GNU ld 2.44 + LLVMgold 18 /
liblto_plugin and LLD 23 (LLD 18 as the same-LLVM cross-check, since bald
drives LLVMgold 18), then run and compared. Also: bald's relink cache and
ThinLTO caches across edits (fresh vs cached link of the same program),
`-r` with bitcode then final link, gdb on LTO `-g` output, and random extra
linker flags looking for crashes.

| ID | Cat | Title | Location | Test | Status |
|----|-----|-------|----------|------|--------|
| A34-LTORUN-01 | B | GNU mode: non-PIE `-s`/`--strip-all` link with an undefined weak reference panics (index out of bounds) | crates/bald-layout-assign-records/src/lib.rs `apply_locality` | crates/bald/tests/audit34_ltorun.rs::gnu_strip_all_non_pie_with_an_undefined_weak_reference_links_and_runs | fixed by 6d82d4b1cb (same root cause as A34-RELOCRUN-01, found independently; count once) |
| A34-LTORUN-02 | D | GNU mode: LLVMgold `lto-partitions=3` output with an untyped undefined `tl` in an earlier partition than the TLS definition is refused as a TLS mismatch; GNU ld 2.44 links (it skips the check while the IR definition is still in place) | crates/bald-resolve-tls/src/lib.rs `diagnose_tls_mismatches` | crates/bald/tests/audit34_ltorun.rs::gnu_lto_partitions_untyped_reference_to_a_tls_variable_links | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

Clean under strict criteria (no bald-only run-time divergence): about 1,300
random C programs and 600 random C++ programs (GNU personality against GNU
ld 2.44, ld.lld personality against LLD 23 with LLD 18 as the same-LLVM
cross-check), 550 random-extra-flag links, 400 relink-cache/ThinLTO-cache
edit sequences (fresh vs cached link), plus targeted runs of: ThinLTO cache
reuse after an edit (including cross-module imports and resolution changes),
`-r` with bitcode then final link (LLVMgold, ld.lld, GCC `nolto-rel` and
`-flinker-output=rel`), weak/common IR-vs-native sizes, DSO weak
references to executable IR definitions, `-u`/`--dynamic-list`/
`--export-dynamic(-symbol)` with dlsym, interposition with
`-Bsymbolic(-functions)`, LTO shared libraries with `local: *` version
scripts and `.symver`, C++ EH/RTTI/vtables across an LTO DSO, COMDAT
guard/inline/template/thread_local data through `-r`, module-asm references,
`__start_`/`__stop_` with `--gc-sections`, `--icf=all|safe`, same-named and
thin-archive IR members edited in place, `.symver` to old glibc versions in
IR, GCC `-fno-use-linker-plugin`/`-flto=auto|jobserver`/partitions, gdb on
`-g` LTO output.

Not counted: `--wrap` inside one merged LLVM module is applied in GNU mode
(documented: bald follows lld); IFUNC data pointers with LLVM 18
`lto-partitions` read the resolver (LLVM 18 bug: GNU ld and LLD 18 do the
same); GNU ld 2.44 static-PIE GCC-LTO outputs that crash while bald's run;
LLD accepting a DSO's `__real_` reference it never exports (bald refuses;
the LLD output fails under `LD_BIND_NOW`); `--lto-validate-all-vtables-have-type-infos`
is refused (documented unimplemented). Rust `-C linker-plugin-lto` was not
testable: rustc's LLVM is 23 and only LLVMgold 18 is installed (bald
reports the missing plugin cleanly).
