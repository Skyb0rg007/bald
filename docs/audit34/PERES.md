# Audit 34 round 7 — PE resources and manifests (PERES)

Resource merging (`.res` files, cvtres/windres resource objects, archives),
generated and merged manifests, compared with LLD 23.1.1's lld-link
(`target/reference-lld/*/lld-link`, incl. `-lldmingw`) and GNU ld: GNU ld
2.44's `bfd/peXXigen.c` (`rsrc_process_section`, `rsrc_sort_entries`,
`rsrc_cmp`) read from source, and the local MinGW GNU ld 2.41.90 run where
it does not crash (it segfaults on some manifest merges). Inputs made with
llvm-rc 18, llvm-cvtres 18, x86_64-w64-mingw32-windres and hand-built `.res`
files; compared with `llvm-readobj --coff-resources` and byte diffs of `.rsrc`.

Tests: `crates/bald-pe-resources/tests/audit34_peres.rs`.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-PERES-01 | In-process `.res` conversion writes name strings and data blobs in sorted tree order; lld-link writes both in the order the resources were read | wrong-output (resource layout) | crates/bald-pe-resources/src/resources/coff.rs `object` | a34_peres_01_strings_and_data_keep_input_order | failing |
| A34-PERES-02 | MinGW: two non-default RT_MANIFEST ID 1 languages are linked; lld reports "duplicate non-default manifests with languages A in x and B in y" (GNU: "multiple non-default manifests") | wrong-output (invalid link accepted) | coff.rs `object` (MinGW manifest clean-up) | a34_peres_02_mingw_rejects_two_non_default_manifests | fixed |
| A34-PERES-03 | MinGW: language-0 manifest dropped under every RT_MANIFEST name; lld's clean-up only touches ID 1 | wrong-output (resource dropped) | coff.rs `object` (MinGW manifest clean-up) | a34_peres_03_mingw_keeps_language_zero_of_other_manifest_ids | fixed |
| A34-PERES-04 | MinGW: a repeated default manifest (24/1/lang 0) is a "duplicate resource" error; lld (`shouldIgnoreDuplicate`) ignores it | wrong-output (valid link refused) | coff.rs `object` (`default_manifest`) | a34_peres_04_mingw_ignores_repeated_default_manifest | fixed |
| A34-PERES-05 | MinGW: resource objects merge before `.res` files; lld parses `.res` first, so `/force:multipleres` keeps the `.res` copy and diagnostics name the `.res` first | wrong-output (wrong resource kept) | coff.rs `object` (`sources` order) | a34_peres_05_mingw_res_files_merge_before_resource_objects | fixed |
| A34-PERES-06 | GNU-style merge sorts resource names by UTF-16 ordinal; GNU ld's `rsrc_cmp` compares case-insensitively (`towlower`) | wrong-output (directory order) | coff.rs `Name` ordering used by `object` | a34_peres_06_gnu_merge_sorts_names_case_insensitively | failing |
| A34-PERES-07 | GNU-style merge writes name strings before the data entries; GNU ld writes tables, data entries, strings (8-padded), data | wrong-output (resource layout) | coff.rs `object` | a34_peres_07_gnu_merge_writes_data_entries_before_strings | fixed |
| A34-PERES-08 | GNU-style merge drops a language-0 manifest whenever ID 1 ends with two languages; GNU drops only a colliding lang-0-only ID 1 directory | wrong-output (resource dropped) | coff.rs `object` (`languages.len() == 2`) | a34_peres_08_gnu_merge_keeps_one_objects_default_manifest | failing |
| A34-PERES-09 | A `.res` with non-zero DataVersion goes to the external converter: `/force:multipleres` duplicates then fail the link and MinGW merges with resource objects are refused; lld-link converts it in-process | wrong-output (valid link refused) | coff.rs `res_resources`, resources.rs `build` | a34_peres_09_data_version_does_not_need_the_external_converter | failing |
| A34-PERES-10 | Merging a resource object whose directory has an integer ID above 0xffff fails ("resource ID is too large"); IDs are 32-bit and lld's MinGW merge keeps them | wrong-output (valid link refused) | crates/bald-pe-resources/src/resources/tree.rs `directory`, coff.rs `Name::Id(u16)` | a34_peres_10_merge_keeps_32_bit_resource_ids | failing |
| A34-PERES-11 | MinGW merge copies resource objects' data-entry code pages; lld's writer stores 0 (GNU keeps them) | wrong-output (data entry) | coff.rs `object` (data entry writer) | a34_peres_11_mingw_merge_writes_zero_code_pages | fixed |

## Checked and matching

lld-link: duplicate diagnostics and `/force:multipleres` warnings across
`.res` files; "more than one resource obj file" refusals (`.res` + object,
two objects, `/wholearchive` members); resource objects in archives are never
pulled by themselves; directory order (names by UTF-16 ordinal before IDs,
IDs and languages ascending, case kept); data alignment and `.rsrc`
characteristics (0x40000040); IMAGE_DIRECTORY_ENTRY_RESOURCE RVA/size;
ADDR32NB relocation types for x64, i386 and ARM64; version/characteristics
fields ignored; empty `.res`; the llvm-cvtres fallback output.
Manifests: `/manifest:embed` (exe ID 1, DLL ID 2, `,id=`), `/manifest:no`
ordering, `/manifestuac` (no, level, uiAccess, quoted, case, repeated,
invalid), repeated `/manifestdependency`, `/allowisolation:no`, `/manifest`
side file and `/manifestfile`, `/manifestinput` (needs embed; merged output
equal to lld-link's mt.exe path with llvm-mt), embedded manifest against a
`.res` manifest (duplicate, lang 0 default, MinGW clean-up).
GNU: single windres object kept as is, STRINGTABLE block merging, `.rsrc`
in archives without `--whole-archive`.

Not filed: GNU keeps the inputs' total `.rsrc` size (already noted by
PEGNU); the duplicate diagnostic against an embedded manifest names a
temporary `manifest.res` path where lld-link names `<output>.manifest.res`
(diagnostic text only); GNU 2.41.90's error paths (it reports merge
failures but exits 0 with a partly merged tree).
