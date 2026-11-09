# Audit 34 — MACHOREL (Mach-O `-r` output and remaining ld64 options vs ld64.lld 23)

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-MACHOREL-01 | x86_64 macOS and arm64 iOS-device images are ad-hoc code signed by default; ld64 and ld64.lld sign by default only arm64 macOS/simulator images | wrong-output (low) | `crates/bald-args-macho/src/lib.rs` (`no_adhoc_codesign` default) / `crates/bald-macho-driver/src/lib.rs` (`no_code_signature`) | `crates/bald/tests/audit34_machorel.rs::adhoc_signature_default_follows_architecture_and_platform` | verified on 2026-11-09 |
| A34-MACHOREL-02 | An object whose LC_BUILD_VERSION `minos` is newer than the `-platform_version` minimum links without the warning ld64.lld ("has version X, which is newer than target minimum of Y") and ld64 give | missing-diagnostic (low) | `crates/bald-macho-input/src/lib.rs` `validate_platform` (platform only; minos never read) | `crates/bald/tests/audit34_machorel.rs::newer_object_deployment_target_warns` | verified on 2026-11-09 |
| A34-MACHOREL-03 | `-r -dependency_info <file>` succeeds without writing the file (the partial-link branch returns before `bald_macho_dependency_info::write`; fix: call it there) | wrong-output (missing side output) | `crates/bald-macho-driver/src/lib.rs` (`if relocatable` branch) | `crates/bald/tests/audit34_machorel.rs::partial_link_writes_dependency_info` | verified on 2026-11-09 |
| A34-MACHOREL-04 | `-r` coalesces duplicate constant CFStrings but still copies the duplicate's bytes and emits its relocations at the representative's offsets: duplicate relocations (double class binds after a final link) and, for x86_64 section-relative string pointers, a pointer rebased twice that lands outside `__cstring` (ld64.lld rejects the object) or on the wrong string | wrong-output (medium) | `crates/bald-macho-rel/src/layout.rs` `bin_sections`/`copy_contents`, `crates/bald-macho-rel/src/relocations.rs` `rewrite` | `crates/bald-macho-rel/tests/audit34_machorel.rs::coalesced_cfstring_keeps_one_copy_of_its_relocations` | verified on 2026-11-09 |

4 distinct root causes; one fixed (04).

## Notes

Oracle: `bald -r` of 1–3 objects, final-linked by ld64.lld 23, against
ld64.lld's direct link of the same objects (disassembly with resolved
targets, binds/rebases/exports, unwind per function, symbol flags, section
contents; layout-only differences normalized away), plus bald final links
of the `-r` output and `-r` of `-r` outputs. Covered and matching:
subsections/alt_entry/N_NO_DEAD_STRIP, weak/strong/private-extern and
auto-hidden coalescing (incl. alt entries on losing copies), commons with
`-d`, compact unwind and `__eh_frame` (DWARF-only CFI, personalities, LSDAs),
SUBTRACTOR pairs, ARM64_RELOC_ADDEND, TLV, x86_64 SIGNED_1/2/4 and
section-relative relocations into coalesced cstring/literal8/literal16 pieces,
data-in-code, LC_LINKER_OPTION dedup, ObjC classes/categories/protocols,
C++ exceptions/vtables/guards/static init/thread_local at -O2, DWARF in
`-r`, LTO bitcode inputs, archive members, `-keep_private_externs`,
`-exported_symbol(s_list)`/`-unexported_symbol`, `-x`; a 400-seed random
assembly generator (arm64/x86_64, three objects, dead strip on/off) and
~700 byte-mutated objects through `-r` (no crashes). Final-link options
matching ld64.lld: `-alias`, `-rename_section`/`-rename_segment`,
`-pagezero_size`, `-image_base`, `-headerpad`(`_max_install_names`),
`-sectalign`, `-sectcreate`/`-add_empty_section`, `-segprot`,
`-no_function_starts`, `-no_data_in_code_info`, `-no_uuid`,
`-(no_)adhoc_codesign` (explicit), `-order_file` (archive members, arch and
object prefixes, ObjC method names), `-dependency_info` contents (as ld64:
realpath'd inputs), `-ignore_auto_link`/`--ignore-auto-link-option`,
`-no_weak_imports`, `-e`, `-dylib_file`, `-filelist`.

Not counted: ld64.lld's own quirks (non-extern x86_64 references past a
coalesced cstring piece resolved by the wrong piece under `-dead_strip`;
section attribute OR vs first-input; `-sectalign` lowering alignment below
the inputs'); commons merged with max alignment (LLD takes the larger
common's); input `__nl_symbol_ptr` indirect-symbol sections are ignored
(ld64.lld does the same); deliberately declined options with `-r`
(`-alias`, `-sectcreate`, `-order_file`, renames) or at all
(`-interposable`, `-objc_category_merging`, `-objc_relative_method_lists`);
`-r -map` writes nothing (ld64 behaviour unverified).

Selected latest-hundred findings were revalidated on 2026-11-09 against the
integrated debug binary. See [the frozen inventory](latest100-2026-11-09.md)
for scope; existing source repairs are inherited rather than claimed as new.
