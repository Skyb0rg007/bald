# Audit 34 — OBJC (Objective-C and Swift metadata in Mach-O links vs ld64.lld 23)

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-OBJC-01 | An input spelling `__DATA_CONST,X` and another spelling `__DATA,X` (for an X that is moved to `__DATA_CONST`: `__objc_classlist`, `__objc_catlist`, `__const`, ...) give two output section headers with the same name instead of one merged section; the ObjC runtime reads only the first list | wrong-output (runtime) | `crates/bald-macho-prepare/src/sections.rs` `section_names` (unrouted grouping by input name) / `crates/bald-macho-layout/src/lib.rs` `layout_regions` (renames after grouping) | `crates/bald/tests/audit34_objc.rs::data_const_and_data_spellings_merge_into_one_output_section` | fixed (baseline failed; final integrated regression passes) |
| A34-OBJC-02 | `-dead_strip` roots every `__objc_*` section: dead `__objc_const`/`__objc_methlist`/... records survive (losing copies of coalesced protocols), and an unreferenced record's undefined symbol fails the link | wrong-output | `crates/bald-macho-live/src/roots.rs` `is_root` | `crates/bald/tests/audit34_objc.rs::dead_strip_does_not_root_every_objc_section` | fixed (baseline failed; final integrated regression passes) |

Both distinct root causes are repaired. The two original regressions and three
adjacent methods pass with ld64.lld 23 comparisons, covering arm64 and x86_64,
both input orders, DATA_CONST options, explicit renames and retention annotations.

Ordinary sections are classified before grouping, while explicit renames keep
their precedence. Objective-C metadata follows the same reachability and
annotation rules as other sections, with the recognized `__DATA,__objc_imageinfo`
record retained as linker metadata. Image-info is not an ordinary list: only
the `__DATA` spelling is parsed and coalesced. A raw `__DATA_CONST` spelling is
ordinary input and conflicts with a synthetic image-info section in that
namespace; `-no_data_const` can keep them in separate segments. The adjacent
matrix checks these acceptance rules and emitted record bytes against LLD.
These namespace checks do not add another finding to the two-entry count.

## Notes

Oracle: ld64.lld 23 (`target/reference-lld/*/ld64.lld`) on clang 18
(`-fobjc-runtime=macosx`, `-fobjc-arc`, arm64 and x86_64) and llvm-mc
inputs, comparing `llvm-objdump --macho --objc-meta-data` (addresses
normalized), section headers, binds/rebases/chained fixups, relative-pointer
targets resolved per section, symbol tables and exports. Matched the
reference: `__objc_imageinfo` merging (class-properties AND, Swift version
propagation and mismatch error text, invalid size/version warnings, dropped
simulator/other flag bits); `-ObjC` member selection with `-force_load`,
`-all_load`, `-noall_load`, `-hidden-l`, `-needed-l`, `-reexport-l`;
`__objc_classlist`/`__objc_catlist`/`__objc_nlcatlist`/`__objc_protolist`
contents and order, protocol coalescing across objects, `_OBJC_EHTYPE_$_`
weak coalescing; class/metaclass/ivar/ehtype imports from TBD `objc-*`
lists, `weak_import` classes and `-weak-l` (classic and chained);
`_objc_msgSend$sel` stubs (arm64 fast/small, x86_64 fast with the small
warning, dylib/chained outputs, `-dead_strip`, locally defined, weak and
private-extern `_objc_msgSend$` definitions, archive-provided ones, thunks
for far calls, `-dead_strip_dylibs`); input relative method lists
(`__objc_methlist`, with `-dead_strip`/`--icf=all`); Swift `__swift5_*`
relative pointers incl. unaligned symbolic references, GOT-relative
(`POINTER_TO_GOT`/`X86_64_RELOC_GOT`) records, `.no_dead_strip` symbols and
dead stripping; `__DATA_CONST` placement for macOS 10.13/10.15/11 with
`-data_const`/`-no_data_const`; ICF never folds functions using different
selectors. ~1,200 byte-mutated ObjC/Swift objects through bald
(`-dead_strip`, `--icf=all`, `-objc_stubs_small`, `-dylib`, `-r`): no panics
or hangs. Incremental relinks adding classes, categories, selectors,
selector stubs and Swift image-info versions matched cold links.

Not counted (deliberate, size-only, or LLD's own quirk): ld64.lld's default
relative method lists and category merging (declined by bald); no lazy
binding for `-objc_stubs_small` classic images; ICF does not deduplicate
`__objc_selrefs`/`__objc_classrefs` across objects (LLD does, so it folds
more); synthesized stub selector names are not deduplicated against input
`__objc_methname` strings; bald writes an `__objc_imageinfo` when only
selector stubs need one; `-ObjC` also loads members whose only ObjC trace is
an `__objc_classlist` section or a local `_OBJC_CLASS_$_` symbol, or a
`__DATA_CONST,__objc_catlist` (ld64's `strncmp(segname, "__DATA", 6)`
accepts the last one too); a later `-force_load` of an archive already
loaded with `-ObjC` loads it whole (ld64.lld ignores the repeat); LLD names
the first image-info file, not the Swift one, in the version-mismatch error.
Outside this area: x86_64 `__eh_frame` keeps FDEs for functions that compact
unwind already encodes (ld64.lld drops them).
