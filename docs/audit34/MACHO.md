# Audit 34 — MACHO (Mach-O linking end to end vs ld64.lld 23)

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-MACHO-01 | `-flat_namespace -fixup_chains`: imports of a dylib's weak definition get the flat-lookup ordinal (-2) instead of LLD's weak-lookup ordinal (-3), losing weak coalescing that the classic output keeps | wrong-output (low) | `crates/bald-macho-finish-dyld/src/lib.rs` `finish` (chained weak-lookup switch skips flat binds) | `crates/bald/tests/audit34_macho.rs::flat_namespace_chained_weak_definition_import_uses_weak_lookup` | failing |
| A34-MACHO-02 | `-dead_strip` keeps an unreferenced global absolute symbol in the symbol table and export trie of an executable (ld64.lld strips it) | wrong-output (low) | `crates/bald-macho-exports/src/lib.rs` `collect_exports` (absolutes exported before any liveness check); symtab likewise | `crates/bald/tests/audit34_macho.rs::dead_strip_removes_unreferenced_absolute_symbol` | failing |
| A34-MACHO-03 | A `__thread_vars` relocation straddling two TLV descriptors makes `-dead_strip`/`--icf=all` links fail with `error[internal-invariant]` (ld64.lld links) | robustness (low, malformed input) | `crates/bald-macho-link-util/src/lib.rs` `relocation_field` (section-validated field written through its per-descriptor atom) | `crates/bald/tests/audit34_macho.rs::straddling_thread_vars_relocation_is_not_an_internal_error` | failing |
| A34-MACHO-04 | A dropped weak data copy that carries a local label still contributes its relocations as fixups at the winner's address: duplicate/stray rebases (dyld slides unrelated data) and, with chained fixups, a spurious "not separated by a nonzero 4-byte stride" link failure | wrong-output (medium) | `crates/bald-macho-link-util/src/lib.rs` `collect_rebases` (only `__cfstring` goes through `owns_fixups`) | `crates/bald/tests/audit34_macho.rs::dropped_weak_copy_contributes_no_fixups` | failing |

## Notes

Compared with ld64.lld 23 through a layout-independent normalizer (text with
resolved branch/ADRP/GOT targets, data with fixups, unwind encodings per
function, exports, symbol flags) over hand-written and clang-built arm64/x86_64
inputs, a random multi-object assembly generator (weak/private-extern
definitions, GOT/page/branch/subtractor/pc-relative relocations, dead strip,
dylib, chained, flat namespace) with value checks, and mutation fuzzing of
objects (no panics found). Matched the reference: relocation results (incl.
PAGEOFF12 scaled loads, POINTER_TO_GOT, SUBTRACTOR, SIGNED_1/2/4, TLVP),
branch-range thunks, chained import formats/addends, export tries (large,
wildcard lists), compact unwind incl. DWARF-mode FDE offsets and
personalities, data-in-code and function starts, `-order_file`, ICF,
`-r` round trips, debug-map stabs and `-oso_prefix`, bundles/`-bundle_loader`,
weak imports, code signatures. Deliberate ld64-style differences were not
counted: no lazy binding, `__thread_ptrs` instead of TLV relaxation, no
`__init_offsets` by default with chained fixups, no literal4/8/16 merging,
MH_NOUNDEFS on flat images without undefined symbols, MH_WEAK_DEFINES for
re-exported weak symbols (the last two contradict ld64.lld 23 too).
