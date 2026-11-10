# Audit 34 — LLDLTORES (clang LTO resolutions, ld.lld personality)

Round 18 strict criteria.

Method: the GCCLTORES generator (random multi-unit C programs, up to seven
units) retargeted at clang 18 `-flto` / `-flto=thin` (per unit, so full and
thin are mixed in one link) linked through `clang -fuse-ld=lld
--ld-path=` by bald (ld.lld personality, symlink named `ld.lld`) and by the
pinned LLD 23.1.1, with LLD 18 (`/usr/bin/ld.lld`, the LLVM bald's
LLVMgold uses) as the same-LLVM cross-check. Units: a bitcode or native
main, two bitcode objects, a native object, an archive (or `--start-lib`
group) with a bitcode and a native (sometimes bitcode) member, a shared
library, and a versioned shared library referenced through `.symver`.
Symbols: strong/weak functions, strong/weak/COMMON/zero-initialized data,
strong/weak TLS, hidden/protected definitions and references, `used`,
`used,retain`, inline-asm references. Options: `-u`, `--wrap`,
`--version-script` with `local: *`, `--dynamic-list`, `--export-dynamic`,
`--export-dynamic-symbol`, `-Bsymbolic(-functions)`, `--as-needed`,
`--exclude-libs`, `--start-lib/--end-lib`, `-r` of the bitcode objects
then a final link, `-shared` (main linked by LLD 23 against the library),
`-pie`, `-no-pie`, `-static`, `--gc-sections`, `--icf=all`,
`--lto-partitions=`, `-mllvm` passthrough, `--lto-O0/1/3`. Every value each
unit reads and whether the units agree on each address is printed and
compared line by line; x86-64 natively and aarch64 under qemu-user.
Candidates were minimized automatically (keeping the same divergence class)
and then by hand; only differences from LLD 23 that LLD 18 shares are filed.

| ID | Cat | Title | Location | Test | Status |
|----|-----|-------|----------|------|--------|
| A34-LLDLTORES-01 | A | `--exclude-libs`: the owner of a COMMON that replaced an earlier shared definition ignores the library's `st_size` (LLD 23 moves the COMMON's file only to a COMMON larger than that), so an excluded archive COMMON is exported or hidden the wrong way (library reads the executable's `0` instead of its own `7000`, and vice versa; native and bitcode) | crates/bald-elf-common-policy/src/lib.rs `hide_excluded` (`common_owners` via `bald_layout_common_storage::owners`) | crates/bald/tests/audit34_lldltores.rs::lld_exclude_libs_common_owner_counts_an_earlier_shared_definitions_size | failing |
| A34-LLDLTORES-02 | D | A weak hidden reference beside a shared definition: a later default strong reference must extract the archive member that defines the name (LLD 23 prints `7000 56 57`); bald refuses "hidden symbol `s0` isn't defined" (native and bitcode references) | crates/bald-resolve-extract-seeds/src/lib.rs (weak non-default reference vs shared definition) | crates/bald/tests/audit34_lldltores.rs::lld_weak_hidden_reference_lets_a_later_strong_reference_extract_past_a_shared_definition | failing |
| A34-LLDLTORES-03 | A | An archive member that only the LTO output pulls in (inline-asm reference) loses its weak definition of a name the IR also defined weakly (full LTO internalized it): bald leaves the name undefined, so TLS reads garbage (`2020 140164365309760`), hidden data reads address 0 (`-static` segfaults) and default visibility is refused; LLD 23 binds to the member's copy (`2020 6020`) | ld.lld post-LTO extraction (crates/bald-link-lto, crates/bald-lto-resolution) | crates/bald/tests/audit34_lldltores.rs::lld_member_extracted_after_lto_keeps_its_weak_definition_of_an_internalized_ir_name | failing |
| A34-LLDLTORES-04 | A | A bitcode `__real_s0` reference inside an unused `--wrap` wrapper keeps an `--as-needed` library that defines `s0`: LTO drops the wrapper and LLD 23 records no `DT_NEEDED` (prints `main`), bald loads the library (its constructor prints `libd loaded` first) | `--wrap` rename of IR references (crates/bald-lto-wrap) feeding the ld.lld as-needed selection (crates/bald-layout-dyn-select) | crates/bald/tests/audit34_lldltores.rs::lld_unused_bitcode_real_reference_does_not_keep_an_as_needed_library | failing |
| A34-LLDLTORES-05 | A | `--exclude-libs` with one bitcode and one native COMMON of the same name: bald hides the symbol although LLD 23's owning COMMON (the first, or a later larger one) is outside the excluded archive (`7000 0 0` instead of `0 0 0`; with a library that only references it the link is refused; in `-shared` the executable no longer interposes it). Both native or both bitcode agree | COMMON owner for `hide_excluded` (crates/bald-elf-common-policy, crates/bald-layout-common-storage) with LTO COMMONs | crates/bald/tests/audit34_lldltores.rs::lld_exclude_libs_common_owner_is_the_same_for_mixed_bitcode_and_native_commons | failing |
