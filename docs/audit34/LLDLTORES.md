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
and then by hand; only differences from LLD 23 that LLD 18 shares are filed
(LLD 23.1.1's `lld/ELF` sources were read to confirm the rules behind 01 and
05). About 26,000 random x86-64 programs and 4,300 AArch64 programs (qemu-user,
Ubuntu glibc 2.39 cross sysroot), including 3,000 x86-64 and 500 AArch64
programs whose bitcode objects were first combined with `-r` by bald and then
linked by LLD 23 (a second link of bald's `-r` output).

| ID | Cat | Title | Location | Test | Status |
|----|-----|-------|----------|------|--------|
| A34-LLDLTORES-01 | A | `--exclude-libs`: the owner of a COMMON that replaced an earlier shared definition ignores the library's `st_size` (LLD 23 moves the COMMON's file only to a COMMON larger than that), so an excluded archive COMMON is exported or hidden the wrong way (library reads the executable's `0` instead of its own `7000`, and vice versa; native and bitcode) | crates/bald-elf-common-policy/src/lib.rs `hide_excluded` (`common_owners` via `bald_layout_common_storage::owners`) | crates/bald/tests/audit34_lldltores.rs::lld_exclude_libs_common_owner_counts_an_earlier_shared_definitions_size | fixed ([verification](open46-2026-11-11/README.md)) |
| A34-LLDLTORES-02 | D | A weak hidden reference beside a shared definition: a later default strong reference must extract the archive member that defines the name (LLD 23 prints `7000 56 57`); bald refuses "hidden symbol `s0` isn't defined" (native and bitcode references) | crates/bald-resolve-extract-seeds/src/lib.rs (weak non-default reference vs shared definition) | crates/bald/tests/audit34_lldltores.rs::lld_weak_hidden_reference_lets_a_later_strong_reference_extract_past_a_shared_definition | fixed ([verification](open46-2026-11-11/README.md)) |
| A34-LLDLTORES-03 | A | An archive member that only the LTO output pulls in (inline-asm reference) loses its weak definition of a name the IR also defined weakly (full LTO internalized it): bald leaves the name undefined, so TLS reads garbage (`2020 140164365309760`), hidden data reads address 0 (`-static` segfaults) and default visibility is refused; LLD 23 binds to the member's copy (`2020 6020`) | ld.lld post-LTO extraction (crates/bald-link-lto, crates/bald-lto-resolution) | crates/bald/tests/audit34_lldltores.rs::lld_member_extracted_after_lto_keeps_its_weak_definition_of_an_internalized_ir_name | fixed ([verification](open46-2026-11-11/README.md)) |
| A34-LLDLTORES-04 | A | A bitcode `__real_s0` reference inside an unused `--wrap` wrapper keeps an `--as-needed` library that defines `s0`: LTO drops the wrapper and LLD 23 records no `DT_NEEDED` (prints `main`), bald loads the library (its constructor prints `libd loaded` first) | `--wrap` rename of IR references (crates/bald-lto-wrap) feeding the ld.lld as-needed selection (crates/bald-layout-dyn-select) | crates/bald/tests/audit34_lldltores.rs::lld_unused_bitcode_real_reference_does_not_keep_an_as_needed_library | fixed ([verification](open46-2026-11-11/README.md)) |
| A34-LLDLTORES-05 | A | `--exclude-libs` with one bitcode and one native COMMON of the same name: bald hides the symbol although LLD 23's owning COMMON (the first, or a later larger one) is outside the excluded archive (`7000 0 0` instead of `0 0 0`; with a library that only references it the link is refused; in `-shared` the executable no longer interposes it). Both native or both bitcode agree | COMMON owner for `hide_excluded` (crates/bald-elf-common-policy, crates/bald-layout-common-storage) with LTO COMMONs | crates/bald/tests/audit34_lldltores.rs::lld_exclude_libs_common_owner_is_the_same_for_mixed_bitcode_and_native_commons | fixed ([verification](open46-2026-11-11/README.md)) |

The expected outputs in `audit34_lldltores.rs` are LLD 23's and are asserted
in each test before bald's output is compared; LLD 18 gives the same output
in every case.

Not counted:
- Already filed (round 36, crates/bald/tests/audit36_lldres.rs): a strong
  hidden or protected *bitcode* reference beside a shared definition does not
  extract the archive member that defines the name (refusal "hidden symbol
  isn't defined" / "undefined symbol ... (strong reference from claimed IR)",
  or, with a later definition, a different binding at run time); about half
  of all candidates (seeds 1125, 2245, 2336, 20244, 20414, 21168, 21257,
  30075, 61230, 132383, 171321, ...) reduce to it, also on AArch64, with
  COMMON, weak and TLS definitions in the member.
- Same predicate as audit36_lldres's `--exclude-libs` named-version-node
  finding: LLD 23 exports an excluded *bitcode* member's definition when the
  version script makes it global and `-E` or `--export-dynamic-symbol`
  requests the export (its first `excludeLibs` pass clears `isExported`,
  `scanVersionScript` restores the version, and the post-LTO pass no longer
  sees the archive file); bald never exports it for an anonymous node. The
  native link stays local in LLD and bald (seeds 20435, 70646).
- Reference failures or reference-only anomalies: LLD 23 refuses
  "non-exported symbol ... is referenced by DSO" / `--no-allow-shlib-undefined`
  where bald links a program that then fails to load (both outputs unusable);
  inline-asm references the IR symbol table does not show, which LLD 23
  binds to address 0 without a diagnostic after LTO internalized or dropped
  the definition (bald reports "undefined symbol"; seeds 51475, 90610,
  120267, 141486, ...); a weak hidden or protected reference after a shared
  definition makes LLD 23 forget an earlier strong reference (`-u`, or a
  call that then jumps to 0; bald refuses "hidden symbol isn't defined",
  seed 3279); LLD's `--wrap` extracts for `__real_f` only when the existing
  `f` is strongly referenced, so a library whose other reference to `f` is
  weak keeps a strong undefined `f` and fails to load (bald extracts the
  archive member, seed 170615); LLD 23 crashes (`Illegal instruction`) on a
  ThinLTO `-shared` link with an inline-asm reference to a hidden bitcode
  COMMON (seed 151488 variant); LLD 23 gives an executable's definition the
  version index of the shared library's `V2` node, which in the executable
  names `GLIBC_2.2.5`, so the library keeps its own copy (also without LTO;
  seed 2049); LLD 23's LLVM rejects `.symver` module asm from clang 18
  AArch64 bitcode (`.lto_discard`), LLD 18 and bald link it; clang-18
  AArch64 PC-relative inline-asm references to preemptible symbols in
  `-shared` (LLD 18 and bald refuse, LLD 23's LLVM emits other code).
- Accepts-invalid with no wrong program: LLD refuses "undefined hidden
  symbol" or an inline-asm `__wrap_` reference LTO did not keep, bald links a
  program that behaves as the source asks.

Clean (no bald-only run-time divergence beyond the five above): strong/weak
functions and data, TLS (local-exec/initial-exec/general-dynamic through
`-static`, `-no-pie`, `-pie`, `-shared`), COMMON merging by size between IR,
native and shared definitions without `--exclude-libs`, hidden/protected
definitions, `used`/`retain` with `--gc-sections`, `--icf=all`,
`--lto-partitions=2/3`, `-mllvm -inline-threshold=0` /
`-import-instr-limit=0`, `--lto-O0/1/3`, full/thin/mixed LTO in one link,
`-u`, `--wrap` (wrapper and real in IR, native or split), `--version-script`
with `local: *`, `--dynamic-list`, `--export-dynamic(-symbol)`,
`-Bsymbolic(-functions)`, `--as-needed` with IR references that LTO keeps or
drops (other than through `--wrap`), `--start-lib/--end-lib`, `.symver`
references to a versioned library from IR and native code, `-r` of bitcode
by bald followed by a final link by bald or by LLD 23, and the same on
AArch64.
