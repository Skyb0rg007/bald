# Audit 34 (round 8) — FIXREGRESS5: regressions in fixes landed after round 7

Method (as FIXREGRESS–FIXREGRESS4): for the source-changing commits on main
after FIXREGRESS4's base binary (`a198615c9e`) — `4ff9f49169` and
`483415a68a` (PE resources: A34-PERES-02/03/04/05/07/11), `d97279cbc4`
(ppc64 branch hints: A34-PPC64-01), `cd795d21a1` (ARM Thumb TLS call:
A34-TLSLAYOUT-07) and `ae1d851109` (A34-SCALE-07 `.ctors` priority,
A34-SCALE-08 `--wrap` routes) — (1) run the round-7 audit34 files against
the shared debug binary (built from `0d6ae9922b`, 2026-11-09 16:28 UTC,
which contains all five), (2) try each repaired rule on neighbouring cases
against GNU ld 2.44 (Ubuntu cross binutils 2.44), 2.42 (Ubuntu) and LLD
23.1.1, and (3) re-run the older suites that exercise the changed crates,
comparing with the round-4 / FIXREGRESS4 recorded results. A failure counts
only when the test passed before and the reference still agrees with it.
Then (part B, as LEADS) harvest the "not filed / seen / outside my area"
notes of the ledgers written after LEADS (TLSLAYOUT, I386, PPC64, SCALE,
PERES, PANICHUNT, FIXREGRESS4). Tests would go in
`crates/bald/tests/audit34_fixregress5.rs`; none were needed (see below).

**Result: no regressions and no confirmed leads. Nothing filed.**

## First checks on `0d6ae9922b`

e2e files: `audit34_i386` 0/10, `audit34_ppc64` 0/3, `audit34_tlslayout`
0/6, `audit34_scale` 0/6, `audit34_leads` 0/9, `audit34_fixregress4` 0/4,
`audit34_panichunt` 0/1 — every e2e test still fails; nothing there was
repaired. Unit files: `bald-pe-resources` `audit34_peres` 6/11 (-02, -03,
-04, -05, -07, -11 pass; -01, -06, -08, -09, -10 fail, as the ledger
says), `bald-elf-ppc64` `audit34_ppc64` 1/1, `bald-output-apply-arm`
`tls_call_relax` 1/1, `bald-layout-script-input-order` and
`bald-name-routes` `audit34_scale` 1/1 and 2/2. The changed crates' own
unit tests all pass.

## Repairs checked against neighbours

- **A34-PPC64-01** (`branch14` leaves BO `1z1zz` alone): GNU 2.44 ppc64
  (ELFv1 BE) and ppc64le, `@brtaken`/`@brntaken` on `bc 20` (forward and
  backward), CR (`bc 12`, `bc 4`) and CTR (`bc 16`) branches: bald's bytes
  equal GNU's. ppc32 (separate `branch14`, ISA v1 `y`-bit rule, also
  rewrites branch-always) equals GNU 2.44 byte for byte.
- **A34-TLSLAYOUT-07** (Thumb `R_ARM_THM_TLS_CALL` → LE): GNU 2.44 vs bald
  for `-march=armv6`, `armv6-m`, `armv7-a`, `armv7-m`, `armv8-m.base`,
  `armv8-m.main`, `armv8.1-m.main` (the last three tag
  `Tag_THUMB_ISA_use: Yes` = 3, so GNU falls back to `Tag_CPU_arch`):
  identical.
- **A34-SCALE-07** (`init_priority_of`): matches GNU 2.44 `get_init_priority`
  for overflowing non-`.ctors` names (`-1` → by name), `.ctors.65536`
  (wraps → by name), mixed digits; the ld.lld-mode `lld_priority` (unchanged)
  matches LLD's `getPriority` (`-N`, `+N`, overflow → 65536).
- **A34-SCALE-08** (`Routes`): stable sort by `(length, route)` keeps the
  first-listed name among equal candidates, as the old linear scan did;
  `audit31_wrap`, `audit9_wrap`, `elf_wrap_backlog`, wrap cases in
  `audit13_lldresolve`/`audit25_native`/`elf_archive_backlog` unchanged.
- **A34-PERES-02/03/04/05/07/11**: the MinGW clean-up, ignored repeated
  default manifest, `.res`-before-object order and zero code pages read
  against LLVM's `WindowsResourceParser` (`shouldIgnoreDuplicate`,
  `cleanUpManifests`) and lld's `convertResToCOFF`; end to end with
  windres objects and `.res` files (`a.o b.o`, `b.res a.o`, `a.o b.res`:
  default manifests in both, ID 1/2 manifests in several languages, named
  RCDATA, STRINGTABLE) under `ld.lld -m i386pep` (LLD 23) and bald's
  ld.lld mode: the directory trees, names, languages, sizes and code pages
  agree; only the data blob order differs (A34-PERES-01, still failing).

## Re-run of older suites

58 suites (PE/resources/manifests, `--wrap`, constructor priority and
script sorting, ARM, ppc64, TLS relocation, plus `audit34_scriptlayout`):
`audit28_determ`, `audit28_plugin`, `audit34_lldlinkopts`, `audit34_pe`,
`audit5_pe`, `audit6_pe`, `audit8_archives`, `incremental_argument_roles`,
`incremental_context`, `native_lto_bundle`, `pe_gnu_creation_flags`,
`pe_resource_magic`, `pe`, `audit10_lto`, `audit13_lldresolve`,
`audit24_lld`, `audit25_native`, `audit29_nonelf`, `audit30_nonelf`,
`audit31_wrap`, `audit9_groups`, `audit9_wrap`, `elf_archive_backlog`,
`elf_backlog_1604`, `elf_backlog_1692`, `elf_driver_personality_backlog`,
`elf_link_order_and_markers`, `ifunc_order`, `audit11_elf_neighbors`,
`audit11_gnuscripts`, `audit13_rfuzz`, `audit34_layout`, `audit5_gnu`,
`audit_elf_scripts`, `elf_insert_sort`, `audit3_arches`, `audit_elf_arches`,
`pcrel_canonical`, `weak_definitions`, `arm`, `audit11_tls`,
`audit17_archsweep`, `audit34_gnuopts`, `audit4_lld`,
`elf_cross_relocation_contracts`, `riscv64`, `audit34_scriptlayout`, and
the sub-directory targets `elf_linker_script_semantics`, `elf_relocatable`,
`elf_symbols_versions`, `elf_wrap_backlog`, `elf_linker_scripts`,
`elf_options`, `elf_tls_comdat`, `pe_mingw_gnu`, `pe_compat`, `pe_i386`,
`pe_exports`.

With a baseline, every failure is one already recorded:
`pe_gnu_creation_flags` (stale), `audit31_wrap::lld_mingw_lto_wrapped_definitions_are_auto_exported`
and `riscv64::plt32_and_got32_pcrel_words_resolve` (failed in round 4's
run), `ifunc_order` (2, pre-existing), `elf_insert_sort` (A34-FIXREGRESS3-02),
`weak_definitions` (A34-FIXREGRESS3-05), `riscv64::relr_resizes_*` (stale).

No baseline (the sub-directory targets were in no earlier run), not
counted: `elf_linker_script_semantics` (6), `elf_symbols_versions` (1),
`elf_linker_scripts` (2), `elf_options` (2), `elf_tls_comdat` (1),
`pe_mingw_gnu` (6), `pe_compat` (4), `pe_exports` (2). The five repaired
commits are the only source changes since `a198615c9e`, and none of these
reaches their code except two, checked by hand:
`pe_mingw_gnu::resource_objects_merge_into_one_directory` expects GNU mode
`a.o a.o` (same STRINGTABLE block twice) to fail with "duplicate resource",
but bald merges identical string slots, which is GNU's
`rsrc_merge_string_entries` rule and a path the PERES commits did not touch;
`elf_options::legacy_constructor_and_destructor_contributions_reverse_their_entries`
fails at run time on `--pack-dyn-relocs=relr` without a `GLIBC_ABI_DT_RELR`
dependency (host glibc), not on constructor order. The others concern
`--defsym` aliases in PE, manifest XML quoting, PE TLS alignment,
forwarded exports, APX relocations and note/SUBALIGN layout.

## Part B: leads from round-7 ledgers

Harvested and dropped (all classified by their ledger, or confirmed here,
as not bugs or already filed):

- TLSLAYOUT: no unfiled notes.
- I386: relaxed-code byte differences with identical results (GD→LE,
  LD→LE, PLT0 padding, GOT32X of an undefined weak in a non-PIE) — cosmetic;
  ld.lld mode accepting relocations LLD 23 calls unimplemented — leniency;
  LLD 23's dynamic `R_386_16/8/PC8` and `@indntpoff` `DT_TEXTREL` omission,
  GNU 2.44's crashing `@indntpoff` PIE — reference defects (bald's refusal
  is documented); `-z mark-plt` on i386 — same rule as A34-GNUOPTS-19.
- PPC64: unsupported relocation types refused by name (LLD 23 refuses most);
  undefined weak calls branching to themselves — documented in
  `docs/compatibility.md` ("Calls" under ppc64); ELFv1 accepted in ld.lld
  mode — leniency; synthetic ELFv1 `.f` aliases in `.symtab` — cosmetic;
  ELFv2 PIE IFUNC pointer equality — matches GNU 2.44 / LLD 23. Also seen
  here: ld.lld mode accepts `R_PPC64_{REL,ADDR}14_BR{,N}TAKEN`, which LLD
  23 refuses ("unknown relocation (12)") — leniency, the PPC64 ledger's
  "LLD never touches BO" reads as "never accepts them".
- SCALE: GNU 2.44 riscv32 accepting a wrapping section, LLD 23's stack
  overflow on a 100k-member archive, lld-link's truncated
  `NumberOfSections`, LLD 23's malformed `SHN_XINDEX` `.dynsym` — reference
  defects; no tail merging of strings — size only.
- PERES: GNU's total `.rsrc` size — already noted (PEGNU); temporary
  `manifest.res` path in a duplicate diagnostic — wording only; MinGW GNU
  2.41.90 error paths — reference defect.
- PANICHUNT: no unfiled notes.
- FIXREGRESS4: all four "seen, out of scope" items became A34-LEADS-01..04;
  the `.eh_frame_hdr` zero tail is size only.

## Seen, not counted

- `has_thumb2` keys the Thumb TLS-call NOPs on `Tag_CPU_arch` only; GNU's
  `using_thumb2` reads `Tag_THUMB_ISA_use` first (0/1/2), falling back to
  the architecture only for 3. Hand-set attributes split them
  (`.eabi_attribute Tag_THUMB_ISA_use, 1` or `, 0` on `armv7-a`: GNU
  `bf00 bf00`, bald `nop.w`; `, 2` on `armv6`: GNU `nop.w`, bald
  `bf00 bf00`). GAS, GCC and clang never emit such combinations, and both
  encodings run on the core the architecture tag names: byte-only.
- ARM-state `R_ARM_TLS_CALL` relaxed to LE writes `0xe320f000` (`nop`
  hint); GNU 2.44 writes `mov r0, r0` (`0xe1a00000`) for every
  architecture. The hint encoding is an MSR with no fields before ARMv6K and
  runs as a no-op (qemu `arm926`, `arm1136`, `cortex-a8`): byte-only,
  pre-existing.
- GNU 2.44 ARM relaxes a TLS-descriptor sequence against a *global*
  thread-local defined in a static executable to initial-exec (`add r0, pc;
  ldr r0, [r0]` plus a GOT slot; `elf32_arm_tls_transition` uses IE whenever
  `h != NULL`); bald relaxes it to local-exec. Same run-time result.
