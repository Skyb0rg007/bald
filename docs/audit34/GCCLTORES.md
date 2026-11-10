# Audit 34 — GCCLTORES (GCC LTO plugin resolutions, GNU personality)

Current repair status (2026-11-10): selected findings GCCLTORES-02 through -06 are fixed in `cbddef8161ed09687366cd9481ec0475ad531bf4`; see the [repair and verification report](open18-2026-11-10/README.md). GCCLTORES-01 was already repaired before this selection and is excluded from its 18-finding count. The original audit observations and counts below remain historical.

Round 17 strict criteria.

Method: random multi-file C programs (2–6 symbols, up to seven units) in
which GCC 13 `-flto` objects define or reference symbols that are also
defined or referenced by native objects, archives (an IR and a native
member, extracted or not), a shared library (strong, weak, COMMON,
initialized), with strong/weak/COMMON definitions of differing sizes,
hidden/protected visibility, `used`/`externally_visible`, inline-asm
references, `-u`, `--wrap`, `--version-script` with `local: *`,
`--dynamic-list`, `--export-dynamic`, `-Bsymbolic(-functions)`, `-r` with
`-flinker-output=nolto-rel`, and `-shared`/`-pie`/`-no-pie`/`-static`.
Each program was linked through `gcc -B<dir>/` with GNU ld 2.44
(`/opt/bald-test/binutils-2.44`) and with bald (GNU personality), with
`lto-wrapper` wrapped to keep the `-fresolution=` file that the plugin hands
to `lto1`; the resolutions were compared symbol by symbol to find
candidates, the programs were run, and every value each unit reads (and
whether the units agree on the address) was compared line by line. Each
candidate was minimized automatically and then by hand, and checked against
GNU ld 2.42 as well; only divergences where both GNU versions agree are
filed. About 1,100 random x86-64 programs and 300 AArch64 programs (qemu-user; GNU ld 2.42 cross as the reference there).

| ID | Cat | Title | Location | Test | Status |
|----|-----|-------|----------|------|--------|
| A34-GCCLTORES-01 | A | A GCC IR archive member claimed only as a COMMON-upgrade probe takes part in IR settlement: its strong definition displaces a loaded IR weak definition (bald prints the member's `77`, or a later native weak `6010`; GNU ld: `1010`) | crates/bald-lto-resolution/src/lib.rs `settle` | crates/bald/tests/audit34_gccltores.rs::gnu_gcc_lto_probed_archive_member_does_not_override_a_loaded_ir_weak_definition; crates/bald-lto-resolution/tests/probed.rs::a_probed_members_strong_definition_does_not_displace_a_loaded_weak_ir_one | fixed (crate test passes; the e2e test needs a rebuilt binary) |
| A34-GCCLTORES-02 | A | LTO links keep an `--as-needed` library whose definition a COMMON would take only if the COMMON came first and were not hidden: a later COMMON (IR: `RESOLVED_DYN`, the library's value is read) or a hidden one makes the library needed and binds weak references to it | crates/bald-resolve-extract-demand/src/lib.rs `demanded` (`common` clause), crates/bald-resolve-demand-state/src/candidates.rs, then crates/bald-lto-resolution/src/lib.rs `settle` (`Winner::Dynamic`) | crates/bald/tests/audit34_gccltores.rs::gnu_gcc_lto_as_needed_library_is_not_kept_for_a_later_or_hidden_common | fixed ([verification](open18-2026-11-10/README.md)) |
| A34-GCCLTORES-03 | A | A hidden IR COMMON is not upgraded by an archive member's real definition when an earlier shared library defines the name (bald `0`, GNU ld `6000`; with or without `--as-needed`) | crates/bald-resolve-extract-seeds/src/lib.rs (shared-definition `record` closure, `strong_shadows`) | crates/bald/tests/audit34_gccltores.rs::gnu_gcc_lto_hidden_ir_common_is_upgraded_by_an_archive_definition_despite_a_library | fixed ([verification](open18-2026-11-10/README.md)) |
| A34-GCCLTORES-04 | A | The GNU COMMON-upgrade extraction that models the post-LTO rescan resolves the extracted member's references before the later shared library's definitions: an IR member nobody needs is loaded and overrides the library's `s0` (bald `11`, GNU ld `33`) | crates/bald-resolve-extract-drain / crates/bald-resolve-extract-chosen (`upgrade_common` entries) | crates/bald/tests/audit34_gccltores.rs::gnu_gcc_lto_common_upgrade_member_references_bind_to_a_later_library | fixed ([verification](open18-2026-11-10/README.md)) |
| A34-GCCLTORES-05 | D | An IR COMMON that a library definition would displace is handed to the library (`RESOLVED_DYN`) even though another IR copy or a native reference makes the merged symbol hidden or protected; bald then refuses "hidden symbol `s1` isn't defined" (GNU ld links, prints `0 0`) | crates/bald-lto-resolution/src/lib.rs `settle` (`Winner::Dynamic` checks only the winning IR symbol's visibility) | crates/bald/tests/audit34_gccltores.rs::gnu_gcc_lto_hidden_copy_keeps_an_ir_common_from_a_library_definition | fixed ([verification](open18-2026-11-10/README.md)) |
| A34-GCCLTORES-06 | A | An IR strong reference followed by a native weak reference keeps an `--as-needed` library that only has COMMON (BSS) storage for the name, although the strong reference then extracts an IR archive member's real definition; GNU ld leaves the library out (`5 -1`), bald loads it (`5 42`) | crates/bald-link-lto-plugin/src/runtime.rs / crates/bald-resolve-extract-demand (`DemandScan` library demand) | crates/bald/tests/audit34_gccltores.rs::gnu_gcc_lto_ir_strong_then_native_weak_reference_does_not_keep_an_as_needed_library | fixed ([verification](open18-2026-11-10/README.md)) |

The expected outputs in `audit34_gccltores.rs` were checked by running the
same tests with `BALD_A34_GCCLTORES_LD` set to GNU ld 2.44 and to GNU ld
2.42 (all pass).

Not counted:
- Resolution-only differences with identical programs: `PREEMPTED_REG` vs
  `RESOLVED_EXEC` for a COMMON a native definition wins, `PREVAILING_DEF`
  vs `PREVAILING_DEF_IRONLY(_EXP)` where a native object or library also
  references the name, and `RESOLVED_EXEC` vs `RESOLVED_DYN` for a
  `__real_` reference (GCC still goes through the GOT/PLT; checked on
  x86-64 and AArch64 PIE and `-shared`).
- Reference disagreements: GNU ld 2.44 (not 2.42) uses a shared library's
  weak definition over a later IR COMMON when an earlier IR file weakly
  referenced it (copy relocation with a size warning), and makes an
  `--as-needed` library needed after the plugin rescan when a later native
  weak definition overrides it; bald matches GNU ld 2.42 and the non-LTO
  link in both.
- GNU-only anomalies that contradict the non-LTO link: after the plugin
  rescan GNU ld extracts a member for an IR COMMON that `lto1` has already
  internalized (two copies of the COMMON, or of a weak function, in the
  program); a native COMMON from an extracted member beats an IR member's
  strong definition after `--wrap` makes a library needed; an IR hidden
  COMMON beside a native COMMON of the same name yields two objects.
  `--defsym` over an IR definition (already classified as a GNU ld LTO
  quirk by OPTCOMBO).
- Reference link failures (GNU ld refuses, bald links): GNU ld 2.42 and
  2.44 report an undefined reference for a native strong reference that an
  earlier `--as-needed` library defines when an IR archive member only
  weakly references the name; `-shared` mode main programs whose inline asm
  makes a PC-relative reference to a library function (accepts-invalid with
  a working program).
- Judgement call, not filed: GNU ld 2.44 (not 2.42) marks an `--as-needed`
  library needed when the plugin rescan re-reads it and a regular object
  anywhere in the link strongly references a name it defines, even when a
  regular (often later, weak) definition wins and without LTO the library
  is not needed (e.g. `m.o`(IR) `libd.so` `w.o`(weak `f`) `n.o`(calls `f`):
  2.44 records `DT_NEEDED libd.so`, 2.42 and bald do not). About two thirds
  of all run-time differences against 2.44 were this one behaviour
  (the library's constructors run and weak references to it bind). It looks
  like a side effect of 2.43's as-needed rescan rework (PR ld/31489); bald
  follows 2.42 and the non-LTO rule. If 2.44 is taken as normative this is
  one more category-A root cause in the GNU plugin rescan's DSO demand.
