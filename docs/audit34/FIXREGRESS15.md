# Audit 34 (round 18) — FIXREGRESS15: regressions in repairs after `34b8c7cdc4`

Round 18 strict criteria: only (A) run-time divergences, (B) linker
crashes, (C) output a real consumer misreads, and (D) valid links refused
are counted. Each probe value was compared on its own (printed values, no
hashes). The references were GNU ld 2.44 (`/opt/bald-test/binutils-2.44`) and
LLD 23.1.1 (`target/reference-lld`). The shared bald binary was built from
`dc39ac8b88`. The earlier behaviour came from a bald debug build of
`cd8dfff10a`, the parent of `6649d61f6f`. That build needed one local
compile fix: `lossy(name)` became `String::from_utf8_lossy(name)` in
`bald-elf-replace-imports`, which was broken on that merge commit. It was
deleted after use.

**Result: 1 distinct strict-criteria bug (A), a regression, not fixed.**

| ID | Cat | Title | Severity | File:function | Test | Status |
|----|-----|-------|----------|---------------|------|--------|
| A34-FIXREGRESS15-01 | A | GNU personality: a `PROVIDE(x = 2)` after an earlier definition of `x` (a script assignment, `--defsym`, an earlier implicit script, or a full `-T` script) now overrides it: the program prints `x=2` where GNU ld 2.44 (and LLD 23) print `x=1`. bald from `cd8dfff10a` printed `x=1` | wrong-output | `bald-elf-provide-facts/src/lib.rs`:`adjusted` (the activation gate `!a.overlay_boundary \|\| effective.contains(&a.id)` added in `6649d61f6f`) | `crates/bald/tests/audit34_fixregress15.rs::a34_fixregress15_01_provide_after_a_definition_of_the_same_name_stays_inactive` | fixed ([verification](open46-2026-11-11/README.md)) |

`x = DEFINED(x) ? x + 10 : 20; PROVIDE(x = 2);` has the same root cause:
GNU gives 20, bald gives 2, and bald from `cd8dfff10a` gave 20. It is not
counted separately.

The fix is not trivial. Restoring the `effective.contains` gate for
non-overlay PROVIDEs would undo whatever INSERT-replay case `6649d61f6f`
widened it for. That case should be kept and the gate narrowed to it.

## Commits reviewed (`git log 34b8c7cdc4..origin/main`)

Commits that re-place objects incrementally (`c5a985be67`, `147ffb0435`,
`bd2d78799a`, `c74b3717b7`, `3a05be2e9e`, `dca40dac27`, `6869c91c72`,
`cd6e43bd43`, `ef27ec9f16`, and the incremental parts of `55fb988bc1` and
`ace6f4cb2c`) were skipped because another agent covers them.

- `87264fe31a` (empty allocated sections): the GOT-reach fold now includes
  empty allocated sections, which only makes relaxation more conservative.
  `--section-start` on an empty section with misaligned inputs now pads it.
  An overlap with `.text` is refused by GNU ld 2.44 and bald alike. Clean.
- `8d8b81cd8d` (PE auto-exports): the `.` prefix exclusion matches BFD's
  `autofilter_symbolprefixlist` and LLD's `excludeSymbolPrefixes`, and on
  i386 it is applied after the underscore is stripped, as BFD does. The
  stricter `lto_weak_definition` applies only to the LLD filter, where the
  LLVM codegen fallback names are `.weak.<name>.default[.<x>]`. No
  regression found.
- `6649d61f6f` (resolution chronology): gave FIXREGRESS15-01. Other probes
  matched GNU ld 2.44 at run time:
  - a 15-script PROVIDE/DEFINED battery in both input orders, apart from
    the cases of bug 01;
  - DEFINED of IFUNC, GC'd, discarded, `-R`, TLS, absolute and
    merge-string symbols through an implicit script;
  - GNU `-flto` links that mix COMMON, weak, DSO and archive providers
    (8 input orders).

  The new GNU-only DEFINED exclusion in `bald-layout-script-state`
  (`LayoutEnv::defined`) gave the same values as the parent build for every
  probe.

## Not counted: pre-existing, not regressions (same values on `cd8dfff10a`)

- `DEFINED(_GLOBAL_OFFSET_TABLE_)` and `DEFINED(_DYNAMIC)` in an implicit
  script of a dynamic `-no-pie` link with `-fPIC` code are 1 in GNU ld 2.44
  and LLD 23 but 2 in bald, in both personalities. Linker-defined symbols
  are `ObjSym::Undefined` in `LayoutEnv::defined`. Not filed here (outside
  this area).
- With the script before the object, `x = fallback + 1; PROVIDE(fallback =
  0x10);` (`gcc q.ld q.o libfb.a`): GNU ld 2.44 takes the PROVIDE and does
  not extract `libfb.a(fb.o)`, so `fallback` is 16. bald extracts the member,
  so `fallback` is 1280. The parent build did the same. Not filed here.
