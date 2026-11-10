# Audit 34 (round 11) — FIXREGRESS8: regressions in fixes landed after FIXREGRESS7

Round 11 strict criteria: only (A) run-time divergences, (B) linker
crashes, (C) output a real consumer misreads, and (D) valid links refused
are counted.

Method (as FIXREGRESS6/FIXREGRESS7): the source-changing commits on main
after FIXREGRESS7's base (`8956e35152`) up to `7541a69b0b` are
`0911b0fb0d` (lld-mode script header-table sizing), `942812e555`
(MSVC-style import-library descriptor symbols and COFF header flags) and
`7541a69b0b` (GNU-mode top-level dot symbols and removed empty sections).
(1) Run the round-10 strict files against the shared debug binary (built
from `7541a69b0b`, 2026-11-09 20:26 UTC); (2) try each changed rule on
neighbouring inputs and RUN the result (native x86-64, wine for PE) against
GNU ld 2.42 (native x86-64; no x86-64 2.44 is available here), MinGW
binutils 2.41.90 and LLD 23.1.1; (3) re-run the older suites that execute
programs for the touched areas.

Tests: `crates/bald/tests/audit34_fixregress8.rs` (e2e).

| ID | Title | Category | Severity | Location | Test | Status |
|----|-------|----------|----------|----------|------|--------|
| A34-FIXREGRESS8-01 | GNU mode: after a removed addressed empty output section, top-level assignments read the wrong `.` when the next removed section has a body (`.lrodata` then `.ldata { . = ALIGN(. != 0 ? 8 : 1); }`: `_end` 0x5014, GNU ld 2.42 0x4014; `.a 0x9000 {}` then `.b 0xa000 { y = 1; }`: 0x4014, GNU 0xa000). GNU's own x86-64 default script ends with that pair, so `gcc -Wl,-T,<ld --verbose script>` (non-PIE, PIE, `-shared`) puts `_end`/`end` a page past `.bss`: a program walking `__bss_start`..`_end` gets SIGSEGV. Pre-existing as far as code reading shows; found probing `7541a69b0b`'s removed-section neighbours | A | wrong-output (run time) | `crates/bald-layout-script-walk/src/walker.rs` `handle_command` (removed-output branch: `absent_dot`/`ignored_dot`/`section_resume`) and `handle_event` (`ignored_dot` replay) | `audit34_fixregress8.rs::gnu_end_after_removed_large_data_sections_of_the_default_script` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

The test fails on `7541a69b0b` for the stated reason (run through
`/home/user/bald`: minimal script `_end` 0x5014 vs GNU 0x4014; the
default-script program dies on a signal, GNU's prints `24 0`). Whether the
bug predates `7541a69b0b` was not bisected (the brief forbids building the
binary at older commits); the commit's new `resumes_next` branch needs an
output-section `ALIGN(n)`, which neither repro has, and the `.` read by
the assignment is wrong for every right-hand side (`.`, `ABSOLUTE(.)`,
`. + 4`, `ALIGN(8)`), so the symbol-owner deferral is not involved. The
next real output section is placed at the same address as GNU's.

## First checks on `7541a69b0b`

Round-10 strict files: `audit34_symrun` 0/5, `audit34_loadersem` 0/2,
`audit34_ccflags` 0/1, `audit34_perun` 0/1, `audit34_fixregress7` 0/2 —
none repaired; every failure is the recorded one (IRELATIVE missing:
`4198720`/`2101568` vs `201`; Thumb `.word th+1` SIGBUS; LoongArch/ppc GOT
RELATIVE of a `--defsym` absolute; s390x `R_390_64`; AArch64 protected data
word refused; preloaded weak not bound; PE `.bss` flat mapping; lazy
TLSDESC inside RELRO). With no repairs there were no repaired neighbours to
probe; probing went to the three commits instead.

## Commits checked against neighbours (clean at run time)

- `942812e555` (import descriptor: `.idata$4`/`.idata$5` now undefined
  `IMAGE_SYM_CLASS_SECTION` references, 64-bit header flags 0): DLL and
  import library made by bald's lld-link (`/dll /implib:`), x64 and x86
  (`/lldmingw`), program importing a function and a data symbol linked by
  bald lld-link, LLD 23 lld-link, MinGW GNU ld 2.41.90 and bald GNU mode
  (`i386pep`/`i386pe`): all exit 42 under wine. The x64 and x86 libraries
  are member-for-member equal to LLD 23's except archive timestamps.
- `0911b0fb0d` (lld-mode header table): `.bss` below `.text`, out-of-order
  addressed sections, `PHDRS` scripts, static freestanding programs:
  every script where LLD 23's program runs, bald's runs with the same exit
  code; where LLD's program faults (low addresses, header table outside
  every LOAD) bald's faults too.
- `7541a69b0b` (top-level dot symbols): GNU default PIE script with added
  `top1 = .;`, `top2 = ABSOLUTE(.);`, `top3 = . + 0x10;`, and `insec =
  top1;` inside `.data`: values and section kinds equal GNU ld 2.42 (the
  `_end` difference is -01).

## Re-run of older suites

`audit3_scripts`, `audit25_native`, `audit20_embedded`,
`elf_embedded_scripts`, `audit10_baremetal`, `audit34_{scriptlayout,
script3,scriptdyn,script,implib,pegnu}`, `audit29_script`,
`audit_elf_scripts`, `audit10_lldscripts`, `audit11_gnuscripts`,
`audit7_lldlink`, `audit10_mingw`, `audit7_mingw`, `pe_z10_driver`: all
pass except `audit10_baremetal::aarch64_execute_only_text_stays_unreadable_under_a_script`,
which was already failing in the 2026-11-08 validation record (not a
regression; segment flags only).

## Seen, not counted

- lld-mode `.text` before an addressed `.bss` below it and `.rodata` above
  (`SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : {...} .bss 0x300000 :
  {...} .rodata 0x500000 : {...} }`): bald writes four LOADs, LLD 23 three
  (with a `.data` LOAD of memsz 0xffffffffffefff48); both programs fault.
