# Audit 34 — weak-symbol semantics at run time (WEAKRUN)

Repair status (2026-11-10): the round-15 findings below are repaired; see
[repair details and validation](round15-repairs.md). Table statuses describe
the discovery baseline. Earlier-round findings remain separately tracked.

Round 15 strict criteria (Round 10 rules): only run-time divergences (A),
linker crashes (B), output a real consumer rejects or misreads (C) and
refused valid links (D) are filed. Every observed value is printed and
compared individually (one line per reference form and module).

Method: C programs run on x86-64 (native), i386, AArch64, ARM (hard-float),
RISC-V 64, ppc64le, ppc64 ELFv1, ppc32 (secure PLT), s390x, LoongArch64 and
sparc64 under qemu-user with Ubuntu glibc 2.39 cross sysroots; each case
linked by GNU ld 2.44 (Ubuntu cross builds 2.44-3ubuntu1.3), LLD 23.1.1
(where it supports the target), and bald as `ld` and `ld.lld`; each bald
personality's output lines are compared with its reference.

Tests: `crates/bald/tests/audit34_weakrun.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-WEAKRUN-01 | GNU mode, position-dependent ARM / ppc32 / s390x / sparc64 executable: a data word naming an undefined weak function that is in `.dynsym` (`int (*dp)(void) = wf;`, `wf` also called) gets a symbolic `R_ARM_ABS32` / `R_PPC_ADDR32` / `R_390_64` / `R_SPARC_64` record; GNU ld 2.44 writes 0 with no record (only ppc64 keeps one). With a library defining `wf` at run time (`LD_PRELOAD`, a newer library) bald's program sees `dp` set while the code's `&wf` is 0 (`dp != wf`, calls through `dp`); GNU's sees null in both | A | `crates/bald-reloc-scan/src/lib.rs` `nopie_weak_words` (ppc64's rule applied to every non-x86/RISC-V/LoongArch/AArch64 GNU target) | `a34_weakrun_01_gnu_nopie_data_word_naming_an_undefined_weak_gets_no_dynamic_record` | failing |

Verification: the test fails on `09b2aa1374`-era main (`/home/user/bald`'s
`cargo test -p bald --test audit34_weakrun`) with a loader record at `dp` on
all four targets; GNU ld 2.44 links the same inputs with no record there.

Clean under strict criteria (bald matched its personality's reference, or
the ABI where the reference was wrong), x86-64 on every case and the cross
targets as far as the runs got (see the note at the end):

- undefined weak functions, data and arrays (with addends), default and
  hidden, read through code, GOT, `.data`/`.data.rel.ro`/`.rodata` words and
  PLT calls, `-fno-pie`/`-fpie`/`-fpic`/`-fno-plt`/`-O2`, non-PIE, PIE,
  static, static PIE and a library, staying null, bound by `LD_PRELOAD`, by
  a later library version, or at link time (all 11 targets; apart from -01);
- weak definitions overridden by later objects, by archive members pulled
  for another symbol (never pulled to override a weak definition), by a
  library (executable wins, the library calls the executable's) and under
  `LD_PRELOAD`; weak aliases and `#pragma weak`; weakrefs; weak references
  to symbols only in unextracted archive members (member not pulled, its
  constructor not run), also with `--start-group`, `--start-lib`,
  `--whole-archive`, `--gc-sections`, `--as-needed`, `-z defs`
  (x86-64 through ppc32 on 8 targets, x86-64 for the archive-order cases);
- version scripts (weak versioned references bound / null, missing version
  refused alike by glibc), `--as-needed` with weak-only references, library
  weak undefined with `local: *`, `-Bsymbolic`/`-Bsymbolic-functions`/
  `--dynamic-list`/LLD's `-Bsymbolic-non-weak[-functions]`, `--wrap` of weak
  undefined and weak defined symbols, weak definition vs COMMON, `PROVIDE`,
  `PROVIDE_HIDDEN`, `DEFINED()`, `--defsym`, `-u`/`--require-defined`,
  C++ COMDAT/inline weak definitions vs strong ones, LTO (IR and native weak
  definitions and references, IR archive members), TLS weak references
  resolved by a library, unguarded calls to undefined weak functions
  (x86-64; AArch64, ARM, i386 for the last).

Not counted:
- GNU ld 2.44 bugs where bald is right: AArch64/RISC-V non-PIE data word of a
  library function differs from its canonical PLT address (`dp != wf`); RISC-V
  non-PIE `-fpie` program under `LD_PRELOAD` segfaults; GNU+LLVMgold pulls an
  IR archive member for a weak-only reference in `-static`. LLD 23 s390x static
  PIE segfaults (known).
- GNU-mode AArch64 PIE refuses an `R_AARCH64_PREL32` data word naming an
  undefined weak (GNU ld 2.44 links it, but the word yields a non-zero address
  even in non-PIE and static output), so the refusal is not filed as D.

Open lead (not filed, could not be re-verified): ld.lld mode AArch64 non-PIE /
static, hand-written `adrp x0, wh; add x0, x0, :lo12:wh` to a HIDDEN undefined
weak: LLD 23 wrote `adrp x0, 0` (address 0) in two runs, bald writes the
place's page (address non-zero); for default visibility both give the page.
`crates/bald-output-apply-aarch64-site/src/lib.rs` (undefined-weak ADRP rule).

Coverage note: the cross-target runs of the misc/wver/arch/prov/cdat/tls/ucall
cases were stopped early, and any ld.lld-mode comparison made after 09:48 UTC
on 2026-11-10 is void (see the report: the reference LLD binary was
accidentally overwritten).
