> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](ARTIFACTS.md).

# Audit 34 — summary

The original inventory below and the REPORTS, SCRIPTLAYOUT, VERSIONS,
MACHODYLIB, ARMFEAT, ATTRS, ARCHDYN and GNUDEFAULT follow-ups have been repaired.
The counts and partial-fix notes below describe the original audit snapshots.

Fourteen area audits (one agent each), every finding backed by a regression
test that failed on the code at the time for the stated reason. Per-area
ledgers in this directory list each bug, its severity, location, test and
status.

| Area | Ledger entries | Notes |
|---|---|---|
| Demanglers | 55 | 16 fixed; ~30 are malformed/unusual-input divergences from LLVM/libiberty |
| Args / .def / codecs | 24 | 21 fixed |
| Linker scripts / globs / version scripts | 23 | 7 fixed (2 upstream) |
| LTO and static resolution | 13 | mostly `.symver` / version-script corner cases |
| PE/COFF end to end | 9 | 3 fixed; layout and header bytes vs LLD |
| ELF layout / GC / ICF / `-r` | 9 | 5 crash sites (address wrap near 2^64, mid-section `.eh_frame` terminator in `-r`) |
| ELF dynamic linking / versioning | 7 | |
| Relocation application / encoding | 5 | 1 fixed |
| Mach-O end to end | 4 | A34-MACHO-04 (dropped weak copy's fixups) is the most serious |
| Debug info | 3 | 1 fixed |
| Binary-format readers | 2 | 1 fixed |
| Cross-architecture runtime | 1 | thunk groups break following sections' alignment |
| Wasm | 0 | clean under fuzzing and wasm-ld 23 differential |
| Incremental relink | 0 | clean under ~1,100 randomized edit sequences vs cold links |
| **Total ledger entries** | **155** | |

Overlaps (same root cause filed twice): A34-LAYOUT-04 = A34-DEBUG-03;
A34-LTO-10 overlaps A34-ELFDYN-01 (second test) and A34-LTO-07 overlaps
A34-ELFDYN-02 (both `bald-resolve-symver` `fold_versions`). Counting those
once gives **152 distinct bugs**.

## Round 2

| Area | Ledger entries | Fixed | Notes |
|---|---|---|---|
| ABI attributes / e_flags (ATTRS) | 22 | 9 | ARM/RISC-V/PowerPC attribute merging, per-arch e_flags |
| Link reports and maps (REPORTS) | 20 | 4 | map/`--print-gc-sections`/`--why-live` omissions; MEMORY usage overflow |
| GNU default scripts per emulation (GNUDEFAULT) | 20 | 0 | layout/symbol divergences from GNU ld 2.44; ppc64 `.tocbss` reach error |
| Mach-O dylibs/frameworks (MACHODYLIB) | 13 | 1 | re-export resolution and load-command rules |
| Script layout semantics (SCRIPTLAYOUT) | 12 | 1 | |
| Non-x86 dynamic structures (ARCHDYN) | 10 | 0 | A34-ARCHDYN-08 segfaults at run time (ppc64 ELFv1 IFUNC word) |
| Symbol versioning (VERSIONS) | 9 | 0 | |
| ARM/AArch64 features (ARMFEAT) | 4 | 0 | |
| **Total ledger entries** | **110** | **15** | |

Overlaps: A34-SCRIPTLAYOUT-04 = A34-REPORTS-20 (stray static `.got.plt`);
A34-GNUDEFAULT-03 = A34-ARCHDYN-07 (`_SDA2_BASE_`). Round 2 adds **108
distinct bugs**, for **260 distinct bugs** across both rounds.

## Round 3

| Area | Ledger entries | Fixed | Notes |
|---|---|---|---|
| ELF diagnostic decisions (DIAG) | 23 | 1 | `-w`, `--noinhibit-exec`, `--no-warn-mismatch`, missing warnings; 10/11/14/15 are one `--noinhibit-exec` theme at separate sites |
| MinGW GNU PE personality (PEGNU) | 23 | 1 | A34-PEGNU-10 makes imports silently vanish; A34-PEGNU-09 breaks GNU v1 auto-import |
| Raw formats / `-b binary` (RAWFMT) | 17 | 2 | A34-RAWFMT-01 is a regression from the A34-GNUDEFAULT-01 fix |
| Packed / dynamic relocation encodings (RELOCPACK) | 11 | 0 | A34-RELOCPACK-07 crashes sparc64 ld.so |
| ELF `-r` output (ELFREL) | 9 | 1 | |
| Import libraries (IMPLIB) | 7 | 3 | A34-IMPLIB-01 names the wrong DLL |
| **Total ledger entries** | **90** | **8** | |

Overlaps: A34-ELFREL-08 is the `-r` half of A34-DEBUG-03; A34-RAWFMT-04 =
A34-ELFREL-05; A34-PEGNU-01 overlaps A34-PE-05. Round 3 adds **87 distinct
bugs**, for **347 distinct bugs** across three rounds.

## Round 4

| Area | Ledger entries | Fixed | Notes |
|---|---|---|---|
| Regressions / partial repairs in recent fixes (FIXREGRESS) | 20 | 0 | 12 regressions (incl. a runtime segfault, a debug-assert panic); 8 are incomplete repairs of already-filed rules and are not counted again |
| GNU-only option semantics (GNUOPTS) | 19 | 1 | `--section-ordering-file` can move `.init_array` so a constructor never runs |
| lld-link option semantics (LLDLINKOPTS) | 17 | 2 | mostly byte/layout vs LLD 23; `.drectve /entry:` not kept as a root |
| ld.lld-only option semantics (LLDOPTS) | 16 | 1 | NOBITS RELRO input makes the ELF headers writable; `.ltext` placement can overflow PC32 |
| Mach-O `-r` and ld64 options (MACHOREL) | 4 | 1 | `-r` duplicated CFString relocations (fixed) |
| Real-world programs (REALWORLD) | 0 | – | bald self-link, Rust, C++, Go cgo, LLVM static link, MinGW under wine: no divergences |
| **Total ledger entries** | **76** | **5** | |

Round 4 adds **68 distinct bugs**. A34-FIXREGRESS-15 showed that A34-PE-05
was filed against MinGW binutils 2.41.90 and is contradicted by binutils
2.44's `pep.sc`, so A34-PE-05 is withdrawn from the count. Running total:
**414 distinct bugs** across four rounds.

## Scoped repair closeout

The repair scope was frozen through `28cafac781`, as requested: all round-3
entries plus FIXREGRESS 01–15, GNUOPTS 01–18, LLDOPTS 01–14,
LLDLINKOPTS 01–17 and MACHOREL 01–03. The tested fix snapshot is
`637a9f3ae1`; all 171 scoped end-to-end tests passed without skip messages.

Concurrent upstream qualification and
later findings were preserved during integration. Their current status is
recorded in these ledgers; the report's later-arrival list is a historical
scope-boundary record, not an exhaustive current-open inventory.

## Round 5

| Area | Ledger entries | Original audit count | Passing regressions |
|---|---:|---:|---:|
| Unusual COFF inputs (COFFIN) | 20 | 19 | 20 |
| Script commands (SCRIPT3) | 17 | 15 | 17 |
| Special ELF input kinds (ELFIN) | 11 | 11 | 11 |
| Unwind tables (UNWIND) | 10 | 10 | 10 |
| Regressions in fixes since round 4 (FIXREGRESS2) | 8 | 8 | 8 |
| ObjC/Swift metadata (OBJC) | 2 | 2 | 2 |
| **Total** | **68** | **65** | **68** |

The original audit count retains its original deduplication and scope policy:
COFFIN-20 was documented but not counted, SCRIPT3-01 was excluded, and
SCRIPT3-03/15 may share a cause. The audit's historical running total was
**479 reported bugs** across five rounds; it is not a current-open count.

The [repair evidence](fixes66-2026-11-09/validation.md) separately identifies
**66 findings that failed on untouched main `28416f0f90` and now pass**.
COFFIN-03 already passed and is excluded from that repair selection. UNWIND-10
arrived after the baseline, was reproduced and repaired separately, and is
also excluded from the selected 66. The selected findings and incoming
UNWIND-10 pass within the integrated
36-suite, 395-method audit run; already fixed COFFIN-03 passes its separate
header-test matrix. Reference and adjacent coverage, qualifications, and
performance results are retained in the repair report rather than inferred
from the historical audit counts.

## Round 6

| Area | Ledger entries | Counted | Fixed | Notes |
|---|---|---|---|---|
| Scripts with dynamic outputs (SCRIPTDYN) | 15 | 13 | 0 | -04 is an incomplete repair of A34-SCRIPT3-05; -14/-15 are one operation; -01 panics; -02/-03 crash at run time |
| Output symbol values/attributes (SYMVAL) | 12 | 12 | 0 | metadata only; -01 is a regression from 3e1eb466e3 |
| Unusual shared-library inputs (DSOIN) | 12 | 12 | 3 | -04 segfaults before `main`; -06 withdrawn (documented) |
| Library search (LIBSEARCH) | 7 | 7 | 0 | GNU mode never reads the archive index |
| Regressions since round 5 (FIXREGRESS3) | 5 | 4 | 0 | -03 is the `-r` half already named in A34-UNWIND-01 |
| RISC-V/LoongArch relaxation (RELAX) | 4 | 4 | 0 | two valid links refused |
| **Total** | **55** | **52** | **3** | |

Running total: **531 distinct bugs** across six rounds.

## Round 7

| Area | Ledger entries | Counted | Fixed | Notes |
|---|---|---|---|---|
| PE resources and manifests (PERES) | 11 | 11 | 6 | MinGW manifest merging accepted invalid / dropped resources |
| i386 deep dive (I386) | 10 | 10 | 0 | -04 wrong code (GOT32X with addend relaxed); -06 IBT `.iplt` lacks endbr32 |
| Unfiled leads from earlier ledgers (LEADS) | 9 | 9 | 0 | -09 wrong run-time value (i386 GOTOFF to undefined weak) |
| Scale / boundary inputs (SCALE) | 8 | 8 | 2 | three quadratic slowdowns; >4 GiB objects refused; Mach-O 256-section limit hit by name sorting |
| TLS layout (TLSLAYOUT) | 7 | 7 | 1 | -07 SIGILL on ARMv5/v6 (fixed) |
| Regressions since round 6 (FIXREGRESS4) | 4 | 4 | 0 | |
| ppc64 deep dive (PPC64) | 4 | 3 | 1 | -04 ELFv1 IFUNC address inequality at run time; -03 shares A34-ARCHDYN-10's rule |
| Crash hunting (PANICHUNT) | 1 | 1 | 0 | the round-6 RISC-V ALIGN panic lead; mutation fuzzing was not run (stopped by a safety classifier) |
| **Total** | **54** | **53** | **10** | |

Running total: **584 distinct bugs** across seven rounds.

## Confirmed 66-finding repair closeout — 2026-11-09

Exactly 66 findings failed on baseline `28416f0f90`; all are repaired on
frozen production `c172c4a513d8`. The original 36 audit suites pass 395 methods,
with no failures, ignored methods or explicit skip notices. Six related
FIXREGRESS3/SCRIPTDYN follow-ups were also repaired without enlarging that
count; SYMVAL-01 is verification of an existing repair. The unselected GNU
mixed-INSERT gap is not claimed fixed. Scoped clippy, formatting and source
guards pass. All 28 performance controls pass the strict 1% instruction budget; the
largest paired median increase is 0.878%.
See [the functional record](fixes66-2026-11-09/validation.md) and
[checks](fixes66-2026-11-09/checks.json) for exact boundaries and receipts.

## Round 8

| Area | Ledger entries | Counted | Fixed | Notes |
|---|---|---|---|---|
| AArch64 (AARCH64) | 12 | 10 | 0 | -01 (adrp+add→adr) and -10 (thunk form) are code-byte-only missed optimisations, not counted |
| LoongArch/m68k/SH-4 (MINORARCH) | 8 | 8 | 1 | -08 LoongArch weak call branches to itself (hang); -06 m68k valid `-fpic` link refused |
| RISC-V without relaxation (RISCV) | 8 | 7 | 0 | -06 shares A34-RAWFMT-14's root; -08 GNU `-shared` TLSDESC loads past the descriptor |
| s390x / sparc64 (S390SPARC) | 5 | 5 | 0 | -05 s390x `&weak` is the load base at run time |
| ARM32 core (ARM32) | 5 | 5 | 2 | -01 `bx pc` kept on ARMv4 (fixed) |
| Regressions since round 7 + new leads (FIXREGRESS5) | 0 | 0 | 0 | five fix commits checked; no regressions |
| **Total** | **38** | **35** | **3** | |

Running total: **619 distinct bugs** across eight rounds.

## Most recent 100-finding repair closeout — 2026-11-09

Exactly 100 findings failed on untouched latest main `37a1fd8053c9`; all
selected regressions pass on current qualified frozen production
`15e53a1287db8943203a0333402ac1974db674c8`. The selected 100, 35 incoming
methods, 395 prior-suite methods and the declared neighbour checks pass;
repeated and overlapping coverage does not enlarge the repair count. All
38 performance controls pass on that same source (228 instrumented links;
maximum paired median instruction increase 0.984469%, below 1%).

SCRIPTDYN-14/15 and SYMVAL-11 already passed the baseline and remain excluded
from the repair count. Related SCRIPTDYN-06 and later validated neighbour
completions are separate. Historical report totals above remain unchanged.
See the [current functional record](recent100-2026-11-09/validation.md),
[performance record](recent100-2026-11-09/performance.md), and
[self-contained historical f1 qualification](recent100-2026-11-09/historical-f1e59/README.md)
for exact source boundaries and retained rejected evidence.

## Round 9

| Area | Ledger entries | Counted | Fixed | Notes |
|---|---|---|---|---|
| Mach-O output kinds / platforms (MACHOKINDS) | 11 | 11 | 1 | -02 `-static` with a dylib becomes a dynamic executable |
| PE ARM64 (PEARM64) | 13 | 4 | 3 | ARM64 core matched LLD; 9 entries are layout/bytes/wording only (-03,-04,-05,-07,-08,-09,-10,-11,-12) and not counted |
| x86-64 (X86_64) | 6 | 5 | 0 | -02 duplicates A34-FIXREGRESS6-01; -06 internal-invariant failure on GOT loads of expression symbols |
| Regressions since round 8 (FIXREGRESS6) | 5 | 5 | 1 | new GNU-mode dynamic-symbol warnings break `-shared --fatal-warnings` |
| Option combinations (OPTCOMBO) | 4 | 4 | 0 | 914-row pairwise matrix with run-time oracle: no run-time divergence |
| Newer wasm features (WASMFEAT) | 2 | 2 | 1 | wasm backend again essentially clean |
| **Total** | **41** | **31** | **6** | |

Running total: **650 distinct bugs** across nine rounds.

## Round 10 — strict correctness criteria

Only bugs with real consequences were filed: (A) the program runs wrong or
crashes, (B) the linker crashes or hangs, (C) a real consumer (loader,
debugger, unwinder) fails on the output, (D) a valid link is refused.

| ID | Cat | What goes wrong |
|---|---|---|
| A34-LOADERSEM-01 | A | IFUNC's IRELATIVE dropped when the output has no PLT entries (e.g. `gcc -fno-plt`): wrong values / segfault on x86-64 and AArch64; regression from 3e375755f9. A34-CCFLAGS-01 is a second repro of the same root cause. |
| A34-SYMRUN-04 | A | GNU-mode x86-64 gnu2 TLSDESC local-dynamic relaxes to the wrong offset: reads the wrong thread-local; regression from 3e375755f9 |
| A34-SYMRUN-01 | A | GNU-mode PIE/static-PIE GOT slot of a `--defsym` absolute gets RELATIVE on LoongArch, ppc32/ppc64, AArch64 with RELR: reads base + value |
| A34-FIXREGRESS7-02 | A | GNU-mode ARM `.word thumb_fn+1` gives `+2`: branching through it crashes (SIGBUS) |
| A34-LOADERSEM-02 | A | GNU-mode AArch64 honours `-z nodynamic-undefined-weak` (GNU ignores it): LD_PRELOAD'ed weak function never binds |
| A34-FIXREGRESS7-01 | A/C | GNU-mode x86-64 lazy TLSDESC descriptors placed inside RELRO: SIGSEGV on glibc ≤ 2.33 (shown structurally; host glibc resolves eagerly) |
| A34-SYMRUN-03 | C | GNU-mode s390x `-z nocopyreloc` text relocation written as `R_390_64` over a 4-byte immediate: SIGILL |
| A34-PERUN-01 | C | GNU-mode PE with sub-page section alignment: `.bss` breaks flat mapping, loader refuses the image (GNU ld and LLD also fail this command line) |
| A34-SYMRUN-02 | D | GNU-mode AArch64 non-PIE refuses a data word naming a library's protected function |

Clean under strict criteria: MACHOSEM (≈2,800 random Mach-O programs compared
semantically with ld64.lld), PERUN otherwise (MinGW/lld-link programs under
wine, x64 and i686), LOADERSEM otherwise (multi-DSO loader semantics),
CCFLAGS otherwise (sanitizers, coverage, XRay, CET/BTI, split DWARF ...).

Round 10 adds **9 distinct strict-criteria bugs** (8 A/C, 1 D). Running total
across all rounds: **659 distinct bugs**.

## Round 11 — strict correctness criteria

| ID | Cat | What goes wrong |
|---|---|---|
| A34-SCRIPTRUN-02 | A | ld.lld-mode static / static-PIE with `-z separate-code`: PT_TLS under-aligned, program segfaults (after the A34-TLSLAYOUT-03 repair) |
| A34-SCRIPTRUN-06 | A | ld.lld-mode INSERT after `.eh_frame`: `.tbss` keeps a stale address below a moved `.tdata`, segfault |
| A34-SCRIPTRUN-07 | A | GNU-mode INSERT: data command reading `ADDR()` of a later removed section stores a wrong value |
| A34-RELOCRUN-05 | A | GNU-mode i386 non-PIE: data pointer to a library function differs from its PC-relative address |
| A34-TLSRUN-01 | A | GNU-mode LoongArch `-shared -Bsymbolic-functions`: exported TLS bound locally, library reads its own copy (follows 2.42, not 2.44) |
| A34-FIXREGRESS8-01 | A | GNU-mode default script given with `-T`: `_end` a page past `.bss`, programs walking `.bss` segfault |
| A34-RELOCRUN-01 | B | GNU-mode static link with an undefined weak and no `.symtab` (`-s`, or large outputs) panics; regression from 3e375755f9 (fixed in 6d82d4b1cb; A34-LTORUN-01 is the same bug) |
| A34-SCRIPTRUN-01, -03, -04, -05 | D | valid script links refused (`.rela.dyn` holding `.rela.iplt`; dropped ONLY_IF symbol; RISC-V and x86-64 PIE INSERT "do not settle") |
| A34-RELOCRUN-02, -03, -04 | D | ppc64 `REL16DX_HA` and `D34` refused in GNU mode; ld.lld-mode LoongArch far GOT load refused (regression from the A34-LLDOPTS-09 repair) |
| A34-LTORUN-02 | D | GNU-mode LTO partitions: untyped reference to a TLS variable refused |

Clean under strict criteria: GCICFRUN (1,263 random programs, unsafe-fold and
GC-root cases across ELF/PE/Mach-O), LTORUN otherwise (≈1,900 random mixed
IR/native programs, cache edit sequences), TLSRUN otherwise (10 targets ×
models × outputs, ≈840 random layouts), RELOCRUN otherwise (≈9,000 random
relocation programs on 14 targets).

Round 11 adds **15 distinct strict-criteria bugs** (6 A, 1 B, 8 D). Running
total: **674 distinct bugs**.

## Round 12 — strict correctness criteria

| ID | Cat | What goes wrong |
|---|---|---|
| A34-SCRIPTRUN2-02 | A | ld.lld-mode `-z separate-code` + script: segments sharing a page get different file pages, loader maps the wrong bytes over code, SIGSEGV |
| A34-SCRIPTRUN2-01 | A | ld.lld-mode INSERTed SUBALIGN section placed past its PT_LOAD: program reads 0 / faults |
| A34-SCRIPTRUN2-03 | A | ld.lld mode reverses `.ctors` folded into `.init_array` (GNU rule): constructors/destructors run in the opposite order to LLD |
| A34-SCRIPTRUN2-04 | A | GNU-mode ppc64(le) `-z now` + INSERT BEFORE .data: `.toc`/`.plt`/inserted data inside RELRO, stores segfault |
| A34-DYNRUNARCH-04 | A | GNU-mode sparc64/LoongArch `-shared`: protected IFUNC GOT slot unrelocated, calling `&g` segfaults |
| A34-DYNRUNARCH-01, -02, -03 | A | GNU-mode ppc64le/ppc64 ELFv1/LoongArch `-Bsymbolic-functions`: exported IFUNC bound locally or symbolically against GNU's rule, the wrong definition runs |
| A34-SYMRUN2-03 | A | ld.lld-mode ppc64 ELFv1: call through a script alias enters the `.opd` descriptor, SIGSEGV |
| A34-SYMRUN2-01 | A | GNU mode: `--defsym` alias of an IFUNC gets a different address than the IFUNC (s390x, sparc64, ppc32, LoongArch, ppc64 ELFv1) |
| A34-DEFSCRIPTT-01, -02 | A | GNU mode: `__bss_start`/`_edata` misplaced around `.sbss`/`.sdata` (LoongArch, ppc32 built-in layout; any INSERT on x86-64/LoongArch): `.bss` walkers miss objects |
| A34-DYNRUNARCH-05 | B | big-endian ppc64 inputs ≥ 1 MiB: arena `shrink_last` panic from a parallel transcode race |
| A34-FARRUN-01 | B | AArch64 `-z force-bti`: veneer to a far PLT entry, overflow panic (debug) |
| A34-FARRUN-02 / A34-FIXREGRESS9-01 | B | ld.lld mode: `lld_end_section` indexes an empty table (`-s`, or a far-call static link referencing `__init_array_end`) — every `-fuse-ld=lld -static -s` program; fixed in 15b73060ea |
| A34-SYMRUN2-02, -04 | D | RV32 PIC pointer word to a linker-defined symbol refused; GNU-mode `INHIBIT_COMMON_ALLOCATION` input script refused |

Repaired since round 11 and confirmed by running: A34-LOADERSEM-01 / CCFLAGS-01,
A34-SYMRUN-04, A34-FIXREGRESS7-01, A34-RELOCRUN-01 / LTORUN-01.

Clean under strict criteria: GNU default scripts fed back with `-T` (≈2,700
configurations on 10 targets) apart from DEFSCRIPTT-01/02; far-distance
thunk/stub programs on 7 targets apart from the two panics; multi-DSO loader
semantics on 10 non-x86 targets apart from the IFUNC binding rules above.

Round 12 adds **17 distinct strict-criteria bugs** (12 A, 3 B, 2 D). Running
total: **691 distinct bugs**.

## Round 13 — strict correctness criteria

| ID | Cat | What goes wrong |
|---|---|---|
| A34-INSERTRUN-01 | A (+D) | a section INSERTed before the first built-in section lands over the ELF headers (both personalities): `dlopen` fails, PIE/non-PIE crash, static-PIE refused |
| A34-INSERTRUN-02 | A | ld.lld-mode static INSERT before `.tdata`: writable section on the RELRO page, stores segfault |
| A34-INSERTRUN-04 | A | ld.lld-mode INSERT reflow: NOBITS-only PT_LOAD file offset clashes, loader maps the wrong page over the TLS image (`__thread` reads 0) |
| A34-INSERTRUN-07 | A | GNU-mode ARM static: RELRO covers `.got` and data inserted after it, stores segfault |
| A34-IFUNCRUN-01 | A | ppc64 ELFv1 (both modes): `bl` to an address-taken IFUNC enters its `.iplt` descriptor, SIGSEGV (likely fallout of the A34-PPC64-04 repair) |
| A34-IFUNCRUN-02 | A | ld.lld-mode i386 `-shared -Bsymbolic` + `--defsym` alias: IFUNC exported as FUNC at its PIC `.iplt`, executable crashes |
| A34-IFUNCRUN-03 | A | ld.lld-mode s390x/LoongArch static(-PIE): `--defsym` alias of an IFUNC has a different address |
| A34-BERUN-01 | B | ld.lld-mode `-r` with ≥256 merge sections and identical contents under different names (GCC `-fdata-sections`): internal assertion (any target) |
| A34-RRUN-01 | C | GNU-mode RISC-V `-r --gc-sections`: locals of a collected section moved into a same-named survivor, debuggers report the wrong source line |
| A34-PREEMPTRUN-01 | C | GNU-mode LoongArch `-shared`: TLS descriptor also reached by IE not converted as GNU does, glibc < 2.40 refuses to load the library |
| A34-INSERTRUN-03, -05, -06 | D | valid INSERT anchors refused (ARM `.rela.*`, LoongArch `.iplt`; `.got.plt` with `-z norelro -z now`; ld.lld `.eh_frame_hdr` without FDEs) |

Clean under strict criteria: FIXREGRESS10 (new fix commits, A34-FIXREGRESS9-01
repair confirmed end to end); RRUN otherwise (≈2,700 random `-r` pipelines on 8
targets); BERUN otherwise (big-endian targets with large objects, debug info,
LTO, repeated links); PREEMPTRUN otherwise (≈10,000 preemption configurations
on 13 targets); IFUNCRUN otherwise (≈1,550 three-module IFUNC programs).

Round 13 adds **13 distinct strict-criteria bugs** (7 A, 1 B, 2 C, 3 D). All 13 were fixed in `3c817515d04c3bc3cbe6ef58d5ae9d281d1daada`; see the [remaining Round13 repair and performance report](remaining13-2026-11-10/README.md).
Running total: **704 distinct bugs**.

## Round 14 — strict correctness criteria

| ID | Cat | What goes wrong |
|---|---|---|
| A34-TLSRULES-02 | A | LoongArch executable, both modes: relaxed TLS descriptor to an undefined-weak TLS deletes `pcalau12i` but keeps the GOT load, SIGSEGV when a library defines it |
| A34-LLDSCRIPTRUN-01 | A | ld.lld-mode PHDRS: empty aligned `.tdata` before `.tbss` gives p_filesz > p_memsz, kernel kills the program before it starts |
| A34-LLDSCRIPTRUN-02 | A | ld.lld-mode script: a PROVIDE-only aligned section splits the read-only LOAD, program reads NULs instead of `.rodata` (or glibc refuses the library) |
| A34-INSERTRUN2-04 | A | GNU-mode sparc64 INSERT after `.got` / before `.data`: writable section inside RELRO, segfault (sparc64 half of A34-INSERTRUN-07) |
| A34-INSERTRUN2-01 | A | ld.lld-mode INSERT with header ALIGN below input alignment: start symbol before the input's padding, wrong size |
| A34-INSERTRUN2-02 | A (+D) | ld.lld-mode OVERWRITE_SECTIONS with ALIGN moves the description but not later sections: refusals, wrong values, crash |
| A34-FIXREGRESS11-02 | A | regression from 70aa8873a0: `INSERT BEFORE .bss` section now inside `[__bss_start, _end)` on 7 targets, cleared by startup |
| A34-FIXREGRESS11-01 | A | incomplete A34-LOADERSEM-02 repair: `-z nodynamic-undefined-weak` still applied on RISC-V (and others); LD_PRELOAD'ed weak never binds |
| A34-FIXREGRESS11-03 | A | incomplete A34-SYMRUN2-03 repair: ld.lld-mode IFUNC `--defsym`/script alias gets a second address on every target |
| A34-TLSRULES-01 | A | GNU-mode ARM `-shared --dynamic-list`/`-Bsymbolic-functions`: exported TLS stays preemptible, library reads the executable's copy |
| A34-IFUNCRUN2-01 | A | GNU-mode ppc32/sparc64 `-shared -Bsymbolic`: protected IFUNC has two addresses (library vs executable) |
| A34-MERGERUN-01 | C | ld.lld-mode `--emit-relocs`: records into merge-only output sections name STN_UNDEF; relocation-rebasing tools would skip them (regression from 5859016e5e) |
| A34-LLDSCRIPTRUN-03, A34-INSERTRUN2-03 | D | ARM `.ARM.exidx` of a discarded `.exit.text` refused (both modes); ld.lld-mode OVERWRITE_SECTIONS + INSERT refused |

All INSERTRUN2 tests were re-run on a binary built from current main (bee2597e37, after
3c817515d0) and still fail.

Process notes from this round:
- A34-SCRIPTRUN-05 is recorded as repaired upstream but was never fixed: the
  verifying harness had no gcc and the test returns early without it. Tests that
  skip silently when a tool is missing must not be used as repair evidence.
- A34-IFUNCRUN-01's static form passes; its ppc64 ELFv1 PIE form still crashes.
- A34-BERUN-01 in a release build (no debug assertion) silently relinks to a program
  that reads wrong strings (reasoned in MERGERUN.md).

Round 14 adds **14 distinct strict-criteria bugs** (11 A, 1 C, 2 D). Running total:
**718 distinct bugs**.

The 13 still-open Round14 findings selected from `80b8138805` are now fixed in `eb667045e93d67c5d86cb79a679f0593355e519a`; see the [repair and performance report](round14-2026-11-10/README.md). FIXREGRESS11-03 was already passing on the original 80b813 and e155 upstream baselines and is excluded from that repair count.

## Round 15 — strict correctness criteria

| ID | Cat | What goes wrong |
|---|---|---|
| A34-INSERTRUN3-04 | A | ld.lld-mode INSERT reflow drops the ELF/program headers from every PT_LOAD: `__ehdr_start` unmapped, static (5 targets) and `-T*`/`--section-start` PIEs segfault |
| A34-INSERTRUN3-07 | A | GNU-mode INSERT BEFORE `.data` with ALIGN + `.tbss`: RELRO stretched over the inserted section (RISC-V/s390x/LoongArch static, ppc64 all), stores segfault |
| A34-INSERTRUN3-01, -02 | A | GNU-mode SuperH (`.got`) and ppc64 (`.plt`, `.tocbss`) INSERTs land inside RELRO — per-back-end RELRO ends not followed |
| A34-BACKENDOPTS-01 | A | GNU-mode non-PIE ARM/s390x/SPARC64/ppc32: data word naming an undefined weak (also PLT-called) keeps a dynamic record; with a preloaded definition, data and code disagree. A34-WEAKRUN-01 is the same bug |
| A34-BACKENDOPTS-02 | A | GNU-mode ppc32 `-z dynamic-undefined-weak`: absolute code references get no dynamic record, preloaded definition never seen |
| A34-EHRUN-01 | B | GNU-mode static INSERT of an empty `.eh_frame_hdr`: "planned and emitted real program-header counts differ" |
| A34-BACKENDOPTS-03 | D | SH-4 `-mrelax` objects refused |
| A34-INSERTRUN3-03, -06, -08 | D | ppc32 `.branch_lt` anchor; ld.lld `.eh_frame_hdr` anchor with no `.eh_frame`; INSERT + `-Tbss` below the image base |

Re-verification of claimed repairs (FIXREGRESS12.md): of 712 IDs whose ledgers
claim a repair, 710 pass with every required tool present (checked under strace,
no skips). A34-SCRIPTRUN-05 was never repaired; A34-RAWFMT-06's repair has been
undone (value-only). A34-FIXREGRESS11-01 remains open on several back ends.

Clean under strict criteria: GNU-mode full `-T` scripts (≈8,000 comparisons:
firmware, kernel/U-Boot/Zephyr, self-relocating PIE, edited default scripts) —
GNUSCRIPTRUN.md; weak-symbol semantics on 11 targets apart from the bug above;
exceptions/unwinding after GC/ICF/-r/scripts/thunks/LTO/DSOs on 6 targets apart
from EHRUN-01.

Incident: at 09:48 UTC an agent's `cp` followed a scratch symlink and overwrote the
pinned reference LLD (the 1.99.0 toolchain's `rust-lld`) with bald. The toolchain
was reinstalled at 10:32 UTC with the user's permission; comparisons in that
window were redone against the intact LLD 23.1.1 or did not use LLD.

Round 15 adds **11 distinct strict-criteria bugs** (6 A, 1 B, 4 D). Running
total: **729 distinct bugs**.

## Round 16 — strict correctness criteria

Current status: all twelve findings below were repaired and verified before
`4864b8ef41`; see the [repair report](round16-repairs.md). The later summary
retained stale verification notes. Rechecks on `bb60f0066a` pass all 44 selected
audit tests without skips, including the five older RELRO cases discussed below.


| ID | Cat | What goes wrong |
|---|---|---|
| A34-RELROALL-02 | A | GNU-mode ARM lazy binding with a script `.got.plt` statement: PLT slots folded into `.got` inside RELRO, first lazy bind segfaults |
| A34-LLDINSERT-02 | A | ld.lld-mode OVERWRITE_SECTIONS + `-z noseparate-code`: PT_TLS under-aligned, static/static-PIE segfault (layout missed by the A34-SCRIPTRUN-02 repair) |
| A34-LLDINSERT-01 | A | ld.lld-mode INSERT putting code after the RW segment: `etext` wrong (and `QUAD(etext)` a third value) |
| A34-LLDINSERT-04 | A | ld.lld-mode RISC-V INSERT: script expressions read `__bss_start` as `.bss` while the symbol is `.sbss` |
| A34-DATARELRUN-01 | A | ld.lld-mode PIE `-z notext`: read-only pointer to a copy-relocated/canonical-PLT import gets no dynamic relocation, holds the link-time address (regression from 5859016e5e) |
| A34-FIXREGRESS13-01 | A | x86-64 incremental re-placing relink: an edited object reading `__data_start`/`_end` etc. sees the old link's bounds |
| A34-FIXREGRESS13-02 | A | PIE: bytes of an input section named `.eh_frame_hdr` zeroed by the header writer (both modes) |
| A34-LTOXARCH-01 | A | GNU mode + LLVMgold: clang fat LTO objects linked from machine code instead of bitcode, constructor order differs (repaired in a2ed5ef53f; genuine fat-object test verified) |
| A34-RELROALL-01 | D | GNU-mode x86 `-z norelro -z now -z noseparate-code`: INSERT at `.got.plt` refused (fixed in 032f1bae64) |
| A34-LLDINSERT-03 | D | ld.lld mode refuses INSERT fragments that anchor on each other ("cyclic") |
| A34-LTOXARCH-02 | D | GNU-mode GCC LTO: COMMON overridden by a library's initialized definition gets the wrong resolution, AArch64 PIE refused |
| A34-DATARELRUN-02 | D | GNU-mode ppc64 `-shared -z notext`: read-only PC-relative word to a preemptible symbol refused |

Per-back-end RELRO-end rules (RELROALL, ≈150,000 links on 17 back ends): built-in
layouts, `-T --verbose` scripts and LLD-mode scripts are clean; A34-INSERTRUN-07
and A34-SCRIPTRUN2-04 pass. Earlier claims that A34-INSERTRUN2-04 (sparc64),
INSERTRUN3-01 (SH), -02 (ppc64 `.tocbss`), -05 (m68k), and -07 (`.tbss`) still
failed are superseded by the fresh, tool-complete verification above.

Clean under strict criteria: Rust cross builds (RUSTCROSS: crate test suites and
std-heavy programs on 9 targets incl. musl, ≈24 variants each, linked by bald and
both references); cross-arch LTO (≈2,600 programs on 8 targets) apart from the two
bugs above; data relocations (≈1,700 pointer words per program, 13 targets) apart
from the two above; incremental relinks (≈150 ELF relinks byte-identical to cold
links) apart from FIXREGRESS13-01.

Round 16 adds **12 distinct strict-criteria bugs** (8 A, 4 D). Running total:
**741 distinct bugs**.

## Round 17 — strict correctness criteria

Repair status and tool-qualified verification are tracked in the
[round 17 repair report](round17-repairs.md). Historical finding counts below
are retained. The repair pass also covers later Audit 35 reports through
`4b63f534c6`; newer Audit 36 reports are outside that fixed cutoff.

| ID | Cat | What goes wrong |
|---|---|---|
| A34-FIXREGRESS14-01 | A | COFF LTO: equal weak defaults plus a native inline copy keep the earliest module's hook (LLD keeps the last) |
| A34-LLDINSERT2-01 | A | ld.lld mode: an OVERWRITE_SECTIONS-only script disables the init/fini priority sort |
| A34-LLDINSERT2-02 | A | ld.lld mode: INSERT with ALIGN + `-z noseparate-code` + `--no-rosegment` leaves the code page non-executable, SIGSEGV |
| A34-TEXTRELRUN-01 | A | ld.lld-mode i386 `-shared -z notext`: `@indntpoff` to own TLS gets no R_386_RELATIVE, segfault |
| A34-GCCLTORES-01 | A | GCC LTO: probed IR archive member overrides a loaded IR weak definition (fixed in `bald-lto-resolution`) |
| A34-GCCLTORES-02 | A | GCC LTO: `--as-needed` library kept for a later or hidden COMMON, which then reads the library's value |
| A34-GCCLTORES-03 | A | GCC LTO: hidden IR COMMON not upgraded by an archive definition when an earlier library defines the name |
| A34-GCCLTORES-04 | A | GCC LTO: COMMON-upgrade member's references bind before a later library's definitions |
| A34-GCCLTORES-06 | A | GCC LTO: IR strong + native weak reference keeps an `--as-needed` library holding only COMMON storage |
| A34-INCRRUN-01 | A | Re-placing relink, `-no-pie`: newly defined name referenced weakly by unchanged code stays bound to 0 |
| A34-INCRRUN-02 | A | Re-placing relink: dropped exported IFUNC keeps its IRELATIVE pointing at `int3`, SIGTRAP in ld.so |
| A34-INCRRUN-03 | A | Re-placing relink: unchanged reader of `__etext` sees moved code outside text |
| A34-INCRRUN-04 | A | Re-placing relink: a function moved between objects by an earlier patch is overwritten with `int3` by a later one |
| A34-INCRRUN-05 | A | Re-placing relink: new definition of a library-defined name is not exported, no interposition |
| A34-INCRRUN-06 | A | Re-placing relink: dropping a hidden reference to a library-defined name does not export it |
| A34-TEXTRELRUN-02 | C | GNU-mode ppc64/ppc32/sparc64: nameless STB_GLOBAL hidden dynsym; GNU ld reports "corrupt symbol table" linking against the library |
| A34-GCCLTORES-05 | D | GCC LTO: IR COMMON handed to a library definition despite a hidden copy, link refused |

Clean under strict criteria: random PE programs under wine (PERUN2: ≈4,000 MinGW
GNU/ld.lld-mode and lld-link programs, EXE + DLLs, TLS, delay-load, auto-import,
C++ EH, SEH, ICF, LTO); incremental relinks on Mach-O, PE, Wasm and ELF in-place
patches. Not counted: GNU ld 2.44's `--as-needed` rescan rule that differs from
2.42 (bald matches 2.42).

Round 17 adds **17 distinct strict-criteria bugs** (15 A, 1 C, 1 D). Running total:
**758 distinct bugs**.

The 18 findings selected at `6ad4a6bbe8` now have repaired and verified source at `cbddef8161ed09687366cd9481ec0475ad531bf4`; see the [repair and verification report](open18-2026-11-10/README.md). The closeout covers the 16 selected A34 rows in INCRRUN, GCCLTORES-02..06, FIXREGRESS14, LLDINSERT2-02, TEXTRELRUN and SCRIPTRUN-05, plus the two tests `audit35_a64::aarch64_got_load_of_label_in_far_empty_section_keeps_its_slot` and `audit35_a64::gnu_section_start_of_empty_orphan_keeps_its_symbol_address`. No new IDs are invented for those two test-only reports. GCCLTORES-01 and LLDINSERT2-01 were already repaired and remain excluded. Repairs combine this batch and upstream commits `e33b07e978`, `fab3c07a29` and `e84864302d`. Finding-time totals above remain cumulative historical counts; this closeout does not claim that later audit additions are fixed.

## Round 18 — strict correctness criteria

| ID | Cat | What goes wrong |
|---|---|---|
| A34-FIXREGRESS15-01 | A | GNU mode: a later `PROVIDE(x = 2)` overrides an earlier definition of `x` (regression from 6649d61f6f) |
| A34-RELOCATABLERUN-02 | A | GNU-mode `-r --unique` merges every input's `.ctors`/`.init_array`/`.dtors`/`.fini_array`; final link runs constructors out of input order |
| A34-CROSSRAND-01 | A | ppc64le Power10: far `_savegpr0_N`/`_restgpr0_N` calls go through an r2-relative long-branch thunk with no TOC pointer, SIGILL/SIGSEGV |
| A34-LLDLTORES-01 | A | ld.lld `--exclude-libs`: COMMON owner ignores an earlier shared definition's size, symbol exported/hidden the wrong way |
| A34-LLDLTORES-03 | A | ld.lld LTO: member extracted after LTO loses its weak definition of an internalized IR name; reads 0/garbage, static segfaults |
| A34-LLDLTORES-04 | A | ld.lld LTO: `__real_` reference in an unused bitcode `--wrap` wrapper keeps an `--as-needed` library (its constructor runs) |
| A34-LLDLTORES-05 | A | ld.lld `--exclude-libs` with mixed bitcode/native COMMONs: symbol hidden though LLD's owner is outside the excluded archive |
| A34-RELOCATABLERUN-01 | C | GNU-mode ARM `-r --unique`: one `.ARM.exidx` per input linked to one `.text`; LLD's final link loses EH entries, `std::terminate` |
| A34-WASMRAND-01 | D | wasm `-g --no-gc-sections` C++: DWARF relocation to a discarded COMDAT copy's local refused |
| A34-LLDLTORES-02 | D | ld.lld: weak hidden + strong reference past a shared definition refused instead of extracting the archive member |

Clean under strict criteria: incremental re-placing patches (INCRRUN2: ≈2,400 relinks covering new imports, export changes, shared-library TLS, constructors, debug info; one crash found was already fixed on main by 6922840b01); ≈2,900 `-r` pipelines on 7 targets apart from the two above; ≈700 random multi-module cross-arch programs (LoongArch64, s390x, ppc64le, RISC-V, ARM, AArch64) apart from CROSSRAND-01; ≈5,000 random wasm programs apart from WASMRAND-01; ≈30,000 clang LTO programs apart from the LLDLTORES bugs. MIPS untested: bald rejects MIPS objects.

Round 18 adds **10 distinct strict-criteria bugs** (7 A, 1 C, 2 D). Running total:
**768 distinct bugs**.


The **46 confirmed open findings** selected at `8d2190f804` are repaired and verified at production source `038c3387f4`. See the [repair and verification report](open46-2026-11-11/README.md). This covers nine original A34 findings, 21 Audit36 and 16 Audit37 test-only findings. Both COMMON variants split upstream into current A34-LLDLTORES-01/05 are covered under the original selection, and the two duplicate reports add no repair credit. All 49 required witness methods and 25 preservation methods pass in debug and optimized profiles. All 45 performance controls pass the strict 1% parent-instruction budget with byte-identical outputs; the largest paired-median increase is 0.205%. Later audit additions, including Audit38, are outside this closeout. Historical discovery totals above remain unchanged.

The [pushed-main closeout](open46-2026-11-11/integration-96ad-2026-11-11/README.md) requalifies those same 46 repairs after upstream integration at `06c97906ed`: both 74-method profiles and all 45 performance controls pass against the unchanged `7aa9e89c49` baseline. The largest paired-median parent-instruction increase is 0.658408%, below the strict 1% limit, with identical output images. Later Audit38/39 findings remain outside this selection.
