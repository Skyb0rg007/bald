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

| Area | Ledger entries | Counted | Fixed | Notes |
|---|---|---|---|---|
| Unusual COFF inputs (COFFIN) | 20 | 19 | 1 | A34-COFFIN-17 panics; A34-COFFIN-20 (ARM64 thunk overestimate) is documented and not counted; 18/19 checked only against MinGW binutils 2.41.90 |
| Script commands (SCRIPT3) | 17 | 15 | 0 | 03/15 may share a root; 01 follows bald's documented LLD ordering and is not counted |
| Special ELF input kinds (ELFIN) | 11 | 11 | 0 | A34-ELFIN-15: wrong value at run time (i386 PIE absolute via GOT32X) |
| Unwind tables (UNWIND) | 10 | 10 | 0 | A34-UNWIND-07: ICF reuse cache shared across personalities |
| Regressions in fixes since round 4 (FIXREGRESS2) | 8 | 8 | 0 | A34-FIXREGRESS2-05 panics / corrupt RELR; -04 breaks MinGW pseudo-relocs at run time |
| ObjC/Swift metadata (OBJC) | 2 | 2 | 0 | A34-OBJC-01: classes in a second same-named section are never registered |
| **Total** | **68** | **65** | **1** | |

A34-UNWIND-10 was committed while the disk was full; it was compiled and run
afterwards and fails for the stated reason. Running total: **479 distinct
bugs** across five rounds.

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
