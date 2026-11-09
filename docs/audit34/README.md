# Audit 34 — summary

The original inventory below and the REPORTS, SCRIPTLAYOUT, VERSIONS,
MACHODYLIB, ARMFEAT, ATTRS, ARCHDYN and GNUDEFAULT follow-ups have been repaired. Validation and performance evidence:
[saved results](../../scripts/results/audit34-fixes-2026-11-08/README.md).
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
