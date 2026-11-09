# Audit 34 — summary

The original inventory below and the REPORTS, SCRIPTLAYOUT, VERSIONS,
MACHODYLIB, ARMFEAT, ATTRS, ARCHDYN and GNUDEFAULT follow-ups have been repaired. Validation and performance evidence:
[saved results](../../scripts/results/audit34-fixes-2026-11-08/README.md).
The counts and partial-fix notes below describe the original audit snapshot.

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
