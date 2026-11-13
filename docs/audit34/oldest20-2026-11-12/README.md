> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../ARTIFACTS.md).

# Oldest 20 open audit findings — 2026-11-12

Fetched main: `0e4fb7783f1aa23ed6c04cba4d1b7b683e836047`. All 20 selected canonical regressions failed against that revision with the required tools available. Selection follows finding introduction time, then source order within each commit. The PE `.idata` finding uses the date its expected behavior was revised.

| Introduced (UTC) | Commit | Findings |
|---|---|---:|
| 11:40:39 | `8b342c4bcb` | `audit46_gnupeharness`: 3 |
| 12:29:07 | `fb0bd07f60` | `audit46_scriptharness`: 8 |
| 12:42:55 | `f8f10f842f` | `audit46_relocharness`: 2 |
| 12:47:20 | `601e3fa033` | `audit46_relocatableharness`: 1 |
| 13:42:47 | `3c2b332b5d` | `audit34_pegnu`: 1 |
| 14:37:06 | `98fd98c145` | `audit47_rerun_nonelf`: 1 |
| 16:01:01 | `53bc9670b3` | `audit47_scriptharness`: 4 |

The exact methods and canonical source hashes are in `scope.json`. The passing delay-import preservation check is excluded. The next Audit47 finding, PHDRS with an empty first section, remains outside this batch.

Baseline failures covered PE import chronology, weak defaults and output permissions; eight script layout/RELRO cases; AArch64 small-PIC IFUNC and PPC64LE TOC links; partial-link symbol order; optional native COMDAT retention; and four later script/RELRO cases. The singleton import-table regression initially fails at an undefined-symbol rejection, before its section-permission assertion.

Validation uses genuine GNU ld 2.44, pinned LLD 23.1.1, GCC 14 cross toolchains, QEMU 10, and Wine 10 as required. The process-local SDK launcher mounts usable device nodes and the cross sysroots. Logs containing prerequisite skips were discarded. The valid `.idata` baseline failure in `baseline/audit34_pegnu.log` was captured after adding i686 assembler/dlltool prerequisites.

The repairs preserve GNU archive arrival order for auto-imports and weak defaults, retain optional COMDAT definitions selected by extraction, and keep regular import tables read-only while singleton and delay-import slots remain writable. Partial ELF links retain input symbol order. AArch64 IFUNC slots remain within small-PIC GOT reach, and GNU PPC64 TOC references bind locally to definitions in the shared image.

Script repairs retain logical cursors and symbol ownership for empty statements without introducing writable allocations, initialize LLD reservations as file-backed sections, derive TLS file extents from file offsets, and preserve RELRO across alignment and safe read-only gaps. Coalescing checks reject backwards addresses, changed mappings and unmapped page gaps; page padding cannot cover unrelated writable or executable contents.

All 20 selected regressions and the delay-import preservation test pass in both the debug and optimized candidates. The unchanged canonical test sources are hashed in `scope.json`. Eight independent optional-COMDAT controls and six GNU PE chronology/mixed-delay controls pass. The helper package suite passes 84 tests.

Broader preservation testing exposed an import-retirement issue hidden behind the baseline's earlier auto-import rejection: alternate-name declarations unconditionally pinned imports. The follow-on correction retains include, export and entry roots while letting unused fallback declarations retire. Its complete lifecycle matrix passes: three test functions cover native, regular-archive and thin-archive inputs across x86-64, i686 and AArch64, including CFG/PDB variants and repeated grow/shrink cycles. Each update must retain its patch-link route. Combined with the other preservation suites, 68 test functions pass; see `preservation/`.

Concurrent upstream changes through `190233ecad` were merged as `02b1e8bd3e`; all 20 selected cases and the delay-import check pass again on the integrated debug CLI, and the upstream referrer helper tests pass. Profiling found redundant PE native-symbol scans and outlined weak-alias calls. Commit `87d0ba38d1` skips native scans when imports already satisfy optional roots and filters ordinary symbols before weak parsing in symbol selection, GC and incremental facts. All 20 cases, the independent controls and 13 targeted helper tests pass after those changes. The final optimized build uses that complete integrated source snapshot (`optimized-source-overlay.json`). All 20 selected regressions, the delay guard and independent controls pass again on it. `validation.json` records the source snapshots used for each preservation run. This report does not claim that all findings on main are fixed.


## Performance

Eight targeted controls compare the original fetched main with the complete `87d0ba38d1` repair snapshot. Both executables use the same source directory, toolchain and committed plain release profile; independent copies are frozen and hashed before measurement. Each row has one A/A repeat and three alternating paired Callgrind rounds, pinned to one CPU, one Rayon worker, `--no-fork`, warm inputs and `BALD_CACHE=0`. Compilers are excluded during sampling. This measures user-space instruction work on these controls, not the full scorecard, latency or multicore scaling.

Every output is checked. ELF executables run with exit 77; partial links retain their symbol identities and a genuine GNU final link runs with exit 77. PE images retain the expected DLL/import and run under Wine with exit 77. Output bytes must agree except for the audited LLD partial-symbol order and GNU `.idata` header repair. The latter is checked against GNU ld 2.44; both original checksums are independently verified, and normalizing that exact header plus its derived checksum makes all remaining bytes identical (`pe-header-comparison-proof.json`).

| Control | Candidate instruction change |
|---|---:|
| `elf-many` | +0.628% |
| `elf-archive` | +0.016% |
| `gnu-partial` | +0.116% |
| `lld-partial` | +0.496% |
| `gnu-insert` | +0.702% |
| `lld-insert-align` | +0.966% |
| `gnu-pe-import` | +0.616% |
| `msvc-optional-import` | -0.027% |

All eight controls meet the 1.5% limit. Maximum increase: **0.966%**; maximum A/A difference: 0.0136%. Initial measurements flagged GNU PE (+2.16%) and MSVC optional imports (+4.95%). Profiling identified unnecessary native-symbol scans and out-of-line weak parsing of ordinary symbols. The final source removes that work; the sample count and threshold stayed fixed.

`performance/results.json` contains all samples, input hashes, binary hashes and commands. `receipts.json` records the 64 raw Callgrind summaries and hashes; the compressed profiles are included. `prepare.py` regenerates the small corpus and `run.py` repeats the diagnostic with the required authentic toolchains available. The initial artifact-mutated attempt and an incomplete PE-header comparison attempt were rejected; neither contributes samples to the final results.

## Publication

The work was split across ten agents. Product commits include `6af3ffcf60`, `1ec2533ab6`, `36963c5a5b`, `40fc111f4d` and `87d0ba38d1`; concurrent upstream changes were merged without replacing them. Source-size, path-attribute, wildcard-import and whitespace checks pass. CI was not dispatched.
