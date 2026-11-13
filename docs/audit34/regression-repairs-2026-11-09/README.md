> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../ARTIFACTS.md).

# Regression repairs, 2026-11-09

Repaired the 100 newest distinct confirmed findings in the audited scope and validated six older repairs. Production baseline: `0911b0fb0d63746d68602acf9744c24c1e8849c8`. Validated production source: `2e10f1ce6ebfb4bffc87ddf27db68a88265dfc55`; optimized driver SHA256: `96aef144e00181a715b99223eb62e4040c463ea0bbc9825e14ec83ff0a750344`. Validation ran locally with the `ci-test` profile. Documentation-only integration after that source is recorded separately in provenance.

Work used more than ten agents in isolated worktrees, followed by shared final verification.

## Validation

- 106 normal CLI methods passed, plus one FARRUN01 run with arithmetic checks enabled and two PE import-library tests rebuilt against the candidate: 109 witnesses that failed at baseline for 106 roots.
- 533 positive controls, six quiet SCALE controls and eight expanded MinGW wrap variants passed. The eight wrap variants witness one existing root.
- Clippy passed for 192 modified library packages with `--no-deps --lib`; the scope is the modified library targets.
- FARRUN01 requires checked arithmetic: its optimized baseline passes. The tested component source is identical to the final production source. FARRUN02 is a passing guard and is excluded from root counts.

[Validation receipts](validation.json) retain method identities and binary/source/log hashes. [Baseline witnesses](baseline-witnesses.json) retain all 109 exact failure proofs. Complete baseline failure output is included. Other raw logs, binaries, objects and benchmark profiles remain outside Git; their paths and hashes identify the original evidence.

## How the 100 were selected

[Selection](selection.json) ranks distinct confirmed production failures by first regression-test introduction timestamp, then descending ID. Skips, unavailable environments, withdrawn duplicates, invalid fixtures and stale reference expectations do not count. Test source cutoff: `5e9f7c8e2ab4af4ea376ffef8c25a9947a4398af`. Rank 100 is `LEGACY-MINGW-LTO-WRAP-EXPORT`, introduced by `5792eb5ee99baa39c88e9815f5f2d56123433d15` at 2026-11-08 17:48:33 UTC (`1794160113`).

The scope is 687 cataloged audit rows plus incoming audit34 findings, the broadened Bald CLI census and 60 non-Bald audit targets (173 methods). This is not a full-workspace library-test census. Of 630 Bald CLI source targets, 135 unexamined targets have regression-introduction upper bounds older than the cutoff: 134 have unchanged source and old last touches; `native_lto_comdat.rs` has only a later API adapter change, with no added test or changed assertion. Its test introduction is older; the exact [adapter diff](final100-native-lto-comdat-adapter.diff) is retained. All 164 catalog-mapped non-Bald methods are covered, including 11 PERES methods with separate evidence.

## Bounded performance controls

All 18 strict controls passed the 1% instruction-count budget against the frozen baseline, using three alternating paired Callgrind samples per case. The largest median ratio was 1.006780 for `gnu-weak-imports`. [Performance evidence](performance.json) records all 54 Ir pairs, output guards, binary/helper/source hashes and limits. These are bounded instruction controls; they do not establish wall-time or universal runtime performance. Cross-format and cross-architecture guards are structural where runtime execution is unavailable.

| Case | Candidate/control instructions |
| --- | ---: |
| elf | 0.913879 |
| pe | 1.000456 |
| macho | 1.000158 |
| gnu-weak-imports | 1.006780 |
| pe-long-symbols | 1.004397 |
| macho-binary-dylibs | 1.003056 |
| aarch64-pairs | 1.001333 |
| aarch64 | 0.946716 |
| riscv64 | 1.002550 |
| arm | 0.955463 |
| loongarch64 | 1.001078 |
| ppc64 | 1.001082 |
| s390x | 0.951907 |
| sparc64 | 0.949084 |
| m68k | 0.943621 |
| wasm-eager-2000-exports | 1.000394 |
| elf-gcc-fat | 1.000099 |
| coff-llvm-native | 1.000840 |

[Provenance](provenance.json) identifies the exact input receipts and packager. The verified production changes were pushed to `main` in `e48046c721131fe40b531ecabc39d8cfc0381b5e`; the intervening merge changed only an audit ledger. The cached rebuild remained byte-identical. Repository guards passed for all 1,162 first-party crates, conventional module paths, imports, file sizes, formatting and whitespace.
