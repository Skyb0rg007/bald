Historical d91 acceptance for its exact170-path source snapshot. Main had five additional runtime paths at measurement end, so this is not acceptance of that later integration. See [performance.md](performance.md) for current qualification.

See [validation.md](validation.md) for the **66 confirmed primary repairs**, baseline failure witnesses, and related collateral qualification. This report covers the performance gate for the exact integrated source.

All **28 controls passed**. The largest paired median instruction increase was **+0.877991%** (`elf-script128`), below the unchanged strict 1% limit. The added GNU partial-link control with 512 nonzero FDEs passed at **+0.866000%**. Three alternating pairs (AB, BA, AB) produced 168 instrumented links. All 24 ordinary controls require identical bytes across all six outputs and passed. The four intentional geometry changes matched GNU ld 2.44 allocated section addresses, types, sizes, flags and alignment, plus named user symbol values, on every candidate invocation. File offsets are outside that declared semantic oracle.

Baseline source: `28416f0f90c4fc0ff61e7f4faead05b26cd50cf3`. Qualified integrated source: `d91d8011bccae25cd10592e9e95cc4facb3fca35`. All 170 captured production-file digests match that Git commit, the scratch build tree, and the captured subset of main at measurement completion. The full main production path set was larger by five files; this report qualifies d91 only. Production manifest: `9c7e86eaf424a613f58c07bf2dfd28fa0f2832a7c1f953d2a9db2e56955d10b8`.

Baseline binary SHA-256: `3d61d22b93abdcfbf0d0d944d15bb9175a99cf34168321f5172cb1804e58f718`. Candidate binary SHA-256: `5562ee43a04b18363435c0db2014be7766e850a269bb9ee24e9e80b505811845`. Full compiler, profile, source and binary receipts are in [baseline-build-receipt.json](baseline-build-receipt.json), [accepted-d91-candidate-build-receipt.json](accepted-d91-candidate-build-receipt.json), and [accepted-d91-performance.json](accepted-d91-performance.json).

Both binaries use default features, optimized `ci-test`, debug0, 16 codegen units, LTO off, and incremental compilation disabled. Baseline used two compiler jobs and candidate four; that changes build scheduling only. Measured links use one thread, `--no-fork`, and disabled caches except the two explicit warm controls. An extra unmeasured stats link proves null-link reuse separately from genuine ICF proof reuse: both arms reused 513 candidate groups after output deletion, with no null-link shortcut. Two further ordinary prelinks restore the measured argv after stats collection. Tools: Valgrind 3.24.0, clang 18.1.8, GNU ld 2.44.

| Control | Paired median instruction change | Correctness |
| --- | ---: | --- |
| `elf-cfi-partial-nonzero` | +0.866000% | Identical bytes |
| `elf-symbols4000` | -0.428172% | Identical bytes |
| `geometry-ordering-fragment` | -5.487364% | GNU semantic oracle |
| `elf-relr4000` | -2.009002% | Identical bytes |
| `elf-cfi-gnu` | +0.479356% | Identical bytes |
| `elf-cfi-gc-gnu` | +0.402184% | Identical bytes |
| `elf-cfi-lld` | +0.341668% | Identical bytes |
| `pe-coff-symtab1024` | +0.456611% | Identical bytes |
| `elf-small` | +0.221367% | Identical bytes |
| `elf-common64` | +0.044303% | Identical bytes |
| `elf-common32` | +0.033463% | Identical bytes |
| `elf-null-relink` | +0.211074% | Identical bytes |
| `elf-icf-proof-reuse` | +0.182948% | Identical bytes |
| `elf-script128` | +0.877991% | Identical bytes |
| `elf-nocross4000` | +0.320854% | Identical bytes |
| `elf32-gotoff4000` | +0.239814% | Identical bytes |
| `elf-aarch64-tls1024` | +0.153664% | Identical bytes |
| `pe-functions256` | -0.155945% | Identical bytes |
| `pe-cfg256` | -0.127886% | Identical bytes |
| `pe-commons512` | +0.611875% | Identical bytes |
| `pe-arm64-short4000` | +0.235871% | Identical bytes |
| `macho-got2000` | +0.185963% | Identical bytes |
| `macho-objc-x64` | +0.436782% | Identical bytes |
| `macho-objc-arm64` | +0.497116% | Identical bytes |
| `elf-native-archive4096` | -0.326142% | Identical bytes |
| `geometry-empty-positional` | +0.156268% | GNU semantic oracle |
| `geometry-duplicate-text` | +0.112211% | GNU semantic oracle |
| `geometry-removed-address` | +0.478237% | GNU semantic oracle |

These are targeted instruction-count controls on fixed fixtures, rather than elapsed-time or full scorecard measurements. All original 27 controls, one-thread policy, three pairs, strict threshold, and correctness oracles were retained. The requested 28th neutral control covers ordinary GNU partial links with dense nonzero CFI; zero-FDE correctness is separately covered by the functional tests. No rejected workload was removed.

Historical rejected runs, the earlier accepted premerge snapshot, and B788 acceptance remain separately identified. The added partial control rejected the 50d and e1b candidates before the final optimization; both failures are retained. Only `performance.json` qualifies the final integrated source.

The counted scope remains 66 primary findings. Related cases from later incoming audit suites were checked and repaired as collateral where necessary, without increasing 66. Separate unrelated newer findings remain outside this scope; validation.md records the precise functional boundary.

Reproduce with the receipt-bound binaries, source snapshot and matching tools:

```sh
python3 measure.py /tmp/open100-baseline-bald /tmp/repairs66-candidate-d91-bald /tmp/repairs66-recheck
```

The [historical harness](accepted-d91-measure.py) asserts both binary hashes, records all fixture input hashes (including the native archive), checks the candidate source manifest before and after measurements, and retains unmeasured cache proof in the JSON report. Raw Callgrind files stay outside Git; compact counts and output hashes are retained here.
