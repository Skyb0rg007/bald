See [validation.md](validation.md) for the **66 confirmed primary repairs**, baseline failure witnesses, and related collateral qualification. This performance report qualifies the exact integrated **c172** source; later unrelated upstream changes are outside this qualification.

All **28 controls passed**. The largest paired median instruction increase was **+0.877823%** (`elf-script128`), below the unchanged strict 1% limit. The added GNU partial-link control with 512 nonzero FDEs passed at **+0.870482%**. Three alternating pairs (AB, BA, AB) produced 168 instrumented links. All 24 ordinary controls require identical bytes across all six outputs and passed. Four intentional geometry changes matched GNU ld 2.44 allocated section addresses, types, sizes, flags and alignment, plus named user symbol values, on every candidate invocation. File offsets are outside that declared semantic oracle.

Baseline source: `28416f0f90c4fc0ff61e7f4faead05b26cd50cf3`. Qualified integrated source: `c172c4a513d8f4347b90e0aea4ffab883aa10b2a`. Production manifest: `d9fe911ec4142b4c71a92b7ef7d1d438f891fd03acf6ecf2687309477d4b6259`. The harness verifies the **complete 175-path changed production set** against the qualified Git diff, main, and the scratch build tree before and after measurements, including untracked production paths. Every captured file digest also matches qualified Git/main/scratch. Negative checks confirm that an omitted receipt path and an unexpected new main path are rejected.

Baseline binary SHA-256: `3d61d22b93abdcfbf0d0d944d15bb9175a99cf34168321f5172cb1804e58f718`. Candidate binary SHA-256: `dd3c75c329df65145acaf41acc60a341c00ad4dea6b5dea45ceffd37d5aa00ea`. Full compiler, profile, source and binary receipts: [baseline-build-receipt.json](baseline-build-receipt.json), [candidate-build-receipt.json](candidate-build-receipt.json), [performance.json](performance.json).

Both binaries use default features, optimized `ci-test`, debug0, 16 codegen units, LTO off, and incremental compilation disabled. Baseline used two compiler jobs and candidate four; that changes build scheduling only. Measured links use one thread, `--no-fork`, and disabled caches except the two explicit warm controls. Unmeasured stats prove null-link reuse separately from genuine ICF proof reuse: both arms reused 513 candidate groups after output deletion, without a null-link shortcut. Two further ordinary prelinks restore measured argv after stats. Tools: Valgrind 3.24.0, clang 18.1.8, GNU ld 2.44.

| Control | Paired median instruction change | Correctness |
| --- | ---: | --- |
| `elf-cfi-partial-nonzero` | +0.870482% | Identical bytes |
| `elf-symbols4000` | -0.410820% | Identical bytes |
| `geometry-ordering-fragment` | -5.489014% | GNU semantic oracle |
| `elf-relr4000` | -2.000082% | Identical bytes |
| `elf-cfi-gnu` | +0.491871% | Identical bytes |
| `elf-cfi-gc-gnu` | +0.416425% | Identical bytes |
| `elf-cfi-lld` | +0.351456% | Identical bytes |
| `pe-coff-symtab1024` | +0.464015% | Identical bytes |
| `elf-small` | +0.241949% | Identical bytes |
| `elf-common64` | +0.052757% | Identical bytes |
| `elf-common32` | +0.052933% | Identical bytes |
| `elf-null-relink` | +0.211948% | Identical bytes |
| `elf-icf-proof-reuse` | +0.176671% | Identical bytes |
| `elf-script128` | +0.877823% | Identical bytes |
| `elf-nocross4000` | +0.324693% | Identical bytes |
| `elf32-gotoff4000` | +0.248421% | Identical bytes |
| `elf-aarch64-tls1024` | +0.153809% | Identical bytes |
| `pe-functions256` | -0.156931% | Identical bytes |
| `pe-cfg256` | -0.135524% | Identical bytes |
| `pe-commons512` | +0.612208% | Identical bytes |
| `pe-arm64-short4000` | +0.249333% | Identical bytes |
| `macho-got2000` | +0.119882% | Identical bytes |
| `macho-objc-x64` | +0.569900% | Identical bytes |
| `macho-objc-arm64` | +0.584008% | Identical bytes |
| `elf-native-archive4096` | -0.239271% | Identical bytes |
| `geometry-empty-positional` | +0.177208% | GNU semantic oracle |
| `geometry-duplicate-text` | +0.142329% | GNU semantic oracle |
| `geometry-removed-address` | +0.488066% | GNU semantic oracle |

These are targeted instruction-count controls, rather than elapsed-time or full scorecard measurements. All original 27 fixtures, one-thread policy, three pairs, strict threshold, and correctness oracles were retained. The requested 28th control covers ordinary GNU partial links with dense nonzero CFI; zero-FDE correctness is separately tested. No rejected workload was removed.

Historical rejected runs and prior acceptances remain separate. The earlier d91 result still qualifies its exact 170-path snapshot, but main already had five additional production paths; its former full-main equality labels are corrected. The final c172 qualification includes all five additions and enforces complete path-set equality. The 50d and e1b partial-control rejections are also retained.

The count remains 66 primary findings. Related cases from later suites were repaired and checked as collateral without increasing 66; separate unrelated newer findings remain outside scope. See validation.md for the exact functional boundary.

Reproduce with receipt-bound binaries, the matching source snapshot, and tools:

```sh
python3 measure.py /tmp/open100-baseline-bald /tmp/repairs66-candidate-c172-bald /tmp/repairs66-recheck
```

The [harness](measure.py) asserts both binary hashes, records all fixture input hashes (including the native archive), checks complete source sets and hashes before and after measurements, and retains unmeasured cache proof in JSON. Raw Callgrind files stay outside Git; compact instruction counts and output hashes are retained here.
