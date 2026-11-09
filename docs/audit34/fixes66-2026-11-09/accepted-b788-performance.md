Historical B788 performance acceptance. Later related collateral repairs superseded this snapshot; see [performance.md](performance.md) for the final qualification. The archived receipts and metrics below bind B788 only.

See [validation.md](validation.md) for the **66 confirmed repairs**, baseline failure witnesses, and functional qualification. This report covers the performance gate for the exact integrated source.

All **27 controls passed**. The largest paired median instruction increase was **+0.844877%** (`elf-script128`), below the unchanged strict 1% limit. Three alternating pairs (AB, BA, AB) produced 162 instrumented links. Each ordinary control requires identical bytes across all six outputs; all 23 passed. The four intentional geometry changes matched GNU ld 2.44 allocated section addresses, types, sizes, flags and alignment, plus named user symbol values, on every candidate invocation. File offsets are outside that declared semantic oracle.

Baseline source: `28416f0f90c4fc0ff61e7f4faead05b26cd50cf3`. Qualified integrated source: `b788456d48d8fc4d2c1cf984febaa1bbda21feb8`. All 161 captured production-file digests match that Git commit, the scratch build tree, and main at measurement completion. The production manifest is `b81d99d6950145c09439b21ffc353367663b8585645453b8a73a5ae8b9ad5201`.

Baseline binary SHA-256: `3d61d22b93abdcfbf0d0d944d15bb9175a99cf34168321f5172cb1804e58f718`. Candidate binary SHA-256: `461937fa474be82d2cbacedac81a42d370f38bfb13909d01603fd671be07d6a6`. Full compiler, profile, source and binary receipts are in [baseline-build-receipt.json](baseline-build-receipt.json), [accepted-b788-candidate-build-receipt.json](accepted-b788-candidate-build-receipt.json), and [accepted-b788-performance.json](accepted-b788-performance.json).

Both binaries use default features, optimized `ci-test`, debug0, 16 codegen units, LTO off, and incremental compilation disabled. Baseline used two compiler jobs and candidate four; that changes build scheduling only. Measured links use one thread, `--no-fork`, and disabled caches except the two explicit warm controls. An extra unmeasured stats link proves null-link reuse separately from genuine ICF proof reuse: both arms reused 513 candidate groups after output deletion, with no null-link shortcut. Two further ordinary prelinks restore the measured argv after stats collection.

| Control | Paired median instruction change | Correctness |
| --- | ---: | --- |
| `elf-symbols4000` | -0.434003% | Identical bytes |
| `geometry-ordering-fragment` | -5.566705% | GNU semantic oracle |
| `elf-relr4000` | -2.036557% | Identical bytes |
| `elf-cfi-gnu` | +0.452523% | Identical bytes |
| `elf-cfi-gc-gnu` | +0.390323% | Identical bytes |
| `elf-cfi-lld` | +0.314359% | Identical bytes |
| `pe-coff-symtab1024` | +0.414398% | Identical bytes |
| `elf-small` | +0.165348% | Identical bytes |
| `elf-common64` | +0.003012% | Identical bytes |
| `elf-common32` | +0.002214% | Identical bytes |
| `elf-null-relink` | +0.130690% | Identical bytes |
| `elf-icf-proof-reuse` | +0.147257% | Identical bytes |
| `elf-script128` | +0.844877% | Identical bytes |
| `elf-nocross4000` | +0.392628% | Identical bytes |
| `elf32-gotoff4000` | +0.204020% | Identical bytes |
| `elf-aarch64-tls1024` | +0.098269% | Identical bytes |
| `pe-functions256` | -0.176831% | Identical bytes |
| `pe-cfg256` | -0.147515% | Identical bytes |
| `pe-commons512` | +0.588155% | Identical bytes |
| `pe-arm64-short4000` | +0.172044% | Identical bytes |
| `macho-got2000` | +0.076729% | Identical bytes |
| `macho-objc-x64` | +0.503900% | Identical bytes |
| `macho-objc-arm64` | +0.454489% | Identical bytes |
| `elf-native-archive4096` | -0.327167% | Identical bytes |
| `geometry-empty-positional` | +0.099511% | GNU semantic oracle |
| `geometry-duplicate-text` | +0.049987% | GNU semantic oracle |
| `geometry-removed-address` | +0.409238% | GNU semantic oracle |

These are targeted instruction-count controls on frozen fixtures, rather than elapsed-time or full scorecard measurements. The fixtures, one-thread policy, three pairs, strict threshold, and correctness oracles were retained through the final integrations. No rejected workload was removed. Historical rejected runs and the earlier accepted premerge snapshot are retained with explicit source boundaries; only `accepted-b788-performance.json` qualifies this historical B788 snapshot.

Later incoming DSOIN, FIXREGRESS3, LIBSEARCH, RELAX, SCRIPTDYN and SYMVAL audit families were preserved outside the selected 66 repairs. Their new failures are not counted as repaired here; the original 36-suite functional boundary is recorded in validation.md.

For historical reproduction, place the archived harness and archived candidate receipt in an isolated directory as `measure.py` and `candidate-build-receipt.json`, alongside the baseline receipt. Restore the matching B788 source snapshot and use the receipt-bound binaries and tools:

```sh
python3 measure.py /tmp/open100-baseline-bald /tmp/repairs66-candidate-b788-bald /tmp/repairs66-recheck
```

The [historical harness](accepted-b788-measure.py) asserts both binary hashes, records all fixture input hashes (including the native archive), checks the candidate source manifest before and after measurements, and retains the unmeasured cache proof in the JSON report. Raw Callgrind files stay outside Git; compact counts and output hashes are retained here.
