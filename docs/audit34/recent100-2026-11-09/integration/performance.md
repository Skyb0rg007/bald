# Performance qualification for the integrated recent100 repairs

All **38 controls passed** on exact source `15e53a1287db8943203a0333402ac1974db674c8`.
The largest paired median instruction increase is **+0.984469%**
(`elf-i386-shared-ie1024`), below the unchanged strict 1% budget. Three fresh
alternating pairs (AB, BA, AB) produced **228 instrumented links**. All
**230 original input hashes** and the full control order were retained.
**32 controls produce identical bytes** across all six outputs;
6 intentional differences pass the original independent oracles.
All four GNU CFI controls retain strict byte equality.

Baseline source: `37a1fd8053c9a6f6ee604e9ec93483e5eebc88a5`. Baseline binary SHA-256:
`fe99a54f923554f4a85df2e4a36d66fa8eb08301663a296cf69816fd8966c245`. Candidate binary SHA-256:
`22dcc179757322cdb555d2b3a32dcd65840c1c0982696b1ba6a5070b59804f16`. Complete production manifest:
`12677be3ce54c5a22eebec1b7bcf22f4a8d52c0ac9d09c380f274bdb36646acb`.

All **237 changed production paths** and their digests matched qualified
Git blobs, main and the isolated build tree before and after measurement.
Four read-only negative guard checks reject omitted paths, unexpected receipt
or working-tree paths, and changed source bytes. All seven preceding diagnostic
controls passed with separate counters; no diagnostic, rejected or old f1e
counter was reused in this fresh full run.

Both binaries use Rust1.99.0, default features, optimized `ci-test`, debug0,
16 codegen units, LTO off, incremental compilation disabled and four build
jobs. Measured links use one thread, `--no-fork`, and disabled caches except
three declared warm controls. Each binary warms its own cache. Genuine ICF
proof reuse and cached unique-section relinks delete output before linking;
null reuse is checked separately. The unmeasured cross-version proof passes
baseline null reuse, candidate unforced rebuild with correct GNU metadata,
and candidate null reuse. Executable identity and namespace guards may both
reject old proofs; this does not isolate the namespace salt effect.

The original workloads, pairs, budgets and correctness oracles remain unchanged.
Declared symbol metadata, excluded visibility, TLS no-GOT and Mach-O order
oracles preserve their original limits and reference checks; the four inherited
GNU geometry controls retain their complete declared geometry checks.

| Control | Paired median instruction change | Correctness |
| --- | ---: | --- |
| `elf-cfi-partial-nonzero` | +0.391943% | Identical bytes |
| `elf-symbols4000` | -8.154849% | Identical bytes |
| `geometry-ordering-fragment` | +0.436722% | Declared GNU geometry oracle |
| `elf-relr4000` | +0.108569% | Reference attributes + unchanged other semantics |
| `elf-cfi-gnu` | -1.090633% | Identical bytes |
| `elf-cfi-gc-gnu` | -0.987223% | Identical bytes |
| `elf-cfi-lld` | -1.023359% | Identical bytes |
| `pe-coff-symtab1024` | +0.199498% | Identical bytes |
| `elf-small` | +0.397254% | Identical bytes |
| `elf-common64` | +0.496232% | Identical bytes |
| `elf-common32` | +0.720491% | Identical bytes |
| `elf-null-relink` | +0.399192% | Identical bytes |
| `elf-icf-proof-reuse` | -0.347070% | Identical bytes |
| `elf-script128` | -2.295415% | Identical bytes |
| `elf-nocross4000` | +0.394500% | Identical bytes |
| `elf32-gotoff4000` | -17.534757% | Identical bytes + declared oracle |
| `elf-aarch64-tls1024` | -1.054950% | Independent LLD TLS / no-GOT oracle |
| `pe-functions256` | +0.123080% | Identical bytes |
| `pe-cfg256` | +0.099589% | Identical bytes |
| `pe-commons512` | +0.165221% | Identical bytes |
| `pe-arm64-short4000` | +0.361397% | Identical bytes |
| `macho-got2000` | +0.113717% | Identical bytes |
| `macho-objc-x64` | +0.215709% | LLD order + unchanged normalized user data |
| `macho-objc-arm64` | -0.126991% | LLD order + unchanged normalized user data |
| `elf-native-archive4096` | -3.763267% | Identical bytes |
| `geometry-empty-positional` | +0.408348% | Identical bytes + declared oracle |
| `geometry-duplicate-text` | +0.396787% | Identical bytes + declared oracle |
| `geometry-removed-address` | +0.480087% | Identical bytes + declared oracle |
| `elf-aarch64-adrp2048` | +0.805218% | Identical bytes |
| `elf-arm32-calls2048` | +0.091515% | Identical bytes |
| `elf-riscv-jal2048` | +0.553048% | Identical bytes |
| `elf-ppc64-calls2048` | +0.155016% | Identical bytes |
| `elf-script2048` | -31.823931% | Identical bytes |
| `elf-unique2048-cached` | -42.011786% | Identical bytes |
| `elf-excluded-archive512` | +0.840121% | Reference attributes + unchanged other semantics |
| `elf-dso512-object-first` | +0.405678% | Identical bytes + declared oracle |
| `elf-dso512-library-first` | +0.942027% | Identical bytes + declared oracle |
| `elf-i386-shared-ie1024` | +0.984469% | Identical bytes + declared oracle |

The original accepted f1e snapshot and every subsequent rejection remain
archived. Actual byte regressions and instruction overages were repaired in
source. No failing control was removed or weakened. Supplemental 128-byte-name
and C++ weak/COMDAT archives also pass strict1% and exact-byte checks.

[Full counters](performance.json), [candidate receipt](candidate-build-receipt.json),
[baseline receipt](baseline-build-receipt.json), [premeasurement plan](performance-plan.json),
[raw counter/image manifest](raw-profile-manifest.json), [cache upgrade proof](cross-version-cache-proof.json),
and [guard negative checks](source-guard-negative-checks.json) retain the exact boundaries.
These are targeted instruction controls; full scorecard, shipping ThinLTO and
hardware elapsed-time parity are outside this qualification. Later production
changes require separate qualification. No CI was dispatched.
