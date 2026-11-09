# Performance and build identity

This task made **no implementation changes**. The implementation and dependency inputs still match frozen main `49bcaa44e1`. All 105 selected regressions pass in optimized mode: 94 exact library methods plus 11 main-crate methods; the four main suites also pass nine adjacent methods. See [functional validation](validation.md) and the [frozen inventory](../oldest100-2026-11-09.md).

The optimized executable used for regression qualification is the preserved baseline itself, SHA-256 `6ac168f475f485133af65582640e1bf1739acceb9315029c0c90547a52d61823`. Its separately copied file and Cargo build output have identical bytes. No independent candidate rebuild, A/B instruction experiment, hardware timing, or shipping-profile scorecard is claimed. The strict 1% instruction budget remains unchanged; no code delta required comparative measurement.

[build-receipt.json](build-receipt.json) records the exact source-fingerprint command, empty implementation diff, clean/ready isolated worktree, compiler and binary versions, build settings and executable hashes. The source check covers manifests, lockfile, toolchain, first-party crates, vendored code, PGO inputs and routing data. No untracked implementation files were present.

The baseline was built from clean detached `49bcaa44e1` in `/tmp/bald-audit34-baseline`, with default features, optimized `ci-test`, debug disabled, 16 codegen units, LTO disabled and two Cargo jobs. Source identity was rechecked after all 94 library methods completed. [performance.json](performance.json) records this unchanged-source and binary-identity proof.

[optimized-library-tests.json](optimized-library-tests.json) records exact Cargo targets, commands, executable hashes and the 94 passing methods. [optimized-library-logs.tar.gz](optimized-library-logs.tar.gz) contains their compact runtime logs; repetitive Cargo manifest warnings remain outside the repository. BINFMT-02 was run as its exact optimized unit method, so release-mode overflow behavior is covered. No historical results tree or unused microbenchmark harness was restored. No CI was dispatched.

This qualification describes the frozen `49bcaa44e1` implementation. Publishing these documentation-only records on a later main revision introduces no implementation changes from this task.
