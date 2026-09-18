# Bald's wasmparser fork

Based on wasmparser 0.258.0, upstream commit
`5c6d31c78f8bd503f558441ef9c732950a141d1a`. The crates.io archive SHA-256 is
`d9a61719f93a87b16d325921e251800c4833f8fab50fa21c7de73aed50086313`.
Upstream licenses and public APIs are preserved. Both the root and cargo-fuzz
workspaces select this copy with `[patch.crates-io]`.

Production linking no longer depends on wasmparser or wasm-encoder. This fork
remains only for development-time differential oracles, independent validation
of test fixtures, and baseline benchmarks. Recursive types, subtype checks and
DSO interfaces now use Bald crates. The validation optimizations below are no
longer on the production linking path.

## Changes

- Numeric unary/binary operations, comparisons, conversions and ordinary loads
  validate their operands together, then replace them in place. The fast path
  requires concrete matching types above the current control frame's height.
  Mismatches and polymorphic operands use the original implementation, preserving
  diagnostics and partial-error state. Memory and proposal checks still run.
- Unreachable control flow truncates the operand stack without allocating a
  discarded copy when transactional validation (`try-op`) is disabled.
- Initialization tracking counts parameters and defaultable locals without
  allocating a boolean for each. The first non-defaultable local materializes
  the state, including the initialized prefix. Reuse clears both representations.
- Debug arity accounting and transaction logs preserve the original pop/push
  sequence. No unsafe code or validation bypass was added.

The published manifest omits upstream's path-only test dependencies. The
maintained `Cargo.toml` restores pinned registry versions of `wat`, `wast`, and
`wasm-encoder`; `Cargo.toml.orig` is retained unchanged as provenance. Four
empty-iterator assertions have explicit item types for current Rust/serde_json.
These changes affect tests only.

## Maintenance

Run the upstream tests and differential oracle when changing or rebasing:

```sh
cargo test --manifest-path third-party/wasmparser/Cargo.toml --locked
cargo test --manifest-path third-party/wasmparser/Cargo.toml --locked --all-features
cargo check --manifest-path third-party/wasmparser/Cargo.toml --locked --no-default-features
python3 scripts/test-wasmparser-fork.py --directory /tmp/wasmparser-oracle --modules 2000
python3 scripts/test-wasmparser-fork.py --directory /tmp/wasmparser-rollback --modules 200 --try-op
```

Oracle directories must be new. The runner verifies the upstream archive's
checksum, builds it under a separate package name, and compares acceptance,
error text and byte offsets for targeted cases, generated modules, mutations,
and truncations. `--input file.wasm` adds real modules. The debug `--try-op` run
also enables upstream's per-operator rollback-state assertions. CI runs both.
First-party Wasm tests, application execution and cross-target builds complement
this differential coverage; it is not a proof of equivalence for every input.

Performance measurements and limitations are recorded in
[`scripts/results/wasm-2026-09-18/wasmparser-fork`](../../scripts/results/wasm-2026-09-18/wasmparser-fork/README.md).
Compare against a pristine copy at the same local path with the same build
settings; registry-to-path changes alone can change generated code.
