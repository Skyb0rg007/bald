#!/bin/sh
# Release build with the committed PGO profile (see BENCHMARKS.md round 52:
# -13% instructions on small static links, -1.6% on the mold self-link,
# wall-clock minimums improved on every workload at 1 and 4 threads).
# The profile degrades gracefully as code evolves (rustc uses what still
# matches and warns about the rest); regenerate with pgo-train.sh.
set -e
cd "$(dirname "$0")/.."
RUSTFLAGS="-Cprofile-use=$PWD/pgo/bald.profdata" cargo build --release "$@"
# Stamp the PGO build so measurement tooling can detect when a plain
# rebuild (e.g. cargo test --release) has clobbered the binary since.
touch target/release/bald.pgo-stamp
