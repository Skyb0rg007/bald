> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

The late merge b4c10080bc8994e2cc1dd1b536575b5b09e214b4 incorporates upstream ba0eaa9cb47ea84b49cee119b257f99c5b24b797. Its production delta from the fully qualified 28d snapshot is exactly Cargo.lock, crates/bald-elf-replace/Cargo.toml and crates/bald-elf-replace/src/tables.rs. The 49 non-lock production paths of the selected fixes remain unchanged.

A fresh optimized CLI built at the fixed producer path passes 43 original exact methods: all 31 selected findings plus the original replacement-suite preservation methods. [functional43.json](functional43.json) records the actual executable and harness identities.

The actual replacement path passes three AB/BA/AB Callgrind pairs against the qualified 28d private CLI: median parent Ir increase 0.019842846853102003%, six positive traces, identical output bytes, and all six independent 1,000-function body, runtime and GNU-reference oracles. See [incremental44.json](incremental44.json) and the [lossless raw archive](../accepted-late-main-incremental44/raw-archive.json). This is a separate affected-path check; the complete 45-control qualification remains tied to 28d.

The initial follow-up build from the root checkout was rejected. Its artifacts were removed, affected package fingerprints invalidated, untouched cached package Git trees verified, and private qualified binary hashes/inodes checked. The accepted rebuild uses only the fixed producer source prefix. [build-receipt.json](build-receipt.json) and [rejected-prefix-cache-receipt.json](rejected-prefix-cache-receipt.json) preserve that distinction. Raw build logs are retained in the [history archive](../retained-attempt-history/raw-archive.json).
