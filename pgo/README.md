# Reproducible PGO inputs

Commit each host's `bald.<host>.profdata.gz`, `.source-key` and `.toolchain-key`
together. The gzip archive preserves every byte of the qualified LLVM profile.
The uncompressed `.profdata` is an ignored cache materialized by
`scripts/build-pgo.sh`; it is checked against the archive on every build.
Profile hashes and PGO stamps refer to the uncompressed bytes.

Training and selection install archives automatically. Selection restores the
archive as well as the keys when it rolls back. Do not edit or replace the
cache directly: the next build restores the committed archive. Use
`scripts/pgo-select.sh` to qualify new counters.

The September 20 storage migration retains the previously measured profile
and executable exactly. Its source key was revalidated after a clean rebuild
because the storage/training scripts participate in that fingerprint; no new
counters were collected. See
[the storage record](../scripts/results/symbol-ideas-2026-09-20/profile-storage.json).
