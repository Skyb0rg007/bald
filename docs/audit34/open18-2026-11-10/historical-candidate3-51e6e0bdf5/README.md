> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

# Historical accepted candidate 3

This is the complete accepted verification context for `51e6e0bdf5266c6bb1234af88fa24b0937ae5246`, preserved before a later integration changed the source and required a new qualification. It is historical evidence and does not qualify a later candidate or independently advancing main.

The 18 selected findings passed both profiles, with 348 positive preservation methods per profile, 213 focused package tests, 264 extra runtime executions and 396 independent ELF checks. All 45 performance controls passed three paired runs below the strict +1% instruction budget; the largest increase was +0.502171%. The 43-control maximum was +0.071441%; the COMMON-heavy control changed by -1.640884%.

`validation-summary.json` and the result JSON files are readable copies of the accepted C3 records. `accepted-report.md` preserves the exact C3 report bytes; its relative links assume the original report-root layout. `snapshot-complete.json` binds this preservation operation and all required file hashes.

`context/` contains deterministic, decompression-verified shards of 523 context files, including all 35 frozen helpers, 14 frozen metadata records, all 404 declared small measurement fixtures, build receipts, scope, functional gates, results, SDK/package/signature manifests, source/provenance and archive indices. The logical manifest maps every member to its original absolute path and pins its exact byte count and SHA. Restore those paths into a separate reconstruction of the C3 context before running historical tools; do not overwrite a newer active report.

The already verified C3 raw evidence is shared without duplicating about 34 MB. `shared-raw-shards.json` pins the 39 immutable original-report-root shard paths, sizes and hashes for the accepted 43, supplemental 44/45 and functional/history archives. Those shared shards must not be overwritten or deleted during later publication. Every shard hash was checked again while preserving this context. CLI executables and SDK trees are not copied.
