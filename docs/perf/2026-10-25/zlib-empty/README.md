# Empty final DEFLATE blocks without compressor initialization

Baseline: `9f2f25fca0a2bb29bfd0649f14496a0cde806f46`.

`bald-debug-compress::raw_deflate` now returns `[3, 0]` for an empty, final,
nonzero-level shard. These are miniz's exact final fixed-Huffman block bytes:
the final-block flag, fixed-Huffman type, end-of-block symbol 256, and zero
padding. The wrapper still supplies the same level-dependent zlib header and
Adler-32 trailer. Level zero keeps its distinct stored-block encoding. Sync
flushes and nonempty compression retain the original code.

This avoids initializing miniz's dictionary and boxed Huffman state, and uses
a two-byte raw buffer instead of reserving 64 bytes. It adds no dependency,
unsafe code, runtime feature requirement or format change. The compression
cache's minimum-size check routes empty inputs through this public path too.

## Primary results

`release.json` contains 16 balanced A/B rounds of the existing 24-case stream
matrix, CPU 0, Rust 1.99 release profile, with identical `argv[0]` (`streams`).
Every fixture checks exact output length/fingerprint and successful inflation;
input generation, inflation and fingerprinting are outside the timer. Binaries
were built and frozen sequentially, from the original and modified sources.

Empty level-six zlib time falls from about 12.8 microseconds to 27 nanoseconds:
paired after/before ratio 0.0022 (95% 0.0020–0.0023), roughly 450x faster.
This is removal of wasted work on empty inputs, not a nonempty compression or
end-to-end linker speedup claim.

Callgrind and Massif 3.24, `streams zlib6-0-words 100`, confirm the removed work:

| Whole-process diagnostic | Before | After |
|---|---:|---:|
| Instructions | 28,916,995 | 457,643 |
| Peak live heap bytes | 266,934 | 23,781 |

Those are about 98.4% fewer instructions and 91.1% less peak heap. Profiles
include runtime setup, fixture validation and 100 timed calls; they are not
per-call resource counts. Logs, output identities, compressed raw profiles
and `resources.json` are retained.

## Code-layout controls

Ordinary release measurements also showed +29%/+13% time in unchanged 4 KiB
and 64 KiB stored-level controls. Equalizing argv[0] did not fix them. The
benchmark main function and `raw_deflate_into` have identical normalized
instructions before/after, but their text addresses move. `layout.py` and
`release-layout.json` record this comparison. The 4 KiB stored whole-process
Callgrind counts are almost identical (2,204,731 versus 2,202,911 instructions).

A diagnostic rebuild with `RUSTFLAGS='-C llvm-args=-align-all-functions=6'`
places the main function at the same address in both binaries. Twelve paired
rounds (`aligned.json`) remove those large control shifts: 4 KiB stored ratio
1.008 (95% 0.950–1.070), 64 KiB stored 0.982 (0.937–1.030). Empty zlib still
improves about 400x: ratio 0.0025 (0.0021–0.0030). Most nonempty compression
controls are near neutral; individual small shifts remain in both directions.
`aligned-layout.json` records the diagnostic instruction comparison. Alignment
flags are diagnostic only; no production build flags are changed.

## Reproduction and validation

Build/freeze each revision's executable in its own directory:

```
cargo bench --locked -p bald-debug-compress --bench streams --no-run
python3 scripts/bench-components.py --suite debug-compress --before DIR --after DIR --rounds 16 --cpu 0 --argv0 streams --output FILE
python3 docs/perf/2026-10-25/zlib-empty/layout.py BEFORE/streams AFTER/streams
valgrind --tool=callgrind --callgrind-out-file=FILE DIR/streams zlib6-0-words 100
valgrind --tool=massif --time-unit=B --massif-out-file=FILE DIR/streams zlib6-0-words 100
```

For alignment diagnosis, rebuild both revisions in a separate target directory
with the RUSTFLAGS above and run the matrix with 12 rounds. The JSON evidence
records executable hashes, compiler, affinity, every sample and output identity.

New tests compare all 256 u8 compression levels against the frozen miniz-based
reference with one and four workers, check successful inflation, and bound
retained capacity. Existing reference tests cover levels 0/1/6/9, random and
compressible data, stored-block and 1 MiB shard boundaries, and both worker
counts. Debug-compression, decompression and relocatable-compression tests,
all-target clippy, formatting and repository structural guards pass.

A broader single-shard direct-output experiment was left out because it did
not show a reliable gain. The accepted production change is six lines in the
raw-stream helper plus differential tests.
