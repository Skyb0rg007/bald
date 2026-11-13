> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../docs/audit34/ARTIFACTS.md).

# Ninety-nine selected failing regressions

All 99 selected methods failed at `0d6ae9922b` and now pass at `24d4b4bc63`, with zero skips, process errors or timeouts. The previous 100 repaired regressions also pass. Ten agents worked on the repairs, in staggered groups within the concurrency limit. Source changes have been pushed to main.

The repairs cover ELF scripts and program headers, symbol and DSO resolution, TLS and architecture relocations, library search, PE resources and incremental imports, and large-input scaling. Scoped all-target Clippy passes with warnings denied for 134 affected packages. Formatting and repository guards pass, including the 1,000-line limit across all 1,157 first-party crates.

The count is **96 production failures repaired and three fixture repairs**. GNU ld 2.44 and LLD 23 independently reject the old i686 runtime-relocator name. Correcting that input makes three cases pass the unchanged baseline; five additional PE cases still need the production repairs. All eight retain their original assertions. One PHDR expectation also needed to include the live orphan `.b`, matching GNU ld 2.44; the corrected test still fails the baseline and passes the repaired linker.

Verification uses 83 identical frozen CLI cases, seven rebuilt library cases with identical test-source hashes, eight corrected PE fixture cases, and the reference-corrected PHDR case. The debug-only panic regression runs against the debug build. No test was disabled or had its performance threshold relaxed. The five scaling cases run after the other tests drain.

Evidence:

- [Original selection](selection.json) and [99 original failures](baseline.json).
- [Final 99 passes](final-candidate.json) and [previous 100 passes](original100-final.json), with binary and harness hashes and complete output.
- [Checks](checks.json), [progress/accounting](progress.json), and [reference fixture/oracle evidence](reference/).
- [Native TLS runtime results](tls-runtime/result.json) and [self-contained reproducer](tls-runtime/run.py): seven links across six variants, returning `51 87`, with lazy descriptor tags/relocations, RELRO protection, and identical cold/warm images.
- [Final complex alignment controls](architecture-final.json), [reproducer](architecture-controls.py), and [detailed alignment/relaxation reference checks](architecture-controls.json).

The final optimized binary SHA-256 is `25e1852ff098225d0504f7e2e7114d6e7bc565a2d67d6cd5f6209e1cf35e2469`; the debug binary is `1bd8dd53a76b5aef7e6cb7302f9a42428288fee4af35fbb96b20aa17745a0a80`. The immutable pre-fix optimized control is `698bf2d961c5844dfd5b90f71778d2d552738b4067402aeb7637f6c7fb468189`.

[Final instruction performance controls](performance.json) pass the unchanged 1% budget across three alternating pairs per case. Ordinary outputs are byte-identical. Both binaries complete every native and instrumented sparse patch and verify payload `42`.

| Control | Median instruction change |
| --- | ---: |
| ELF | +0.927% |
| PE | +0.077% |
| Mach-O | +0.021% |
| Sparse Mach-O relink | +0.041% |

Measurements use Valgrind 3.24.0 Callgrind `Ir`, one linker thread, cold-link environments for ordinary links, and a quiet host with the declared 10% free-disk reserve. These are instruction controls; no shipping wall-time qualification is claimed.
