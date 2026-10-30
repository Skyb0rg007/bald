# F1471–F1478 validation

The production ThinLTO build passes the nine regressions in
`scripts/test-correctness-f1471-f1478.py`. The ELF boundary test asserts two
re-placement routes and the PE boundary test asserts two patch routes.
The existing RELRO packing suite, three round-seven LMA regressions, and
224 OVERLAY reference pairs also pass. The OVERLAY suite reports two known
reference-runtime failures outside its owned contract.

The matched performance controls use Rust 1.99.0's `ci-test` profile (release
optimization, no Rust LTO, 16 codegen units), one linker thread, cache disabled,
and CPU 0. Both arms use the same linker basename and produce identical output
bytes. The baseline is the parent of the layout/wasm repair commit, so the
already committed F1471–F1473 repairs are common to both arms. The candidate
was built from the working tree containing the layout/wasm fixes.

| Control | Baseline instructions | Candidate instructions | Change |
| --- | ---: | ---: | ---: |
| default | 4,015,378 | 4,013,405 | -0.049% |
| script | 5,052,467 | 5,051,322 | -0.023% |
| gc | 3,134,891 | 3,133,413 | -0.047% |
| wasm-native-archive-32 | 2,836,720 | 2,835,526 | -0.042% |

ELF inputs contain 1,024 separate text sections, initialized data and BSS.
Controls cover default layout, explicit script layout and GC. The wasm control
extracts a 32-member native archive through a chain of function references.
Each arm has one Callgrind sample and 15 wall-clock samples. These millisecond
wall times are informational; no wall-time speedup is claimed. Full numerical
results are in `summary.json`.

These controls cover ordinary ELF and native wasm linking; they do not measure
PE LTO or ELF incremental patch latency. Source changes keep wrapped-symbol
processing conditional on actual wrapping and use hashed symbol ownership
lookups instead of scanning changed objects for every image symbol.
