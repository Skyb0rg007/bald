# Correctness F1604–F1607 validation

Validated fixes in `ceecd25c21` and `e521e453ee`, integrated on main at
`24aa248ab9`. All four backlog entries are complete.

- F1604 carries the unresolved action into DSO selection and demotes waived
  definitions from dropped providers before relocation classification. Warnings
  are emitted before demotion; ignored references resolve as ordinary undefineds.
- F1605 excludes TLS NOBITS from INSERT RELRO planning.
- F1606 lets default GNU executable weak versioned references resolve to zero.
  LLD, GNU shared output, and explicit dynamic-undefined-weak retain their errors.
- F1607 applies the existing wrap mapping to object and archive-summary demand,
  including rescans. Renamed hashes retain the compact metadata/Bloom-filter path.
  Normal links retain the existing weak-settlement fast exits and allocations.

## Correctness

Passed 19 integration tests across `elf_backlog_1604`, `elf_cold_weak_selection`,
`elf_cold_weak_tls`, `elf_version_followups`, and `elf_wild_leads`, plus both
`bald-layout-builtin-segments` INSERT RELRO tests. All six new integration tests
also passed against the final optimized binary on merged main. The comparison
binary without the fixes failed all six new tests.

Formatting, crate-size, path-attribute, wildcard-import, and diff checks passed.
No CI workflows were dispatched.

## Targeted performance comparison

Both binaries used `cargo build -p bald --release`, the same toolchain and merged
source, with the four fixes reverted only for the baseline. No compilation ran
during timing. Each case used `--no-fork`, `BALD_CACHE=0`, fresh output, three
warm-up pairs and eleven alternating measured pairs at one and four threads.
Every case produced identical bytes between binaries and passed runtime checks.

Median change (positive means slower):

| Workload | One thread | Four threads |
| --- | ---: | ---: |
| archive-01-percent | +0.87% | -4.27% |
| archive-100-percent | +10.15% | -4.67% |
| shared-library-400 | -7.01% | +1.92% |
| as-needed-50000 | -3.41% | -1.48% |
| as-needed-50000-wrap | +0.11% | -0.16% |

The initial single-threaded archive-100-percent result was noisy. A focused
repeat pinned to CPU 0 used ten warm-up pairs and 100 measured alternating pairs:
baseline median 7.708 ms, fixed median 7.800 ms (+1.19%). The paired-median change
was +1.12%, with a paired bootstrap 95% interval of -2.53% to +3.56% (3,000
resamples, seed 1604). The initial +10.15% slowdown did not repeat. These targeted
measurements show no clear performance regression; they are not a full scorecard.

The 50,000-symbol fixture uses an object defining filler symbols and referencing
an as-needed library whose dependency comes from an archive, with and without
`--wrap=unused`. Existing prepared archive-density and shared-library-400 inputs
come from `/workspace/reference/bench` and `/workspace/bench-cloud/run.py`.

Raw commands, samples, output hashes, comparison scripts and build logs remain
outside Git in `/workspace/scratch/f1604-perf/` (`results.json`,
`repeat-results.json`, `compare.py`, `repeat.py`, `fixes.patch`).

Binary SHA-256:

- base: `d1289e2c189f6421b5fbaae63c4a37227a9c71e1a65e6ae621738b89164cf174`
- fixed: `da6d85b4d40f773c000f13fc88fa656715b2de9b72b729c242b6a3f7309b4ed4`
