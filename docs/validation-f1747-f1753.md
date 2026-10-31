# F1747–F1753 validation

All seven targeted correctness groups pass using the production release binary:

```sh
python3 scripts/test-linker-assignment-versions.py target/release/bald
python3 scripts/test-linker-assignment-versions.py target/release/bald --no-pie
python3 scripts/test-linker-assignment-versions.py target/release/bald --lld
python3 scripts/test-linker-assignment-versions.py target/release/bald --lld --no-pie
```

The GNU runs cover weak imported function addresses through both defsym and
PROVIDE, versioned references through assignments, hidden regular definitions,
DSO-only versioned export suppression, and exact displaced DSO type/size in
both symbol tables. LLD runs exercise its applicable export/binding rules.
GNU ld and LLVM 22 LLD also pass their respective reference probes.

The existing release suites report 12/13 layout contracts, 6/7 version-folding
tests, and 1/1 version follow-ups. Both failures reproduce with the matched
baseline without these fixes:

- `nobits_sizes_cannot_wrap_during_binning_or_address_assignment` expects
  `overflows u64`; both binaries reject the input with
  `GNU BSS end alignment overflow`.
- `absolute_defsym_overrides_default_version_export` passes its dynsym checks
  but fails the runtime `dlopen`/`dlsym` lookup in both binaries.

Crate-size, path-attribute, wildcard-import and whitespace guards pass.

## Matched performance controls

Candidate source: `0b5795bf9e`. The baseline is the same merged source with
only F1747–F1753 removed, retaining concurrent F1745–F1746 work. Applying
[baseline.patch](perf/2026-10-31/f1747-f1753/baseline.patch) to that candidate
reproduces the baseline source. Both use Rust 1.99.0 and the production release
profile (ThinLTO, one codegen unit). The baseline fails F1747's runtime probe;
the candidate passes all seven groups.

The controls use one worker, disable Bald caching, compare output bytes, and
take the median of three Callgrind instruction counts. These are instruction
controls, not wall-clock latency measurements. Raw samples and binary hashes
are in [instructions.json](perf/2026-10-31/f1747-f1753/instructions.json).

| Control | Baseline instructions | Candidate instructions | Change |
| --- | ---: | ---: | ---: |
| small-gnu | 1,893,790 | 1,887,436 | -0.336% |
| merge-gnu | 5,770,813 | 5,764,768 | -0.105% |
| merge-lld | 5,775,610 | 5,776,144 | +0.009% |
| exe-dso-wide | 2,874,137 | 2,867,799 | -0.221% |
| fresh-alias-gnu | 1,903,985 | 1,897,852 | -0.322% |
| fresh-alias-lld | 1,881,675 | 1,881,917 | +0.013% |
| script-assignment-gnu | 2,026,557 | 2,020,384 | -0.305% |

Every control passes the existing 1% instruction-count gate; the largest
increase is 0.013%. The provisional comparison against an earlier binary was
superseded because it also included unrelated upstream source differences.

Reproduce with Valgrind on PATH:

```sh
python3 scripts/bench-linker-assignment-versions.py BASELINE CANDIDATE \
  --case small-gnu,merge-gnu,merge-lld,exe-dso-wide,fresh-alias-gnu,fresh-alias-lld,script-assignment-gnu \
  --samples 3 --output instructions.json --build-profile release
```
