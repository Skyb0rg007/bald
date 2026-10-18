# Exact duplicate review

**Follow-up:** the [failure investigation](failure-triage-2026-10-18.md) corrects
the initial failure classification below. Eleven ELF comparisons were GNU ld
2.42/2.44 policy differences, and the ELF loader failure was an executable-stack
fixture issue. One genuine PE incremental-linker regression was confirmed and
fixed; the remaining failures concerned fixtures or environment support.

Reviewed all **121 exact findings** from `3a23b7d12` using the pinned
jscpd 5.4.1 configuration. **103 findings were refactored; 18 were retained.**
The final scan reports exactly those 18 retained matches: 437 matching lines
across 1,776 scanned Rust/Python files. No scan thresholds, exclusions or
ignore annotations were changed to obtain this result.

The [per-finding audit](duplicate-code-exact-review.json) records every original
pair of locations, its stable review ID, decision, rationale and implementation
commit. Findings are pairs of matching blocks, not independent functions;
overlapping findings can be resolved by one shared implementation.

## Refactors

| Commit | Shared implementation |
| --- | --- |
| `0dac40ebe` | Incremental integration-test compilation, commands, caches, reference links and counters |
| `a65d4bfe0` | Fuzz process handling, mutations, script fixtures, benchmark launchers, soak steps and Wasm test checks |
| `c7d1eb8b2` | Section-name policy, ownership counting, validated Mach-O command iteration, ICF target hashing, cached words, radix prefixes, SHA-256 block traversal, Wasm import/element policies and LTO allocator exports |
| `c708178ca` | Cross-target test fixtures, compiler/linker helpers, metadata assertions, ordered input matrices, generated-code decoding and remaining semantic-fuzzer dispatch |

The four implementation commits remove 1,349 net lines, including the
new shared helpers and canonical fixtures. Architecture-specific relocation
algorithms, test assertions and semantic models remain separate. Compiler flags,
input ordering and per-format policies remain explicit at their call sites.

## Retained findings

| IDs | Reason |
| --- | --- |
| E001 | A small overflow-contract assertion against two private reader adapters; cross-crate conformance plumbing would add more machinery than it removes |
| E002 | An independent expected dependency-report header; importing the production header would weaken the assertion |
| E005 | Definition-site spans intentionally preserved for PGO identity, plus distinct ID APIs/bytemuck contracts |
| E012 | Constructor/accessor scaffolding for different object-qualified ID types and visibility requirements |
| E013, E015 | Architecture entry signatures and field bindings preceding different relocation algorithms |
| E014, E016, E017 | Explicit imports required by the repository's wildcard/re-export rules |
| E025–E032 | Independent legacy Wasm test oracles; sharing production parsing/type logic would weaken differential tests |
| E109 | Imports, local exception declarations and bindings to already-shared fuzz helpers |

Every remaining final-scan file pair was checked against these retained IDs.
The scanner still reports them; this audit does not suppress them.

## Validation

- Workspace Clippy with all targets/features and warnings denied passed.
- A final run of 38 affected integration suites produced **905 passing tests
  and 20 failures**, classified below. Cross-target tests use their existing
  tool-availability skips, so a passing count does not imply every target ran.
- Earlier focused validation passed 119 incremental integration tests,
  223 production integration tests, and the affected production unit tests.
  The final seven-crate unit run passed 46 tests.
- The Wasm Python suite passed 282 tests and skipped 12. Its frontend-specific
  response-file handoff case passed using the dedicated `bald-wasm` and
  `bald-wasm-lto` binaries; that run also passed the four refactored Wasm tests.
- All fuzz targets passed a locked Cargo check. Python fuzz-support and benchmark
  helper suites passed 5 and 10 tests respectively.
- Compared 64 seeded generated script cases, 1,000 mutations plus their resulting
  RNG states, and both complete shared corpus dictionaries against the original
  implementations. Their bytes/states were unchanged. Eight concatenated C
  fixture expressions were also checked byte for byte.
- Both script-semantic fuzzers and the symbol-option semantic fuzzer passed
  smoke runs. Three soak variants matched scratch output after three edits each.
- Rust formatting, crate-size, path-attribute, wildcard-import and whitespace
  checks passed. All 765 first-party crates remain within the 1,000-line limit.

### Initial failure classification (superseded by the follow-up)

The broad integration run is not fully green:

- **12 linker-script assertions** reproduce the existing baseline behavior for
  common alignment, note placement/alignment, backend boundaries and synthetic
  section sizes. Before-change reproductions are retained under
  [`baseline-script-failures`](../scripts/results/cold-link-symbol-roots-2026-10-18/baseline-script-failures/).
- **Two PE archive-selection assertions** reproduce the earlier baseline:
  `pe_archive_index_priority_is_proven_independently_of_member_order` observes
  provider 1 instead of 2; `pe_archive_reordering_reselects_providers_even_with_symbol_edits`
  observes 41 instead of 42 after a patch.
- **Three PE build-ID assertions** expect LLVM's former byte-list GUID display.
  LLVM 22 prints the same fixed GUID as
  `{12340000-0000-0000-0000-000000000000}`. The assertions still expect
  `(00 00 34 12 00 00 00 00 00 00 00 00 00 00 00 00)`.
- **One RISC-V weak-reference assertion** expects instruction bytes separated
  by spaces. LLVM 22 prints words such as `00000537`; the disassembly still
  shows the expected zero-based instructions.
- **Two cross-architecture tests** fail when GCC's `-m32` link cannot find
  `crti.o`; the host lacks the 32-bit C runtime development files.

Separately, the semantic-text fuzzer's seed-42 first case fails to load the GNU
reference DSO in this environment. Running the original harness reproduces that
failure too. None of these failures was hidden by dropping assertions, skipping
new cases or changing scanner exclusions.

Reproduce the final exact scan with:

```sh
uv run --script scripts/check-duplicates.py --mode exact
```

Near-duplicate findings are a separate review and are not covered by this audit.
