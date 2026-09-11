# Coverage-guided parser corpora

These directories are seed corpora for the `cargo fuzz` targets in
`../fuzz_targets`. The data files are intentionally content-addressed:
libFuzzer/corpus minimization names inputs by their digest, so the filenames
are opaque and must not be given descriptive aliases.

| Corpus | Target | Boundary exercised |
| --- | --- | --- |
| `parse_object/` | `parse_object` | Full ELF object decoding |
| `scan_member/` | `scan_member` | Lazy archive-member scanning |
| `parse_archive/` | `parse_archive` | GNU and thin archive envelopes |
| `shared_object/` | `shared_object` | ELF dynamic-object decoding |
| `cache_decoders/` | `cache_decoders` | Persistent cache record decoders |
| `pe_text_input/` | `pe_text_input` | PE module-definition and export-directive parsing |
| `version_script/` | `version_script` | GNU version scripts, dynamic lists, and symbol classification |
| `pdb_codeview/` | `pdb_codeview` | PDB/MSF and embedded CodeView record decoders |
| `coff_structured/` | `coff_structured` | Valid COFF objects plus structure-aware mutations |
| `wasm_input/` | `wasm_input` | Wasm object, archive-member, and shared-module parsers via raw and structure-aware mutations |

`wasm_input` also synthesizes native, recursive-GC and passive data/element GC relocatable seeds inside
the harness so new campaigns immediately reach linking metadata, type-group
validation, runtime segment-index checks, and relocation handling. A continuation
seed also covers experimental stack-switching types and instruction relocations.

The remaining fuzz targets start effectively from generated/default inputs and
do not yet have committed seed directories. To run or minimize a corpus:

```sh
cargo +nightly fuzz run parse_object fuzz/corpus/parse_object
cargo +nightly fuzz cmin parse_object
```

Commit a new input only when it adds coverage, preserves a regression, or
survives `cmin`. Do not edit or rename corpus files by hand. Ordinary workspace
tests do not build this separate cargo-fuzz package; `scripts/test-all.sh`
explicitly checks all fuzz targets so crate-boundary drift is caught.
