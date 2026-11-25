# Coverage-guided fuzzing seed corpora

Each directory seeds the `cargo fuzz` target of the same name in
[`../fuzz_targets`](../fuzz_targets). Files from fuzzing and `cmin` are named
by content digest; keep those names opaque and never rename or edit them by
hand. `codecs/` is the exception: it holds small hand-written seeds with
descriptive names.

| Corpus | Boundary exercised |
| --- | --- |
| `parse_object/` | Full ELF object decoding |
| `scan_member/` | Lazy archive-member scanning |
| `parse_archive/` | GNU and thin archive envelopes |
| `shared_object/` | ELF dynamic-object decoding |
| `cache_decoders/` | Persistent cache record decoders |
| `codecs/` | LEB128 reads and writes, bounded fixed-width reads, and cache length-prefixed blobs, checked against independent models |
| `pe_text_input/` | PE module-definition and export-directive parsing |
| `version_script/` | GNU version scripts, dynamic lists, and symbol classification |
| `pdb_codeview/` | PDB/MSF and embedded CodeView record decoders |
| `coff_structured/` | Valid COFF objects plus structure-aware mutations |
| `wasm_input/` | Wasm object, archive-member, and shared-module parsers, with raw and structure-aware mutations |

The `wasm_input` harness also synthesizes relocatable seeds, so new campaigns
reach linking metadata immediately. Other targets have no committed seeds.

Run or minimize a corpus:

```sh
cargo +nightly fuzz run parse_object fuzz/corpus/parse_object
cargo +nightly fuzz cmin parse_object
```

Commit a new input only when it adds coverage, preserves a regression, or
survives `cmin`. The fuzz package is outside the workspace; `scripts/test-all.sh`
builds every target and runs the `codec_contracts` test.
