> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# GNU partial-link GC preservation

The entry calls `livefn`, whose return value becomes process exit status 42.
Thirty-two globals occupy separate dead code sections. A retained nonallocated
section holds relocations to those discarded definitions, exercising the
partial writer's dropped-definition branch rather than only its early omitted
symbol filter. Those dead symbols must not shift the live globals' output-map
indices.

`verify.py LABEL BINARY FRESH_OUTPUT_DIRECTORY` compiles the two assembly inputs,
links with `-r --gc-sections -e _start`, inspects the complete symbol and relocation
tables, and uses genuine GNU ld 2.44 for the final link. It requires `livefn` and
`_start`, absence of all 32 discarded names, a preserved `livefn` call relocation,
and runtime exit 42. Debug-section bytes are intentionally a table of relocation
referents; no DWARF decoder is involved.

The genuine GNU reference, fixed baseline debug binary, and protected ED322
optimized candidate all pass. Adjacent JSON files retain commands, exit status,
stdout/stderr, binary hashes and exact input hashes. Their raw archives retain
compiled inputs, partial objects and executed final images. These results are
functional preservation evidence, not performance measurements. The merged
candidate must receive its own result before publication.

The later merged/optimized protected source `9c296c3575` also passes, with GNU's
final-linked process exiting 42. Its independent commands and raw outputs are
retained in `candidate-9c296.json` and `candidate-9c296-raw.tar.gz`.

The published source `b5ea201e87` repeats this check successfully.
[candidate-b5ea.json](candidate-b5ea.json) records its protected binary hash,
commands and results; `candidate-b5ea-raw.tar.gz` retains the raw fixtures and outputs.
Earlier source checkpoints remain separately named.
