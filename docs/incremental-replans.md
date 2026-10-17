# Structural incremental relinking

Caching links now try three strategies: unchanged-output reuse, a localized
patch, then a structural replan with dependency-keyed transformation reuse.
A cold or invalid cache starts a full link. `BALD_CACHE=0` disables reuse.

A structural replan refreshes symbol resolution, archive selection, folding,
layout, indexes and generated metadata through the normal planner. Before
applying a chunk's relocation transformation, it compares that transformation's
current dependencies against a sealed persistent result. A hit copies the
already transformed result and skips relocation application. Misses transform
and record the current chunk. The image and reports are emitted from the current
plan; a full image is never computed merely to diff it against the previous one.

This path covers ELF final and partial outputs, PE32/PE32+ images, Mach-O final
and partial outputs, and Wasm32/Wasm64 final and partial outputs. Added functions,
changed calls, resized data, archive selection, ICF fold/unfold changes, DWARF,
geometry-changing maps and moved assembler-resolved Mach-O addresses can use a
fresh plan without discarding all independently reusable transformations.
Wasm's narrower CODE reframe also updates emitted relocation offsets and
following section framing, including growing partial outputs.

`--stats` reports this path separately:

```
bald: incremental replan: reused 12 chunks (640 bytes; 4 relocated), rebuilt 3 chunks; resolution and layout refreshed
```

These are actual transformation counts. A chunk without relocations can count
as a reused raw contribution; `relocated` counts only reuse that skipped a
relocation transformation. Dependencies may invalidate every relocated chunk.
That is recorded as zero relocated hits, with no implied speedup. Planning is
currently refreshed globally; this is not persistent incremental resolution or
an incremental layout solver. Complex ELF relaxations use a conservative whole
input/configuration dependency key, while ordinary static x86-64 references use
individual binding proofs. Mach-O jobs with range-thunk side writes execute
normally. Narrower dependency models and incremental planning remain possible
performance improvements.

Result stores are bounded at 128 MiB, sealed, namespaced by format, and bound to
the linker executable identity. Failed transformations are never retained.
Truncated, corrupted, incompatible or over-budget records safely rebuild. The
existing patch inspection/count/share policies remain in effect. The reason a
strategy declines carries a state, proof, capability, capacity or performance
category; an earlier patch refusal is not the final link verdict.

PE retains a sealed side-output generation, including bounded PDBs, import
libraries, manifests, definition files, base files and maps. Missing artifacts
can be replayed on unchanged links; a non-map artifact edited externally still
invalidates reuse. Patched PDB bytes replace the retained PDB generation before
it is sealed against the new image. Individual artifacts beyond the 64 MiB
combined replay budget keep their strict identity proof. Replay never invents
bytes for an artifact omitted by that budget.
