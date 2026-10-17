# Structural incremental relinking

Caching links now try three strategies: unchanged-output reuse, a localized
patch, then a structural replan with dependency-keyed transformation reuse.
A cold or invalid cache starts a full link. `BALD_CACHE=0` disables reuse.

A structural replan checks symbol and geometry dependencies before recomputing
planning work. Archive selection, folding, indexes and generated metadata still
run through the normal planner. Before applying a chunk's relocation
transformation, it compares that transformation's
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
bald: incremental replan: reused 12 chunks (640 bytes; 4 relocated), rebuilt 3 chunks; planning dependencies checked
```

These counts include transformations and retained planning groups. A chunk without relocations can count
as a reused raw contribution; a retained planning group also counts as a
non-relocated chunk. `relocated` counts only reuse that skipped a relocation
transformation. Dependencies may invalidate every relocated chunk.
That is recorded as zero relocated hits, with no implied speedup.
Planning now has persistent reuse at these boundaries:

* ELF resolution shards retain successful definitions, COMDAT decisions and
  positional history by symbol metadata, rebuilding their name tables under
  the current link's hash keys. The built-in address plan is retained by complete
  section/segment geometry and options.
* Mach-O retains ordinary external-definition selection and the image address
  plan. Alias, common and import processing still consumes current inputs.
* PE retains per-object symbol-address events; definition precedence, duplicates,
  aliases and forced roots are checked again. Section address runs are keyed by
  their incoming address, size and alignment, so unchanged prefixes survive a
  structural edit.
* Wasm retains ordinary successful definition selection by symbol, type and
  COMDAT metadata. Signature variants and diagnostics are regenerated. Ordinary
  data-segment address runs are keyed by geometry; string pools retain their
  content-dependent processing.

ELF GOT/TLS/dynamic x86-64 and AArch64 transformations use explicit binding
proofs. Other transformations bind the planned relocation state and object
metadata, including merge contents and ELFv1 descriptors, instead of every
object's instruction/data bytes. Layout changes can still invalidate this
broader proof. Mach-O atom results include their owned range-thunk side writes;
shared-slot routing and destinations are part of the key.

This does not make every planning stage incremental. Archive closure, GC/ICF,
linker-script evaluation and metadata generation still run globally. ELF
built-in and Mach-O image address plans are reused when their complete geometry
matches; a changed geometry recomputes those plans. Finer dependency tracking
and a general solver for dirty layout regions remain implementation work.

Result stores are bounded at 128 MiB, sealed, namespaced by format, and bound to
the linker executable identity. Failed transformations are never retained.
Truncated, corrupted, incompatible or over-budget records safely rebuild. The
existing patch inspection/count/share policies remain in effect. The reason a
strategy declines carries a state, proof, capability, capacity or performance
category; an earlier patch refusal is not the final link verdict.

PE retains a sealed side-output generation, including PDBs, import libraries,
manifests, definition files, base files and maps. Artifacts live in separate,
atomically replaced files beside the cache; the bounded generation manifest
contains their paths, sizes and full-content digests. Read-only mappings avoid
heap-sized copies and remove the old 64 MiB combined artifact-replay ceiling.
An intact artifact keeps its ordinary identity proof: its retained bytes are
mapped and hashed only when replay is needed.
Missing artifacts can be replayed on unchanged links; an externally edited
non-map artifact still invalidates reuse. Patched PDB bytes replace the retained
PDB generation before its descriptor is sealed against the new image. Missing,
truncated or corrupt retained files decline replay.
