# Structural incremental relinking

Caching links now try three strategies: unchanged-output reuse, a localized
patch, then a structural replan with dependency-keyed transformation reuse.
A cold or invalid cache starts a full link. `BALD_CACHE=0` disables reuse.

A structural replan checks symbol and geometry dependencies before recomputing
planning work. Retained archive closures, liveness, folding analyses, address
transitions, script expressions and generated metadata skip the corresponding
planner or encoder when their semantic dependencies match. A changed dependency
rebuilds that planning group. Before applying a chunk's relocation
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
  positional history by symbol metadata, rebuilding name tables under the
  current link's hash keys. Archive closure retains ordered selections and
  extraction explanations. GC closure depends on section edges, FDE structure,
  root policy, selected symbols and extraction order, rather than instructions.
  ICF retains candidate analyses by their object contents, candidate identities
  and resolved targets; equality and partition refinement still verify current
  bytes. Changed candidates rebuild while independent object analyses survive.
* Mach-O retains native archive selection, ordinary external-definition
  selection, atom liveness (including name references and `-why_live` parents),
  and successful folding partitions. Selected archive members are materialized
  from current bytes. Alias, common and import processing consumes current inputs.
* PE retains ordered archive selections, per-object symbol-address events,
  GC masks and successful folding partitions. Short imports and selected objects
  are materialized in their retained order. Selected thin members are checked
  against their current contents. Definition precedence, duplicates, aliases and
  forced roots are checked normally. Its documented `/INCREMENTAL` policy still
  keeps sections that `/OPT:REF` would otherwise collect.
* Wasm retains successful native archive closure, ordinary definition selection,
  and reachability. Retained archive results carry current object bodies,
  selected COMDAT masks, definition coordinates, signature variants and diagnostic
  rows. Native and bitcode archive ordering retain their semantic symbol
  graph replay. Bitcode compilation still runs its normal dependency checks,
  diagnostics and code generation; retained ordering uses current generated symbols. GC results preserve ordered discovery where PIC requires it.
* ELF built-in section address transitions and Mach-O section address runs are
  keyed by incoming state and geometry. A changed size or alignment invalidates
  successors only while their incoming state differs. Whole-plan hits retain
  nested transitions for later geometry edits. PE section address runs and Wasm
  ordinary data-segment address runs use the same dependency principle; Wasm
  string pools retain content-dependent processing.
* ELF linker-script expressions retain their actual environment reads, including
  section identity, symbol-relative values, regions and forward references.
  Final, INSERT and partial-link script walks validate those reads before reuse.
  Assertions run in their current diagnostic context. Expressions that read
  after recording a side effect evaluate normally, preserving pass ordering.
* Generated metadata has independent retained payloads: ELF `.gdb_index` planning
  and serialization; Mach-O export tries; PE export tables and exception-table
  ordering; Wasm producer/feature and name sections. A debug index hit still
  applies current diagnostics and output-tail framing.

ELF GOT/TLS/dynamic x86-64 and AArch64 transformations use explicit binding
proofs. Complex allocated transformations follow the current object's symbols,
resolved definitions, input sections and output regions, including instruction
remapping and merge maps. ELFv1 descriptor reads and nonallocated COMDAT twins
retain a broader semantic proof. Those proofs can conservatively invalidate
unrelated results; that rebuilds transformations within the structural replan.
Mach-O atom results include their owned range-thunk side writes; shared-slot
routing and destinations are part of the key.

Result stores are bounded at 128 MiB, sealed, namespaced by format, and bound to
the linker executable identity. Failed transformations are never retained.
Truncated, corrupted, incompatible or over-budget records safely rebuild.
Current results take budget priority over older dependency variants; unused
nested plans can survive an enclosing-plan hit. A result restored from an older
matching variant still has to pass its current dependency proof. The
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
