# Audit 34 — WASM backend ledger

No new bugs found. Nothing was filed and no regression tests were added.

## What was checked (all matched wasm-ld 23.1.1, or bald was right where LLD was wrong)

- Malformed input: about 25k byte-level and section-aware (LEB-level, section sizes kept consistent) mutations of clang objects (static, PIC, memory64, threads, debug, C++, reference-types), an llvm-mc object with globals/tables/elem, a dylink.0 shared library and archives (normal, thin, no index). Linked as final, `-r`, `-pie`/`-shared`, shared memory, `--compress-relocations --emit-relocs`. No panics, hangs or exit codes other than 0/1.
- Differential option sweep: memory layout (`--global-base`, `--stack-first`, initial/max memory and heap, `--page-size`, `--no-growable-memory`, memory64 limits), table options, import/export of memory and tables, features, entry and exports, `--wrap`, stub libraries, archive and lazy semantics, weak undefined functions and data, signature mismatches, TLS mismatches, aliases, `__start_`/`__stop_`, string merging, segment naming and order, build IDs (byte-identical, including outputs over 1 MiB), a 20k-function table.
- Random multi-TU C program generator (about 700 seeds, wasm32 and wasm64, varied compile and link flags): runtime results and validation matched LLD. All differences came from LLD itself: invalid table32/table64 wasm64 output, and wrong `-r` output.
- `--incremental` relinks over random edits (120 seeds × 4 steps), with build IDs and with tampered or truncated outputs: identical semantics to clean links.
- Code review: Reader LEB primitives, relocation patcher and writer, memory layout, rec-type interning, instruction scanner opcode tables (core/GC/bulk/atomic/SIMD/FP16).

## Divergences seen but not counted (deliberate, documented, or no consumer impact)

- dylink.0 RUNTIME_PATH subsection written before EXPORT_INFO/IMPORT_INFO. LLD writes it last. DynamicLinking.md sets no order and all readers accept either order.
- `-r` output: elem segment lists extra functions, the table import has min 0, there is no `__indirect_function_table` symbol, and `--initial-memory` is ignored in the memory import. Object-only effects; relinks are unaffected.
- Map file `Off` column gives real file offsets; LLD leaves out the section header bytes.
- Local NO_STRIP retention, PIC TLS without shared memory, rejecting non-UTF-8 symbol names (Linking.md requires UTF-8), rejecting TLS/non-TLS declaration mismatches (LLD's output for these crashes or returns wrong values).
