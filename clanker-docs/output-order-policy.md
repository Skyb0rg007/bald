# Output order policy

Exact byte identity with LLD (or GNU ld) is not a requirement for bald's ELF
output. Behaviour compatibility and determinism are.

## Requirements

1. **Behaviour is unchanged.** Which archive members load, which definition each
   symbol binds to (weak, common, COMDAT, `--wrap`, versions, shared libraries),
   visibility, relocation results and diagnostics follow the documented LLD and
   GNU ld rules ([compatibility](compatibility.md)), in both ELF drivers.

   One exception: in the `ld.lld` driver, where the winner depends only on
   archive member load order (the first of several weak definitions, the first
   copy of a COMDAT group), Bald may use any deterministic order instead of
   LLD's depth-first one. This differs only for conflicting weak definitions
   or non-identical COMDAT copies (an ODR violation); which members load is
   unaffected.
2. **Runtime-visible orders keep their defined rules.** These are semantics, not
   layout:
   - `DT_NEEDED` order and shared-library search order;
   - `.init_array`, `.fini_array`, `.preinit_array`, `.ctors` and `.dtors` order.
     Exception (decided 2026-11-10): where Bald extracts archive members
     without LLD's order, the order between sections of *different archive
     members* follows Bald's member load order (the time lld would take up
     the member's first extracting reference, then input position), not
     LLD's depth-first extraction order. Command-line objects keep their
     order, and order within one input is unchanged. C++ leaves dynamic
     initialization order across translation units unspecified, and GNU ld,
     LLD and mold already differ here;
   - IRELATIVE (ifunc resolver) order. Resolvers can call back into the
     program, so one must find what it calls already bound. Resolvers the
     output defines follow LLD's symbol insertion order, since one may call
     another. Imported IFUNCs bind after every other import;
   - symbol interposition and lookup order;
   - section placement order within output sections. It sets code locality, and
     `--symbol-ordering-file`, `--call-graph-ordering-file`, linker scripts and
     `SHF_LINK_ORDER` refine it.
3. **Output is deterministic.** The same inputs and options give the same bytes
   whatever the thread count, scheduling or machine. Any parallel algorithm
   places its results by a key that is a pure function of the inputs, never by
   completion order.
4. **Exact LLD byte layout is a non-goal.** Orders with no observable effect may
   use any deterministic rule that is cheaper to compute:
   - `.symtab` and `.dynsym` symbol order (subject to `.gnu.hash` constraints),
     including the order of same-address, same-sized function aliases, so
     symbolizers may print a different (equally correct) alias than with LLD;
   - GOT, PLT, `.got.plt` and IPLT slot numbering;
   - dynamic-relocation order, except IRELATIVE;
   - the placement order of extracted archive members, as long as requirement 1
     decides which members load and requirement 2 decides section order where a
     rule exists;
   - merged-string pool order;
   - section sizes LLD would shrink that bald leaves padded, such as unused
     trailing `.eh_frame_hdr` rows, or merge strings `--gc-sections` keeps.

## Current choices

- Global numbering. Globals are grouped by name shard. In an executable
  whose occurrences nearly all come with archive-name table keys, each
  shard numbers the names of its table range by key, then its other names
  in order of first occurrence (file, then symbol); every other link
  numbers all names by first occurrence. Table keys depend only on the
  inputs: the table has a fixed shard count, whatever the worker count. A
  table that filters definitions holds some names only through its
  per-link random filter hash, so those links never number by key.
- Archive member load order. In the ld.lld driver, links the one-pass
  selection decides (`bald-resolve-extract-onepass`: no script expressions,
  LTO, `--wrap`, versioned archive names or shared-library references to
  archive names) load members by the time lld would take up each member's
  first extracting reference, then input position, as the order-free
  planner already did for large links. Other links keep lld's depth-first
  order where the ordered drain decides them.
- `.symtab` globals follow global numbering under both personalities, except
  in links whose IFUNC plan keeps LLD's insertion ranks.

## Verification

- Determinism tests link the same inputs at several thread counts and compare
  bytes (`output_order_policy.rs`).
- `bald-elf-equiv` compares outputs with LLD's without regard to the orders of
  requirement 4, and compares the runtime-visible orders of requirement 2
  exactly.
- Tests that assert one of LLD's cosmetic orders should assert the underlying
  behaviour instead.
- `scripts/bench-scorecard-dev.py --equivalent` accepts a candidate whose
  output `bald-elf-equiv` finds equivalent to the control's, for changes to
  the orders of requirement 4; failing that, one equivalent when both are
  relinked with `--emit-relocs` (member placement moves code); failing
  that, one that loads the same members (`--why-extract`), for changes to
  member load order under requirement 1.
