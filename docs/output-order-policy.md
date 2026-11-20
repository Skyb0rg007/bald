# Output order policy

Exact byte identity with LLD (or GNU ld) is not a requirement for bald's ELF
output. Behaviour compatibility and determinism are.

## Requirements

1. **Behaviour is unchanged.** Which archive members load, which definition each
   symbol binds to (weak, common, COMDAT, `--wrap`, versions, shared libraries),
   visibility, relocation results and diagnostics follow the documented LLD and
   GNU ld rules ([compatibility](compatibility.md)), in both personalities.

   One exception: in the `ld.lld` personality, where the winner depends only on
   the order archive members are loaded, Bald may use any deterministic order
   instead of LLD's depth-first extraction order. This covers the first of
   several weak definitions in loaded members, and the first copy of a
   duplicate COMDAT group. The two choices differ only for programs with
   conflicting weak definitions in two loaded members, or non-identical COMDAT
   copies (an ODR violation). Strong definitions, duplicate-definition errors
   and *which* members load are unaffected.
2. **Runtime-visible orders keep their defined rules.** These are semantics, not
   layout:
   - `DT_NEEDED` order and shared-library search order;
   - `.init_array`, `.fini_array`, `.preinit_array`, `.ctors` and `.dtors` order;
   - IRELATIVE (ifunc resolver) order. Resolvers can call back into the
     program, so a resolver must find what it calls already bound. Resolvers
     the output defines follow LLD's symbol insertion order, since one may call
     another. Bald computes that order only when a global binds to an IFUNC
     definition the output contains (an unloaded archive member's IFUNC does
     not count). Imported IFUNCs bind after every other import;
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

## Verification

- Determinism tests link the same inputs at several thread counts and compare
  bytes (`output_order_policy.rs`).
- `bald-elf-equiv` compares outputs with LLD's without regard to the orders of
  requirement 4, and compares the runtime-visible orders of requirement 2
  exactly.
- Tests that assert one of LLD's cosmetic orders should assert the underlying
  behaviour instead. Tests of requirements 1-3 are unaffected.
