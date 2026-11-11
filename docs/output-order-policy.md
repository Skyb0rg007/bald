# Output order policy

Status: adopted 2026-11-08. This replaces exact byte identity with the pinned LLD 23
(and GNU ld) as a requirement for bald's ELF output. Behaviour compatibility and
determinism stay required.

## Why

Reproducing LLD's exact byte layout costs measurable link time, for orders that
change nothing a program can observe:

- Symbol-table insertion ranks (`bald-symbol-insertion`): about 4% of a Chrome
  debug or release link. Skipping only the plan and replay measured -3.6% to -3.8%
  on Chrome debug, Chrome release and ClickHouse release.
- Archive extraction in LLD's depth-first order (`bald-resolve-extract-drain`,
  `lld_order::settle`): 45-60 ms of mostly single-threaded work on Chrome release.
- GOT, PLT and dynamic-relocation slots in first-reference order: this keeps the
  relocation scan apart from GC marking, so live relocations are read twice.

Order-free linkers can still be deterministic. Wild's output is byte-identical
across runs and between 16 and 4 threads, as is bald's today.

## Requirements

1. **Behaviour is unchanged.** Which archive members load, which definition each
   symbol binds to (weak, common, COMDAT, `--wrap`, versions, shared libraries),
   visibility, relocation results and diagnostics follow the documented LLD and
   GNU ld rules ([compatibility](compatibility.md)), in both personalities.

   One exception, decided 2026-11-09: in the `ld.lld` personality, where the
   winner depends only on the order archive members are loaded, Bald may use
   any deterministic order instead of LLD's depth-first extraction order. This
   covers the first of several weak definitions in loaded members, and the
   first copy of a duplicate COMDAT group. LLD's order is a sequential walk;
   reproducing it keeps extraction serial. The two choices differ only for
   programs with conflicting weak definitions in two loaded members, or
   non-identical COMDAT copies (an ODR violation). Strong definitions,
   duplicate-definition errors and *which* members load are unaffected.
2. **Runtime-visible orders keep their defined rules.** These are semantics, not
   layout:
   - `DT_NEEDED` order and shared-library search order;
   - `.init_array`, `.fini_array`, `.preinit_array`, `.ctors` and `.dtors` order;
   - IRELATIVE (ifunc resolver) order. Resolvers can call back into the program,
     as `audit13_symrank.rs` shows, so the order needs a documented rule even
     where it no longer comes from LLD's insertion ranks;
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
     including the order of same-address, same-sized function aliases.
     llvm-symbolizer names an address after the last such alias, so crash and
     sanitizer reports may print a different alias than with LLD; every alias
     is a correct name for the function (decided 2026-11-09);
   - GOT, PLT, `.got.plt` and IPLT slot numbering;
   - dynamic-relocation order, except IRELATIVE;
   - the placement order of extracted archive members, as long as requirement 1
     decides which members load and requirement 2 decides section order where a
     rule exists;
   - merged-string pool order.

   Size optimisations stay: ICF, CIE and `.eh_frame_hdr` deduplication.
   In ld.lld mode, when layout cannot prove every FDE address distinct,
   `.eh_frame_hdr` reserves a row per FDE; the writer drops repeated addresses
   and records the real count, leaving zero-filled unused rows at the end
   rather than shrinking the section to LLD's size. No README link has such
   a repeat; skipping the post-layout count saves 2-3% on Chrome
   (decided 2026-11-11).
   String-fragment GC was dropped on 2026-11-09. Under `--gc-sections`, a live
   merge section keeps all of its strings, as with GNU ld, rather than only the
   fragments a live reference reaches, as with LLD. On Chrome release that
   costs 0.25% of output size and saves 3.6% of link time.

## Verification

- **Determinism tests:** every converted order gets a test that links the same
  inputs at 1, 4 and the default thread count and compares bytes.
- **Order-insensitive differential comparison** (`bald-elf-equiv`, step 1)
  replaces byte comparison with LLD 23 wherever a converted order applies. It canonicalises both outputs, then
  compares sections, contents after relocation, symbols with their values,
  bindings and versions, dynamic tags and relocations as multisets, with the
  runtime-visible orders of requirement 2 compared exactly. Building this tool
  comes before converting any order, so the differential suite keeps its value.
- Byte identity between bald builds (control against candidate) stays the gate
  for performance work. A change that intentionally converts an order records
  its new canonical rule here and rebases the suite's expectations.

## Conversion order

Each step lands separately, with its determinism test and a measurement.

1. Order-insensitive comparison tooling.
2. Symbol-table insertion order, replaced by file order. A documented IRELATIVE
   rule comes first.
3. GOT, PLT and dynamic-relocation slot order. This makes it possible to fuse the
   relocation scan into GC marking, reading each live section's relocations once.
4. Archive extraction order: an order-independent formulation of the documented
   extraction rules, so members can be claimed in parallel. This is the most
   delicate step, because extraction is partly semantics (requirement 1).
   Which members load must still match LLD exactly; only their order may
   change (the exception under requirement 1). A parallel closure that loads
   every statically unmet strong reference's provider found exactly LLD's set
   plus 0-22 members on ten README links. Every extra was a name a shared
   library defines before the reference is taken up, so the exact set needs
   LLD's read-time rule for shared definitions and for names several members
   provide, with the serial drain kept as the fallback for ties.

## Adopted rules

- **Symbol-table insertion order (step 2, 2026-11-08).** In the `ld.lld`
  personality, lld's insertion ranks are computed when an input defines
  a global ifunc or the link imports one. Imported IFUNCs also observe dynamic
  relocation order when their resolver calls back into the consumer
  (`ifunc_order.rs::sysv_imported_ifunc_observes_initialized_export`). DSO
  names remain deferred until resolution proves an IFUNC import; LTO inputs
  retain their original symbol views until code generation reveals their
  types. IRELATIVE order follows those ranks, and a resolver that calls
  another ifunc depends on it (`audit13_symrank.rs`: the wrong order prints
  wrong results or crashes). Every other link orders `.dynsym`, PLT and
  import slots by input order, as the GNU personality always has. Archive
  catalogs stay borrowed until the plan needs them. LTO retains original
  bitcode symbols, including undefined references, across code generation and
  summary reconstruction.
  `output_order_policy.rs` checks that the output is identical at every
  thread count; `bald-elf-equiv` finds the README release links equivalent
  to the previous output. Chrome debug -5.3%, Chrome release -4.7%,
  ClickHouse release -6.2%.
- **Imported IFUNCs (2026-11-10).** lld's insertion ranks are now computed
  only when the output itself defines an IFUNC (IRELATIVE, where one
  resolver may call another) or the link has LTO inputs, not when the link
  merely imports one. Nearly every glibc-linked executable imports IFUNCs
  (`memcpy`), so the ranking ran on all README links. Without ranks, imports
  keep input order and imported IFUNCs bind after every other import, so a
  resolver that calls back into the output finds the rest of it bound. A
  SysV-hashed `.dynsym`, whose relocations `-z combreloc` sorts by symbol,
  follows each global's first appearance in input order, with imported IFUNCs
  deferred after ordinary symbols when insertion ranks are absent. This keeps
  resolver callbacks safe after archive extraction.
  Chrome release -5.2%, ClickHouse release -4.7%, Blender release -10.6%,
  Firefox release -3.2%.

## Notes for regression work

Tests that assert one of LLD's cosmetic orders (requirement 4) should assert the
underlying behaviour instead, or the canonical rule once it is recorded here.
Tests of requirements 1-3 are unaffected.
