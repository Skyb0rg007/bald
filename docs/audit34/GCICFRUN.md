# Audit 34 — GCICFRUN (garbage collection and identical-code folding that change program behaviour)

Round 11 strict criteria (same as round 10): only run-time divergences (A),
linker crashes (B), output a real consumer rejects or misreads (C) and
refused valid links (D) are filed.

**Result: no bug met the criteria. This ledger has no entries.**

| ID | Title | Category | Offender | Test | Status |
|----|-------|----------|----------|------|--------|

## Method

Every program printed a checksum of its results and, where relevant, the
address identities it could observe (function-pointer and `const`-array
equality, `typeid` equality, `__start_`/`__stop_` sums, `PT_NOTE` contents
found with `dl_iterate_phdr`, constructor counters, `dlsym`/`dlvsym`
results). Each program was linked by bald as `ld` and as `ld.lld`, by GNU
ld 2.42 (native and cross, plus the 2.42 cross builds in `ATTRS/x`), by gold
(the only GNU-side `--icf` reference), and by LLD 23. GNU-personality
results were compared with GNU ld (and with gold for `--icf`), ld.lld-mode
results with LLD 23. The programs ran natively on x86-64, under qemu-user on
AArch64, RISC-V 64, ARM hard-float, ppc64le, ppc64 (ELFv1) and s390x, and
freestanding on i386 and ARM. PE images ran under wine 9 (x64 and i686).
Mach-O outputs were compared with ld64.lld through the dyld-semantics
evaluator from MACHOSEM.

### ELF ICF (`--icf=safe|all`, with and without `.llvm_addrsig`)

- Function-pointer identity with `-faddrsig`/`-fno-addrsig` and GCC objects.
  Exported functions and data in `-shared` links, with and without
  `-Bsymbolic`. Hidden statics returned through getters.
- Functions identical except for: relocation addends (RELA, and REL
  implicit addends on i386 and ARM/Thumb MOVW/MOVT and data words); targets;
  `R_X86_64_GOTPCREL` against `PC32` with identical bytes (gold folds these
  wrongly; bald does not); TLS variables (`%fs:x@tpoff`, local-dynamic and
  global-dynamic in DSOs); IFUNC resolvers against plain functions; LSDA
  type tables (different `catch` types, including GCC hot/cold-split parts
  that share one `.gcc_except_table`); FDE presence (an undescribed function
  folded with a described one keeps LLD's first-member choice); alignment.
- Eligibility: C-identifier sections enumerated by `__start_`, executable
  against non-executable bytes, `SHF_LINK_ORDER` metadata, writable `.data`,
  `.data.rel.ro`, `.tdata`, `--keep-unique`, `--ignore-data-address-equality`,
  identical functions placed in different output sections by an `INSERT`
  script, merge-string targets.
- C++: templates instantiated in several TUs (COMDAT plus ICF), vtables,
  `dynamic_cast`, anonymous-namespace RTTI across TUs (clang's own
  `typeid` merging is the same without ICF), `thread_local`, function
  statics. `-r --icf` is refused in ld.lld mode, as LLD does, and ignored in
  GNU mode.
- A random-program differential of 1,263 programs: C on x86-64 (460),
  AArch64 and RISC-V 64 (302) with GCC and clang objects, and on ARM,
  ppc64le and s390x (309) with clang objects; C++ with
  exceptions/templates/vtables/TLS on x86-64 (192). Outputs were exe,
  PIE, non-PIE and shared library + executable; `-O1/-O2/-Os`; addrsig on
  and off; `--icf=all|safe`, with and without `--gc-sections`. Every result
  checksum matched the no-ICF GNU link, and every `--icf=safe` identity
  matrix matched LLD 23.

### ELF GC (`--gc-sections`)

- Roots: custom-named `SHT_INIT_ARRAY`, `SHT_NOTE`, `SHF_GNU_RETAIN`
  (`retain`, `used`, with `-z start-stop-gc`), `.ctors.N`, `.preinit_array`,
  constructors and destructors in archive members, `-u`, `-e`, `-init`,
  `--defsym`, linker-script assignments, `KEEP` through `INSERT`, `--wrap`
  with `__real_`, `R_X86_64_NONE` edges, IFUNC resolvers, TLS (static,
  local-dynamic and global-dynamic in a DSO, threads), exe symbols
  referenced only by a DSO, `--dynamic-list`, `--export-dynamic-symbol`,
  `--undefined-glob`, versioned symbols (`foo@V1`, `foo@@V2`) and
  version-script globals in `-shared`.
- `__start_`/`__stop_` with `-z start-stop-gc` and `-z nostart-stop-gc`,
  including a reference made only by a shared library, and `SHF_LINK_ORDER`
  metadata whose linked section is dead or live.
- COMDAT groups whose companion C-identifier section and grouped note are
  kept only through a live member.
- `SHF_LINK_ORDER` `.init_array` linked to a dead function (LLD drops it,
  as bald does; GNU ld 2.42 refuses this link).
- `-r --gc-sections -u main` followed by a final link (C, C++ and the root
  cases above).
- The C++ program with exceptions, RTTI, `thread_local`, `std::map` and
  static initialisers under `--gc-sections`, `--icf`, `-static` and
  `-static-pie` on x86-64, AArch64 and RISC-V 64.

### PE/COFF (wine 9)

MinGW GCC and clang, x64 and i686, as `ld` and `ld.lld` (MinGW), against
MinGW GNU ld 2.41.90 and LLD 23: the C++ programs above with
`--gc-sections`, `--icf=all|safe`, `-static`. MSVC-mode clang with
`lld-link`: SEH `__except` filters that differ only in the exception code,
and C++ EH (`catch` of different types, templates) under
`/opt:ref,icf` and `/opt:lldtailmerge`.

### Mach-O (semantic only)

Functions with different `catch` types, hot/cold-split exceptions and
function-pointer identity, arm64 and x86_64, `--icf=all|safe` and
`-dead_strip --icf=all`, compared with ld64.lld through the MACHOSEM
evaluator. The only differences were extra folds of functions whose code
and LSDA are both identical (valid under `--icf=all`).

## Not filed

- Under `--icf=all`, bald sometimes folds different identical functions
  than LLD 23 on RISC-V (it folds some cross-object pairs LLD keeps, and
  the other way round). Every fold kept the program's results, and
  `--icf=all` does not promise distinct addresses.
- A section-symbol reference at offset −4 into a mergeable string section
  is refused ("does not fall inside any merge fragment"). LLD 23 refuses it
  too, or crashes with `--icf`; GNU ld 2.42 links it and the program reads
  the wrong string.
- GNU personality accepts a `SHF_LINK_ORDER` `.init_array` linked to a
  collected section, which GNU ld 2.42 refuses. The output matches LLD's
  semantics, so this is accept-invalid with no wrong program.
- A retained (`SHF_GNU_RETAIN`) `SHF_LINK_ORDER` section linked to a
  collected section is dropped without a diagnostic; LLD 23 refuses the
  link.
- ICF on a 20,000-deep identical call chain (one round of refinement per
  link) is quadratic in both bald and LLD 23 (78 s for LLD's release
  build). bald's debug build is about 4x LLD's release time at 2,500 and
  5,000 links, so this is not pathological relative to the reference.
