# Audit 34 — MACHOSEM (Mach-O dyld-semantics differential vs ld64.lld 23)

Round 10 strict criteria (runtime behaviour, linker crashes, broken output
for a real consumer, refused valid links). No bug met them: this ledger
has no entries.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|

## Method

Mach-O outputs cannot run here, so the outputs were compared by what dyld
and the runtimes would do with them, not by their bytes. A Python
evaluator (not committed; it lived in the session scratchpad) takes an
image and its TAPI stubs and works out the following, each in
layout-independent terms (symbol+offset, string or literal contents,
`dylib:symbol+addend`):

- every pointer slot after rebases, binds, lazy binds and weak binds
  (classic opcodes), or after chained fixups (`PTR_64`, `PTR_64_OFFSET`,
  arm64e formats, all three import formats, inline and import addends),
  at a random slide. Weak and flat lookups are resolved the way dyld
  coalesces them: the first strong definition in load order, else the
  first weak one. It also reports unslid image pointers, double fixups
  and missing or unresolved imports;
- every branch, call, ADRP+ADD/LDR, ADR, LDR-literal and RIP-relative
  target in the code (arm64 decoded from the instruction words, x86_64
  from `llvm-objdump`). Stubs, GOT/TLV-pointer loads, branch thunks and
  `_objc_msgSend$sel` stubs are followed to what they finally reach, so
  GOT and TLV relaxation and `adrp+add` to `adr+nop` compare equal;
- initializers in run order (`__mod_init_func` / `__init_offsets`), the
  ObjC class/category/protocol lists and refs the runtime reads (first
  `__DATA`/`__DATA_CONST`/`__DATA_DIRTY` section by name), decoded method
  lists (absolute and relative), and `__objc_imageinfo`;
- TLV descriptors (thunk, and offset mapped to the template symbol) and
  initial TLS values, including pointers in the template;
- the export trie (flags, kind, re-exports, resolvers), the entry point,
  load commands (dylib versions, rpaths, `LC_ID_DYLIB`, build version,
  stack size), section-to-segment placement and whether each section is
  writable after load;
- the compact-unwind encoding, personality and LSDA (type table through
  the GOT, plus the call-site table) for every function, with libunwind's
  top-level sentinel applied; DWARF-mode FDEs (pc range, CIE/FDE CFI,
  personality, LSDA); code-signature page hashes and exec-segment fields;
- the stderr of `llvm-objdump` on each image (as a real consumer).

A generator produced about 2,800 random multi-object programs (C, C++,
ObjC, asm and mixes, arm64 and x86_64, `-O0`/`-O1`/`-O2`). The programs
use weak and strong definitions across objects and against a dylib's weak
exports, hidden weak definitions, weak data, weak arrays of different
sizes, commons, function pointers and string pointers in data, interior
string pointers, literals, constructors, `__interpose`, `weak_import`
and `-weak-l`, TLV (extern, static, zero-fill, cross-object), C++ statics
and guards, exceptions and RTTI, weak vtables and typeinfo, inline and
template statics, `thread_local` with destructors, ObjC classes,
categories, protocols, `+load` and CFStrings, and
`alt_entry`/`private_extern`/subsections in asm. Each was linked as an
executable or dylib, chained or classic, with or without `-dead_strip`,
`-flat_namespace`, `--icf=all`, `-order_file`, export or unexport lists,
archives with `-ObjC`/`-force_load`, and bald `-r` followed by a final
link. A fuzz mode added 1–4 extra options per link from a pool of 37
(`-dead_strip_dylibs`, `-objc_stubs_small`, `-U`,
`-undefined dynamic_lookup`, `-alias`, `-sectcreate`, `-segprot`,
`-x`/`-S`, `-reexport-l`, `-data_const`, `-init`, `-stack_size`, ...).
ICF links were also checked for validity: every function bald folds must
have the same code, unwind and FDE facts in a link without ICF.

Targeted checks covered: bind addends from -2^33 to 2^33 (chained and
classic); `high8`-tagged rebases and binds; unaligned and packed pointers
(both linkers refuse the chained form); pointers straddling a 16 KiB page;
multi-page chained data across `__DATA`/`__DATA_CONST`; resolver
functions; weak definitions in the executable against a strong dylib
export, in every input order; archive members against dylib exports;
LTO-free real code (preprocessed libstdc++ `<map>`/`<functional>`/
exceptions/`thread_local`, mimalloc v2 on x86_64);
`.no_dead_strip`/`used`/`no_dead_strip` sections through two `-r`
rounds and then `-dead_strip` (bald and ld64.lld as final linkers);
weak/inline `thread_local` and template TLVs across objects; DWARF-only
CFI with personalities; ObjC against a stub `NSObject` (archives,
`-ObjC`, dylib, ICF); selector stubs fast and small; `-no_pie`; load
command options (`-rpath`, versions, `-stack_size`, `-init`,
`-dyld_env`, `-pagezero_size`).

## Divergences seen and not counted

- ld64.lld's own errors: under `-flat_namespace`, or with an export or
  unexport list, it flat-binds references to definitions it does not
  export, which dyld cannot resolve. It exports commons that an
  `-exported_symbols_list` leaves out. It keeps a private-extern symbol
  named in an export list alive. It keeps LSDAs of dropped weak copies.
  bald is correct in each of these.
- Layout or size only: bald does not split `__TEXT,__const` at `l_`
  symbols, so a dead `l___const` blob survives `-dead_strip`. bald folds
  fewer functions under `--icf=all`, and its folds were all valid. It
  does not deduplicate `__objc_selrefs`/`__objc_classrefs` under ICF
  (already noted in OBJC.md). It sets MH_WEAK_DEFINES when an executable
  overrides a dylib's weak definition with no weak export of its own.
  TLS template and commons are laid out differently.
- Functions with no unwind info after the last function that has it get
  no explicit zero entry in bald's `__unwind_info`. They fall past the
  top-level sentinel, which libunwind also treats as "no info", so the
  behaviour is the same as ld64.lld's explicit zero entry.
- `--icf=safe` with objects that have no `__llvm_addrsig` table (clang
  emits none for Mach-O by default): bald folds identical local functions
  such as ObjC method implementations (for example `+[R m]` with `-[R n]`).
  ld64.lld folds nothing in such objects. This is the documented choice in
  `crates/bald-macho-icf-candidates/src/lib.rs` (`build`: fold what ld64's
  deduplication folds), and ld64's default `-deduplicate` does the same.
  Exported functions and functions whose address is taken from ordinary
  data stay unfolded.
- `-x` hides local function names, so the extra x86_64 `__eh_frame` FDEs
  (already known, see OBJC.md) show up under global names.
- `-image_base` for an executable is refused, as `docs/compatibility.md`
  documents (ld64.lld ignores it with a warning).
- arm64e: clang/llvm-mc 18 cannot emit authenticated-pointer relocations
  and ld64.lld 23 does not support arm64e chained fixups, so nothing could
  be compared there (the format choice is A34-MACHOKINDS-04).

No bald panics, internal-invariant errors or hangs came up in any of
these links.
