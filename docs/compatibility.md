# Format and option compatibility

Supported behavior and limitations per format and target. See
[usage](../README.md) for invocation and [benchmarks](../BENCHMARKS.md) for
performance.

Formats: ELF (x86-64 and the targets below), Mach-O (arm64, x86-64), PE/COFF
(x86-64, ARM64) and WebAssembly. Bald cross-links Mach-O and
PE/COFF natively on Linux; supply target objects and SDK libraries. Running the
output needs a compatible runtime.

## ELF

x86-64 links static musl/glibc executables, dynamic executables, PIE,
static PIE (`-static-pie`), shared libraries and relocatable
(`-r`/`--relocatable`) objects; `-r` preserves COMDAT groups. C, C++ exceptions
and Rust are covered by integration tests. Other architectures are listed in
their own sections below.

### GNU ld and LLD behaviour

ELF links follow LLD 23 unless GNU ld's behaviour is requested with
`--personality=gnu`, by running bald as `ld.bfd`, or with
`BALD_PERSONALITY=gnu` (see the [README](../README.md)). Where this reference
says what GNU ld does and bald does the same, that describes the GNU
personality; where it says "run as `ld.lld`", it now describes the default
too.

### Core linking

- Zero-copy mmap parsing; parallel phases; fused parallel copy and relocate
  into the output mmap.
- Archives (GNU and thin) are extracted lazily by a reachability fixpoint, so
  circular archive dependencies link without `--start-group`. When several
  archives provide a symbol, a reference extracts the member GNU ld would:
  the first provider its scan reaches from the referencing input (an archive
  member's position is its archive's) — the input's own archive, then the
  rest of its `--start-group` up to the group's end and back round from its
  start, then the inputs after it — weak and strong definitions alike, the
  first defining member within an archive. Where none of those provides it,
  an object or shared library read after the reference that defines the
  name is what GNU ld binds it to, and so does bald, extracting nothing; an
  `--as-needed` library becomes needed for it, as in GNU ld. Only where
  nothing does, and GNU ld would report the symbol undefined, does bald
  take lld's choice instead, the first provider on the command line
  (`--warn-backrefs` reports these). Run as `ld.lld`, bald takes lld's
  choice throughout, as lld 23 does: the first provider on the command
  line, with no GNU ld scan order, settling references depth first as lld
  reads them (an extracted member's references, in symbol order, before
  the next reference; a name defined by then, by such a member or by an
  input read since, extracts nothing); and, as lld does unless given
  `--fortran-common`, it upgrades no common symbol from an archive member
  (`--no-fortran-common` does the same under GNU ld's drivers). Once one reference to the symbol has
  extracted its provider, others that would take another archive's
  provider extract nothing, as GNU ld
  extracts one such provider and the symbol is defined from then on (by a
  member's common symbol too, which only a real definition in an archive
  GNU ld scans after the member is extracted upgrades, unless an object
  read before that scan defines the name strongly): a
  static glibc link's `--start-group -lgcc -lgcc_eh -lc` gets one
  `__clz_tab` where libgcc's and libc's references would each take their
  own archive's. The same holds for every other such symbol the extracted
  member defines, so twin archives built from the same sources (Chrome's
  `libicuuc.a` and `libicuuc_hidden_visibility.a`) or an archive named
  twice give one copy of each member; only where both references take the
  first provider on the command line, as lld would, are both extracted.
  The provider is the one GNU ld's scan extracts first, wherever bald's
  extraction order meets the references: where they disagree, bald drains
  again in GNU ld's scan order, each archive visit in its group pass (libc's
  `__clz_tab` there, as libgcc's caller comes only on the group's second
  pass), and within a visit in member order, sweeping the archive again
  until nothing changes and extracting nothing for a name a member the
  visit extracted defines, as GNU ld walks the archive map. So it does
  where several members of one archive define a name: the walk extracts
  the first whose map entry it reaches while the name is undefined (the
  next after the member whose extraction made it undefined, where there is
  one) and none once a member of the archive defines it, so two strong
  definitions collide only where each was reached undefined, whichever
  order bald's own extraction met the members in. Where both
  references take lld's first provider but GNU ld's scan may meet the name
  defined, bald drains in scan order too. A reference extracts its
  member even when a member another reference pulled in later defines the
  symbol too: a later weak definition loses to
  it, and a later strong one is a duplicate. An input read after the archive extracts
  nothing for a name that what the inputs before it pull in defines, at the
  end of a member chain too (GNU ld scans an archive to completion before
  reading on; lld extracts depth-first), and each such reference settles
  before the next is looked at. One read inside the archive's group
  (`--start-group` or `GROUP(...)`) extracts the member on GNU ld's next
  pass over the group unless the name is defined by then: a member of an
  archive after the group does not settle it first. Its common symbol does not pull in a member
  defining the name, while one read before the archive does, as in GNU ld,
  and so does one followed by an archive whose member defines the name
  strongly (the same one repeated, or another; that member, as a weak
  definition never replaces a common), unless an object read before that
  scan defines the name strongly (GNU ld then finds it defined), or inside the archive's `--start-group` or
  linker-script `GROUP(...)` (GNU ld rescans the group's archives after the
  group's later inputs; a script read inside `--start-group` belongs to
  that group), or when the archive comes after the first file a linker
  plugin claimed (or after the last object before it, if that is an
  archive member: GNU ld scans those archives again once the plugin adds
  its objects). Besides `-u`, the entry symbol (`-e`,
  `ENTRY`, or `_start` for an executable under the built-in layout) and every
  symbol a `--defsym` or script expression reads extract members, as in GNU
  ld. `-L`/`-l` search, `--whole-archive`, `--exclude-libs`. As in GNU ld,
  `-l` skips a library whose ELF class, byte order or machine (an
  archive's first object's) differs from the first ELF input's ("skipping
  incompatible") and keeps searching.
- An object, or a shared library linked unconditionally (not under
  `--as-needed`), that defines a name after an archive providing it keeps
  the member out for references read after it, which bind to it: GNU ld
  scans the archive only at its position, and lld lets the later definition
  replace the lazy one. A reference read before it, an `--as-needed`
  library's included, binds to it where GNU ld's scan reaches it before any
  provider, the library then being needed; it still extracts the member if
  GNU ld's scan reaches that first (not for an archive member extracted on
  a later pass over a group the definition is read in, which GNU ld reads
  first), and the member's definition
  then beats a later object's weak one (the first of two weak definitions or
  COMDAT copies wins) or collides with a strong one, as in GNU ld and lld. An object's or archive member's hidden,
  internal or protected reference binds to no shared library's definition,
  so a shared definition anywhere on the line does not stop it from
  extracting the member (GNU ld, lld). A shared library's versioned
  undefined reference (`memset@GLIBC_2.2.5`) extracts no archive member,
  as in GNU ld and lld. An `--as-needed` library's undefined references
  extract members only once an input before it (an extracted member, or a
  shared library the link keeps that does not list it in DT_NEEDED,
  included, even one whose own dependencies are missing) needs a name it
  defines: GNU ld drops a library nothing needed
  at its position together with its references (lld instead keeps the
  library when such a member binds to it).
- GNU mode can select ELF shared-library archive members lazily, respecting
  member order, command-line roots and archive/group rescans. They add
  `DT_NEEDED` dependencies using the library's SONAME, or its member name
  when there is none; the shared library must still be deployed separately
  for runtime loading. Static executables and relocatable links reject
  selected dynamic members; unselected members add no dependency. LLD mode
  warns and skips these members, including under `--whole-archive`.
- `--start-lib`/`--end-lib` treat objects like archive members (rustc's rlib
  convention), each at its own position in the scan above; `--whole-archive`
  does not take them, as in ld.lld and gold (it applies to archives). An
  archive or shared library between them (named or by `-l`) links as it
  would outside, and the objects a linker script there names (as an input
  or by `-T`) stay lazy, as in lld.
- `-b binary` embeds a data file with `_binary_<name>_start`/`_end`/`_size`
  at GNU ld's addresses, in final and `-r` links. The wrapper object has no
  machine, so it is not an architecture mismatch in a cross link. Symbol
  stems use the original path's bytes, replacing each non-ASCII-alphanumeric
  byte with `_`; UTF-8 multibyte characters therefore produce multiple
  underscores. The CLI rejects non-UTF-8 arguments. Bald retains GNU's
  `NOTYPE` symbols in both personalities; LLD 23 uses `OBJECT`. Explicit binary
  bytes do not select an object backend. Reproduction preserves their original
  spelling through exact input remaps to archive copies.
- `.deplibs` (`#pragma comment(lib, ...)`) names resolve like `-l`, are
  appended before LTO and final extraction, and are skipped when already on
  the command line. Requests in LLVM bitcode and selected native/bitcode archive
  members participate too; newly selected members can add further libraries.
  An unselected member's requests are ignored. `--no-dependent-libraries`
  disables this.
- COMDAT group deduplication; `.gnu.linkonce.*` deduplicates by name, and,
  as in GNU ld, against a single-member COMDAT group signed with its key
  (`.gnu.linkonce.t.thunk` and group `thunk`), the first copy winning. lld
  does this only for the `get_pc_thunk` names; bald run as ld.lld does it
  for all. A
  name defined only in a discarded copy (an LTO object's winning group may
  hold it as an internalized local) is undefined: a relocation against a
  strong one, or one from the file holding a weak one, is an error, as in
  GNU ld, never a silent zero. Another file's weak reference to a name
  only a weak discarded copy defined binds to zero, as in GNU ld and lld.
- GNU mode accepts split-stack objects without call/prologue rewriting,
  as GNU ld does; programs must supply the split-stack runtime. Partial
  links retain their notes. Final ld.lld-mode links reject these objects and name `--personality=gnu`.
- Weak, common, duplicate and undefined symbol semantics with batched
  diagnostics. A second strong definition of an absolute symbol with the
  same value is not a duplicate and the first is kept: GNU ld allows any
  equal value, and bald run as ld.lld, like lld, only a non-zero one.
- SHF_MERGE deduplication, `--gc-sections` (a COMDAT group is kept or
  dropped whole; a `__start_`/`__stop_` reference keeps its sections only
  from a kept section, as in GNU ld), IFUNC/IRELATIVE (an x86-64 PIC
  image's word naming its own IFUNC with a non-zero addend is the `.iplt`
  stub plus it, a RELATIVE record, as in lld; GNU ld refuses it), `.eh_frame`
  rebuild and `.eh_frame_hdr` (by default; under a replacing script only
  with `--eh-frame-hdr`, as in ld). GNU mode defaults to
  `--ld-generated-unwind-info`: live input exception frames also describe
  the x86 classic and IBT PLT, unless `--no-ld-generated-unwind-info` follows.
  LLD mode emits no PLT FDEs. The non-GNU `-z retpolineplt` extension keeps
  its existing lack of PLT CFI: its shared thunk has path-dependent stack
  depths and cannot use the classic program. The x86-64 `.sframe` also
  describes non-retpoline PLTs. `.eh_frame` always ends in one zero
  terminator, as mold writes it, even without `crtend.o` to supply one.
  On every target an absolute personality or LSDA pointer to an import
  (non-PIC code's CIE) gets a canonical PLT entry or copy in an executable.
  As in lld, a PIE or shared library refuses an absolute `.eh_frame`
  pointer to anything that moves, and a shared library a PC-relative one to
  a preemptible symbol ("recompile with -fPIC"); GNU ld instead writes
  dynamic relocations into the read-only section (DT_TEXTREL in a library).
  On x86-64, the supported `.eh_frame` pointer relocations are 64,
  PC64, PC32, PLT32, 32, 32S and 16. GNU mode also supports GOTPCREL
  personalities through an ordinary GOT slot, including local symbols and
  loader-bound shared-library personalities; the addend adjusts the slot
  displacement, not its stored symbol address. Both personalities support
  PC16 two-byte PC-relative FDE pointers. Both modes check the encoding's
  actual range: [-32768, 32767] for signed fields and [0, 65535] for unsigned
  fields. GNU's broader bitfield check can corrupt signed pointers; LLD's
  signed check rejects valid unsigned ones. The unwind header indexes the
  address decoded from the emitted field, so it agrees with the unwinder.
  ld.lld mode continues to refuse GOTPCREL unwind fields, as LLD does.
  A reference to an input `.eh_frame`'s section symbol (crtbeginT's
  `mov $.eh_frame`) names the first record laid out at or after it.
- Section checks are ld's: overlapping load addresses of loaded sections
  are an error even where the run addresses are apart, and headers placed
  in the first segment must fit below its section at both addresses ("not
  enough room for program headers"). The script fuzzers run against ld on
  x86-64, AArch64 and RISC-V, comparing sections, segments and which
  scripts each linker refuses.
- A non-allocated section's reference to a discarded section (by a
  script's `/DISCARD/`, `--gc-sections` or a COMDAT group) is cleared as ld
  clears it: 0, or 1 in `.debug_ranges`, with an `--emit-relocs` record of
  type NONE. The exception is a reference into a discarded COMDAT copy of
  a debug section (gcc -g3's `wm4.*` `.debug_macro` groups): as in GNU ld,
  it names the same-named, same-sized member of the kept copy of that
  group, where 0 would name the first unit's own macros. Under `-r`,
  references to discarded group members go to the kept copy of the same
  group (by signature, not by section name). An allocated section's reference to a global whose section
  `/DISCARD/` removed is an error ("defined in discarded section"), as in
  GNU ld and lld; under `--noinhibit-exec` it is reported and the output
  is written anyway, as in GNU ld. Assembler temporaries (`.L`
  locals an `as -L` object carries) reach `.symtab` as in GNU ld: by default
  all but those in SHF_MERGE sections (none on RISC-V and LoongArch, whose
  backends drop them), none under `-X`, and every one, at its merged address,
  under `--discard-none`.
- glibc builds with bald, configures exactly as with GNU ld, and its test
  suite gives the same results. Behaviors
  matched to GNU ld along the way: `.preinit_array` (DT_PREINIT_ARRAY in
  executables, `__preinit_array_start`/`end`, refused in a DSO); an implicit
  linker script's assignments define symbols; any
  power-of-two `-z max-page-size` (unsigned C-style literals with an
  optional `+`; zero selects the default, as in GNU ld); a command-line shared library's strong
  unversioned undefined references extract archive members; on x86-64 an
  executable's function pointer in writable data to an import stays a
  symbolic dynamic relocation and a call gets a plain PLT entry (canonical PLT entries only
  for address-taking code; on i386, AArch64, RISC-V, LoongArch, ARM, s390x,
  SPARC, m68k and SH-4 a writable pointer is symbolic too, as in lld (but
  for GNU mode's RISC-V position-dependent executable, whose pointer to a
  library's IFUNC takes a canonical PLT entry, as in GNU ld: glibc would
  call the resolver plus a symbolic record's addend), and holds
  only its addend on the REL targets even when the import also has a PLT
  entry for calls), and a default-visibility IFUNC in a shared
  library is preemptible and exported as an IFUNC. Both personalities refuse
  an implicit canonical PLT address for a protected function, including on GNU
  backends that warn or silently permit the mismatch. Safe pointers stay
  symbolic, and calls keep an ordinary entry. LLD mode retains its explicit
  `--ignore-function-address-equality` waiver. Also: every note in a
  `.note.gnu.property` section counts; `-F` is `--filter` for ELF; `-z defs`
  allows weak and (in either order) `--unresolved-symbols=ignore-all`
  undefined references; a
  copy relocation against a library's protected variable is an error on every
  target, including GNU backends that only warn: split storage violates the
  library's local binding. LLD mode retains its explicit
  `--ignore-data-address-equality` waiver;
  `-z mark-plt` (DT_X86_64_PLT/PLTSZ/PLTENT, JUMP_SLOT addends naming the
  PLT entry, GLIBC_2.36 on libc); `-z start-stop-gc`; a shared library's
  own `.interp` gets PT_INTERP.
- An executable's PC-relative reference to a shared library's function that
  is not a call (x86-64 `lea f(%rip)`, or `extern char f[]` naming it) takes
  its address: the function gets a canonical PLT entry, as in lld, so the
  address is the library's own (GNU ld refuses it in a PIE). A direct
  reference to a library symbol with no type (`STT_NOTYPE`, e.g. a
  script-assigned one), which neither a PLT entry nor a copy can stand in
  for, is refused as by lld (GNU ld copies zero bytes); m68k and SH-4, which
  lld lacks, keep GNU ld's behaviour. A RISC-V PIE gives a call-only or
  GOT-addressed import an ordinary PLT entry, as GNU ld and lld do, so a
  `-Bsymbolic` library's function compares equal; a RISC-V non-PIE
  executable publishes every PLT entry, as GNU ld does.
- Every GNU ld 2.42 `-z` keyword is accepted and acts as in ld.
  `-z noreloc-overflow` turns a position-independent image's R_X86_64_32 to
  its own data into R_X86_64_RELATIVE, as ld does; against an interposable
  symbol (ld's symbolic R_X86_64_32) and with `-z pack-relative-relocs` it is
  refused. `--sort-section=name|alignment` sorts the input sections of
  each output section, or rewrites a script's input descriptions by ld's
  rule.
- An entry symbol nothing defines is ld's warning, not an error: a number
  is the address, an executable otherwise starts at `.text`, and a shared
  library has no entry. The warning is skipped, as in ld, for the default
  `_start` under a replacing script, and for a shared library unless `-e`
  named the symbol.
- `.sframe` (SFrame v2, from `as --gsframe`; x86-64, AArch64, s390x) is
  merged as in GNU ld: one table whose FDEs, those of the functions the link
  keeps (after `--gc-sections` and ICF), are sorted by address and relative
  to the section, with `PT_GNU_SFRAME`. The x86-64 `.plt` gets GNU ld's
  FDEs: one for its header, and one whose FREs repeat for every entry
  (none for a `-z retpolineplt` PLT, which GNU ld cannot write). `-r`
  merges the input tables into one in input order, zero-padded to the
  inputs' total size and with each FDE's relocation moved, as GNU ld does
  (ld.lld concatenates them, as do linker-script links); a final link
  merges a `-r` output's tables.
  A final link rejects inputs that cannot be merged safely. Discarded FDEs
  carrying NONE start relocations are omitted. An edit that
  changes an object's table relinks in full rather than patching.
- SHF_LINK_ORDER sections are ordered after the sections they point at (the
  `-fpatchable-function-entry` contract); the output keeps the flag and
  `sh_link`. `-r` keeps one such section per section pointed at, as GNU ld
  and lld do, so a later `--gc-sections` link still drops only dead entries.
  One goes with the section it points at when `/DISCARD/` takes that
  section, or when it lies outside the losing COMDAT copy it points at
  (GCC <= 10's `__patchable_function_entries`), as in GNU ld (lld reports
  the latter).
- SHF_EXCLUDE sections are dropped. A link-order section anchored to one is
  dropped in GNU final links and diagnosed in LLD mode; partial links preserve
  the association. LLD shared links can import a visible excluded definition;
  the output carries a real undefined dynamic symbol and relocation. GNU mode
  rejects live dangling references instead of GNU ld's shared-output zero binding. `.gnu.warning.SYM` is reported as a
  warning (not as ld.lld), not copied. Legacy `.ctors`/`.dtors` fold into the init/fini
  arrays. `-r` output keeps what a later link needs.
- Every allocated note lies inside a PT_NOTE, grouped as GNU ld groups them.
- `__start_SECNAME`/`__stop_SECNAME` are GC-aware and protected by default,
  so a shared library exports the ones it references.
  `-z start-stop-visibility=hidden` or `internal` keeps them local,
  `default` exports them interposable, and `protected` is the default, as
  in GNU ld. mold's `--start-stop` also
  defines them for non-identifier section names, dropping the leading dot and
  mapping other non-alphanumeric bytes to `_` (`__start_my_sec` for
  `.my.sec`); only identifier-named sections are kept alive by their markers.
  Linker-synthesized sections (`.got`, `.dynsym`, ...) get no markers.
  With `-z start-stop-gc`, marker references do not retain the selected
  sections, regardless of how many references occur. Bald deliberately omits
  GNU ld's repeated-reference retention of a first fragment; ordinary
  reachability, retained sections, and explicit roots still apply.
- `-u` roots a symbol for extraction and GC without requiring a definition;
  `--require-defined` fails if nothing defines it. `--undefined-glob=<pattern>`
  is `-u` over a glob. Explicit requests for identifier-section start/stop
  markers retain their sections even with `-z start-stop-gc`. Hidden and
  version-local markers do not root sections merely by appearing in a shared
  library; live references can still retain them under `-z nostart-stop-gc`.
- `--no-define-common` (and `INHIBIT_COMMON_ALLOCATION`) turns a shared
  library's common symbols into undefined imports with dynamic relocations;
  refused outside `-shared`, as in GNU ld.
- `--no-gnu-unique` writes `STB_GNU_UNIQUE` definitions as globals; the
  default keeps them.
- `--remap-inputs=<glob>=<file>` and `--remap-inputs-file=` rewrite input
  paths before opening (lld glob syntax).
- `--just-symbols`/`-R` imports another image's symbols (ELF32 or ELF64,
  either byte order) as absolute addresses, preserving ELF symbol type, size
  and visibility. Aliases retain the inherited type with their own zero size.
  As in GNU ld they are strong
  definitions: one replaces a weak or common definition, and the file's
  absolute (`SHN_ABS`) symbol beside an object's strong definition of another
  value is a multiple definition. A symbol of one of the file's sections
  leaves an object's strong definition in place (GNU ld lets the first on
  the command line win; bald always keeps the object's). Run as ld.lld,
  they only fill names the link leaves undefined, as lld does.
- Non-regular outputs (`-o /dev/null`, FIFOs, character devices) are written
  through a private temporary file and streamed into the path, never renamed
  over it; so is a path whose symbolic links pass through `/proc`
  (`/dev/stdout`, `/dev/fd/3`). An output that is a symbolic link to a
  regular file is replaced by the output and the file it names left alone,
  as GNU ld, gold, ld.lld and lld-link replace it. A link to no file is
  written through as GNU ld writes it, creating the file it names and
  keeping the link; links that loop are an error, as in GNU ld. Run as
  ld.lld or lld-link, bald replaces those links with the output too. The
  output keeps the name the command line gave it: a `--dependency-file`
  rule's target, a PE DLL's own name, and the relink cache's location.
- An input named by path (on the command line, in a `-T` linker script, or
  by `--just-symbols`) that is the existing output file, directly or through
  a symbolic link, is refused as GNU ld refuses it ("input file 'a.o' is
  the same as output file"), under the GNU-style drivers and for `-r` too.
  Run as ld.lld, lld-link or ld64.lld, bald links it as LLD 23 does: the
  inputs are read before the output replaces the name. A
  command-line input's own symbolic link of another name is caught in ELF
  links, by comparing the opened file's device and inode with the output's
  (no extra path lookups); other formats compare inputs named like the
  output. The entries of a script that is itself an input are not checked:
  GNU ld reads it only after opening the output. As in GNU
  ld, a `-l` search and a hard link to an input are not checked: the
  output replaces the name and leaves the input's bytes alone.

### Relocations and TLS (x86-64)

- GOTPCREL relaxation (`mov`→`lea`, `call *`→direct) with GOT fallback. An
  absolute symbol keeps its GOT slot in a PIE or shared library, as in mold;
  outside PIC its `mov` becomes `mov $imm32`, as in GNU ld (bald still
  reserves the slot, used when the value is too wide). A site whose target
  is out of `lea`'s ±2 GiB (medium-model data past 2 GiB) keeps the GOT load,
  as in lld: the layout is redone with slots for such targets. `--no-relax`
  turns GOT-load relaxation off, as in GNU ld and lld (TLS relaxations
  stay). gcc's large-model TLS GD/LD sequences (`movabs
  $__tls_get_addr@PLTOFF`, `call *%rax`) relax to IE/LE as in GNU ld.
- Large code model (`-mcmodel=large`): GOTPC64, GOTOFF64, GOT64, PLTOFF64, and
  GNU ld's GOTPCREL64 (the slot relative to the place) and GOTPLT64 (as GOT64),
  which lld 23 and Mold refuse. GOTOFF64 imports in executables receive COPY
  storage or a canonical PLT address, as in LLD. In shared libraries the
  target must bind locally (for example, hidden/protected visibility or
  `-Bsymbolic`); preemptible targets are refused, as by LLD, rather than
  binding them directly as GNU ld sometimes does.
- GOT32 (a slot's offset from `_GLOBAL_OFFSET_TABLE_`, signed 32-bit) and
  SIZE32/SIZE64 (the symbol's `st_size`). A SIZE-only weak reference does not
  retain an `--as-needed` library; with that provider dropped it has no
  dynamic SIZE record, and reads zero in GNU mode or the original size in
  ld.lld mode. A size the loader binds — a shared
  library's symbol, or a library's preemptible export — becomes a dynamic
  SIZE32/SIZE64 record with 0 in place, as in lld and GNU ld; against an
  executable's copy of a library symbol the record stays (lld), where GNU
  ld writes the copy's size. A PIE's weak reference nothing defines has
  size 0 in place in GNU mode (GNU ld) and a SIZE record in ld.lld mode
  (lld 23). SIZE32 is range-checked as signed, as in lld
  (GNU ld: unsigned). A `--defsym` alias has its own size zero, including
  through alias chains; SIZE relocations do not inherit its target's size.
- GNU mode refuses x86-64 `R_X86_64_8`/`16` in a PIE or shared library,
  even against an absolute constant, as GNU ld does. LLD mode permits an
  in-range absolute constant, as LLD does; non-PIC and partial links permit
  these fields in both modes.
- GNU mode links a few references GNU ld 2.44 refuses, with correct
  output (the value LLD writes): references to a global absolute symbol
  from a PIE (32-bit absolute words, SIZE and GOT forms; GNU ld: "can not
  be used when making a PIE object", "against absolute symbol ... is
  disallowed", on i386, ARM and ppc64 too), an x86-64 position-dependent
  executable's 32-bit absolute word naming a shared library's symbol (its
  copy or canonical PLT entry fits; GNU ld: "... making a PDE object"), and
  under `-z nodynamic-undefined-weak` a read-only PC-relative reference to
  an undefined weak symbol from a PIE or shared library, which is settled to
  0 at link time.
- TLS: LE/IE, GD/LD relaxed to LE, TLSDESC (`-mtls-dialect=gnu2`) relaxed to
  LE/IE, PT_TLS. Executable initial-exec access to its own thread-local
  becomes local-exec (`mov` to `mov $imm`, `add` to `lea`, or `add $imm` for
  `%rsp`/`%r12`), with no GOT slot. Local-exec TLS against a thread-local a
  shared library defines is refused on every target, as by lld ("relocation
  ... cannot be used against symbol"): its offset is the loader's to choose.
  Run as ld.lld, `--noinhibit-exec` can retain x86-64 shared-library
  `TPOFF32/64` fields for inspection: it warns, preserves their original
  bytes, and adds no dynamic relocation for them. GNU mode keeps these
  local-exec forms fatal. GNU ld 2.42 can write the `TPOFF64` form under
  `--noinhibit-exec` after an internal BFD assertion; bald does not reproduce
  that assertion path.
- Shared libraries use real dynamic TLS (DTPMOD64/DTPOFF64 `tls_index`,
  `__tls_get_addr` preserved) and are dlopen-safe; IE in a library uses
  TPOFF64 with DF_STATIC_TLS.
- APX (`R_X86_64_CODE_4_*`, `CODE_5_*`, `CODE_6_*`): REX2 `mov` forms relax
  like legacy ones (GOT load to `lea`, IE and TLSDESC to LE). EVEX forms keep
  their GOT slots; an EVEX TLS descriptor in an executable is refused, as in
  mold.
- A TLS (STT_TLS) reference resolved to a non-TLS definition, or a non-TLS
  reference to a TLS definition, from an object, COMMON, absolute symbol or
  shared library, fails the link as in GNU ld ("x: TLS reference in a.o
  mismatches non-TLS definition in b.o section .data"); lld (18.1.3 and
  23.1.1) accepts it.
  This holds on every ELF target. An untyped definition in a TLS section
  counts as TLS. An absolute TLS symbol already holds its module-relative
  offset, which both symbol tables preserve.
  Both personalities also reject merging TLS and non-TLS input sections
  into one output section, including under linker scripts and `-r`.
  GNU ld's permissive merge can alias an ordinary variable with unrelated
  storage; Bald checks the flags while packing the actual contributors.
- Text relocations: GNU-style links default to `-z notext`, as GNU ld and
  mold do. LLD-style links default to `-z text`, except on SH-4, which
  permits text relocations in either personality (see its section). Under
  `-z text`, a dynamic relocation
  (RELATIVE, symbolic, or i386 IRELATIVE) against a non-`SHF_WRITE` input
  section in a PIE, static PIE or shared library fails the link naming the
  site: "relocation R_X86_64_64 cannot be used against local symbol in
  read-only section; recompile with -fPIC, or pass -z notext to allow
  DT_TEXTREL" (lld's wording plus the way out). `-z notext` (or `textoff`)
  allows it and sets `DT_TEXTREL`/`DF_TEXTREL`; the last of `-z text` and
  `-z notext` wins; `--warn-textrel` reports a text relocation that
  `-z notext` let through. Static non-PIE executables and `-r` have no
  dynamic relocations and are unaffected, non-allocated sections are never
  checked, and an absolute `.eh_frame` pointer to anything that moves is
  refused even under `-z notext`, as in lld. Under `-z notext` a pointer
  word in a read-only section naming an import (or, in a PIC image, a weak
  reference the loader may bind) stays a symbolic text relocation, as one
  in writable data does, rather than a copy, a canonical PLT entry or a
  link-time zero: in ld.lld mode on every target, as lld does, and in GNU
  mode in a PIE or shared library on targets other than x86-64, as GNU ld
  does (a GNU-mode position-dependent RISC-V, ARM or s390x executable
  keeps one naming a library's protected object symbolic too, as lld does, where its
  other imports take a copy or canonical PLT entry: GNU ld 2.44 copies the
  protected object or gives the protected function a canonical entry,
  splitting it from the library's own). Under `-z text` such a weak-reference word is refused as a text
  relocation (where `-z notext` would keep it) rather than settled to 0, as
  the references do. GNU mode's `-z nocopyreloc` also keeps an
  executable's read-only word naming a library's object symbolic on x86-64
  and AArch64 (a function still takes a canonical PLT entry), and GNU mode
  refuses such a word naming a library's protected symbol (in an AArch64
  PIE too), as GNU ld refuses its copy. In ld.lld mode under `-z text`, an
  x86-64 executable's read-only `R_X86_64_SIZE32`/`SIZE64` naming an import
  takes its copy (or canonical PLT entry) and the size at link time, as lld
  does; GNU ld refuses it.

### Dynamic linking and symbols

- Dynamic and PIE executables: PT_INTERP, lazy PLT, GLOB_DAT/COPY
  (glibc alias sets honored), R_X86_64_RELATIVE, `.dynsym`,
  `--hash-style=sysv|gnu|both` (`.gnu.hash` sized and ordered as lld does),
  DT_NEEDED, DT_FLAGS_1, `-rpath` (DT_RUNPATH), `-E`/`--export-dynamic`.
  Run as GNU ld, an output with a dynamic section and no `-rpath` takes
  `LD_RUN_PATH` as its DT_RUNPATH (DT_RPATH under `--disable-new-dtags`),
  as written, as GNU ld does; ld.lld ignores it. GNU mode preserves an
  explicitly empty runtime path; LLD omits it. Repeated runtime paths retain
  GNU's colon-bounded deduplication and LLD's complete encounter order.
  As in GNU ld, `--export-dynamic` does nothing in a non-PIE executable
  without shared libraries (every `-static` one), which has no `.dynsym`:
  it roots nothing for `--gc-sections` and keeps no LTO definition. A
  static PIE honours it.
- Deliberate difference: a raw `ld -pie` with no `-dynamic-linker` and no
  shared-library inputs gets neither PT_INTERP nor (run as GNU ld) PT_PHDR.
  GNU ld 2.44 adds both, naming its built-in interpreter
  `/lib/ld64.so.1`, which does not exist on Linux, so its output cannot
  start ("required file not found"). Bald's is a static-PIE-shaped image
  (ET_DYN, PT_DYNAMIC, DF_1_PIE) that the kernel loads directly; it runs
  as-is when it needs no relocation or relocates itself, as static-PIE
  start-up code does. With shared-library inputs Bald names the target's
  glibc loader (`/lib64/ld-linux-x86-64.so.2` on x86-64) where GNU ld 2.44
  again writes `/lib/ld64.so.1`. Run as ld.lld, Bald writes no PT_INTERP
  without shared-library inputs either and keeps PT_PHDR, as LLD 23 does.
- The linker defines `__bss_start`, `_edata`, `edata`, `_end`, `end`,
  `_etext` and `etext` (without a SECTIONS script) wherever something names
  them, a linked shared library's definition included, and exports them:
  an executable those a library defines (a version script's `global:`
  can name them), a shared library those it references, as GNU ld and LLD
  23 do.
- An executable exports a definition a linked shared library defines or
  references, through the version script as any export: the script's node
  versions it and `local:` keeps it out (GNU ld refuses a `local:` one a
  library references). A library's reference to a definition
  `--exclude-libs` hides is an error unless `--allow-shlib-undefined`
  (GNU ld refuses it either way); an `--as-needed` library the link drops
  counts for neither. An executable's hidden or internal definition a kept
  library references is an error whatever `--allow-shlib-undefined` says
  (`hidden symbol `cb' in main.o is referenced by DSO`), as in GNU ld. Run
  as ld.lld, bald follows LLD 23: wherever it checks shared libraries'
  undefined references (see below), a strong, unversioned reference that
  no library on the line defines and that binds to a definition the
  output keeps out of `.dynsym` (hidden, internal, `local:`, or
  `--exclude-libs`) is reported as `non-exported symbol 'cb' in 'main.o'
  is referenced by DSO 'libl.so'`, for every library on the line, a
  dropped `--as-needed` one too, that it checks (one whose DT_NEEDED
  entries are all on the line), and only a warning under
  `--warn-unresolved-symbols` or `--noinhibit-exec`. Run as ld.lld,
  bald exports what a dropped library defines or references too, as lld
  does. For exports, a library on the line that a kept one names in
  DT_NEEDED counts as kept, as in GNU ld.
- Libraries a shared library needs: run as GNU ld, bald loads what a
  linked library names in DT_NEEDED and the line does not supply, as GNU
  ld does whenever shared libraries' undefined references are checked (an
  executable's default, a shared library's when asked for; never under
  `--allow-shlib-undefined` or for `-r`). It searches, in GNU ld's order, `-rpath-link`,
  `-rpath` (under `--sysroot`), `LD_RUN_PATH` when neither option is given
  and `LD_LIBRARY_PATH` (both only when the target is the host's), the
  needing library's DT_RUNPATH (else DT_RPATH) with `$ORIGIN` and `$LIB`
  expanded, the directories `/etc/ld.so.conf` lists, then the scripts'
  `SEARCH_DIR`s in GNU ld's order: a `-T` script's, a Debian-style GNU
  ld's default ones under the sysroot unless a `-T` (or `-dT`) script
  replaced the default script, then those of scripts read as inputs; `-L`
  directories are not searched. An entry with a `/` names the file: an absolute one is opened
  as written, a relative one under each directory. Like GNU ld it first
  passes over a library that needs no libc or another version of a
  library on the line, and looks for an entry once, for the first library
  the link keeps that needs it: what a dropped `--as-needed` library needs
  is neither looked for nor loaded, and does not stop a kept library's
  own search from finding another file. Unless `--copy-dt-needed-entries`
  brought it in (see below), such a library never binds
  the link's own references, extracts no archive member and gets no
  DT_NEEDED entry; an executable exports what it references, and
  `--no-allow-shlib-undefined` and `--exclude-libs` see its references
  and definitions once a kept library needs it. An entry found nowhere
  gets GNU ld's warning (`libl.so, needed by liba.so, not found (try using
  -rpath or -rpath-link)`), before any error the link reports and, as GNU
  ld gives it on every link, again on a null or patch relink; the
  references only it could answer are then reported. The files read, the paths probed and the directories an
  ld.so.conf `include` glob lists are inputs of the relink cache (a file
  added there sends the next link to a full one), and the two variables
  part of its argument identity. Run
  as ld.lld, bald loads none, as lld does.
- Past 65,279 output sections, `-r` and final links alike use extended
  section numbering: a `.symtab` symbol in a higher section says
  SHN_XINDEX and `.symtab_shndx` holds its index; `.dynsym`, which has no
  such table, says SHN_XINDEX alone, as lld writes it. `--gdb-index` and
  `--separate-debug-file` read and write such an image's numbering.
- Shared libraries (`-shared`): DT_SONAME, transitive DT_NEEDED, weak imports
  bound to 0. Exports are interposable by default (LD_PRELOAD and cross-DSO
  overrides behave as with GNU ld). `-Bsymbolic`/`-Bsymbolic-functions`
  (DF_SYMBOLIC) bind directly; `-Bsymbolic-non-weak[-functions]` leave weak
  definitions interposable, and `-Bno-symbolic` cancels an earlier one (the
  last wins, as in lld). The `-functions` forms bind only STT_FUNC, as in
  lld: an IFUNC stays interposable and is exported as an IFUNC, so its
  address agrees across modules (GNU ld binds it directly).
- Dynamic lists: `--dynamic-list`, `--dynamic-list-data`,
  `--dynamic-list-cpp-new`, `--dynamic-list-cpp-typeinfo`,
  `--export-dynamic-symbol[-list]`, with `extern "C++"` entries matched
  against demangled names. A library binds unlisted exports directly
  and keeps listed ones interposable; an executable adds exactly the listed
  symbols to `.dynsym`. This includes unlisted IFUNCs and thread-locals,
  which GNU ld leaves interposable (their records stay symbolic, so an
  executable's definition wins); bald binds them like every other unlisted
  name in both modes, as lld does.
- Symbol versioning: verneed/`.gnu.version` imports; `.symver` definitions
  (`@@` default and `@` non-default) exported under the base name with correct
  versym/verdef, an executable's `foo@@V` satisfying a shared library's
  plain `foo` reference (a COMMON `foo` merges with it like any other
  definition, a hidden reference to `foo` hides it, and a `--defsym foo=...`
  takes plain `foo` from it, as in GNU ld and lld), and an object's `foo@@V`
  defining `foo` for archive extraction too, so no member defining `foo` is
  pulled in beside it (GNU ld, lld); `--version-script` (filtering and
  verdef); linker-script
  `VERSION { ... }`. GNU dynamic outputs also emit each named version node
  as an unversioned, zero-valued `OBJECT GLOBAL ABS` symbol; `local: *`
  does not hide these version-name symbols. LLD 23 omits them. `--default-symver` versions every export the version
  script leaves unversioned with the soname (the script still hides what it
  hides). In GNU executables, every version-script node participates in
  base-name filtering of `.symver` definitions. In GNU shared libraries,
  the script reaches a `.symver` name only through the node it names: that node's `global:` patterns keep it and
  its `local:` patterns hide it, while `local: *` elsewhere does not (lld also
  never hides a `@@` default). `--no-undefined-version` counts `name@VER` and
  `name@@VER` definitions toward node VER's `name`. The plain `foo` that
  `.symver foo,foo@VER` leaves beside `foo@VER` (glibc's `compat_symbol`)
  folds into `foo@VER` whatever the script says, so only `foo@VER` is
  exported (as in GNU ld; lld also exports `foo@@V2` when the script binds
  `foo` to V2). A different definition of `foo` stays itself and keeps its
  callers; as in GNU ld it is made local when the script lists `foo` by
  name under VER (lld rebinds its callers to `foo@VER`). In GNU mode, an
  explicit `foo@VER` competes with an installed default-version alias; duplicate
  strong bodies are refused unless `-z muldefs` allows them. Invoked as
  `ld.lld`, they stay independent, as in lld. `--gc-sections` follows the
  final version bindings. `-r` folds
  nothing, as in GNU ld: a reference to `foo` stays undefined beside
  `foo@@VER` for the final link to bind. `extern "C++"`
  patterns match names as GNU ld's libiberty demangles them (`vtable for
  ns::A`, `non-virtual thunk to ns::B::f()`, `std::string`, `> >`), or the
  raw name when it does not demangle. A shared library's
  `.symver` definition must name a version its script declares, and a
  reference to `name@VER` that nothing provides is an error even when weak,
  and in a shared library even under `--unresolved-symbols=ignore-all` or
  `--warn-unresolved-symbols` (both as in GNU ld and lld); `-r` keeps it
  undefined for the final link.
- In executables and shared libraries, `.symtab` writes definitions with
  hidden or internal visibility, `_GLOBAL_OFFSET_TABLE_`, and globals a
  version script localizes as `STB_LOCAL` (before `sh_info`, keeping their
  visibility as lld does; GNU ld resets it to default, and keeps hidden
  symbols global unless they would have been dynamic). `-r` output keeps
  them global for the next link.
- In executables and shared libraries, `.symtab` lists undefined globals
  (imports, the undefined references a shared library keeps, undefined
  weak symbols and a relaxed-away `__tls_get_addr`) as `SHN_UNDEF`, as lld
  and Mold do: without a version suffix (GNU ld appends `@VERSION`), an
  import with a copy relocation defined at its copy and one with a
  canonical PLT entry valued at it, and a hidden undefined weak symbol
  local. `--retain-symbols-file` keeps only the imports it names, as in
  lld and Mold. An import only `--gc-sections`-collected code named is
  left out, as in GNU ld and lld; an undefined weak symbol only such code
  named is still listed, as in Mold (GNU ld and lld leave it out). GNU ld
  leaves undefined weak symbols out of static executables.
- A copy relocation's slot holds the largest object the library defines at
  the copied address (an array and its first element share one), and the
  COPY record names that object, whichever name the executable referenced,
  as GNU ld sizes its copy. lld sizes it by the referenced name.
  A shared library's absolute (`SHN_ABS`) symbol has no relocatable storage
  for a COPY: both personalities diagnose that demand. GOT references and
  pointer-sized symbolic dynamic relocations preserve the absolute address.
  Bald neither copies bytes from an arbitrary absolute address, as LLD
  does, nor substitutes GNU ld's zero-filled object at a different address.
- An executable's pointer in writable data to a shared library's object is
  a symbolic dynamic relocation, not a copy relocation, as in lld and GNU
  ld: a protected or size-less object can be pointed at, and the pointer is
  the library's own. Code (and read-only data) reaching an object directly
  still copies it, and a protected one is refused there.
- A symbol a linker script assigns is exported like an object's definition.
  One whose value moves with the image (assigned inside an output section,
  or from an address) is written to `.dynsym` in the section it falls in, so
  the loader relocates it, and an interposable one's GOT slot gets a
  GLOB_DAT; only a fixed value (`x = 0x1000;`) is `SHN_ABS`, as in lld.
  `--defsym name=value` (and a `--just-symbols` definition) is exported as
  `SHN_ABS` the same way, as GNU ld does. An assignment outside SECTIONS
  (`--defsym x=f+1` among them) gets the same type and section in `.symtab`
  and `.dynsym`. Under the GNU drivers these follow ld.bfd: the type of the
  one defined symbol the expression names, and absolute for arithmetic.
  Run as ld.lld, they follow ld.lld: a type only for a bare symbol, and
  `f + 1` placed in `f`'s section. Pointers to such a symbol are still
  relocated when its value moves with the image, as in lld; an expression
  both make absolute (`ABSOLUTE(...)`, `LOADADDR`, `MAX`/`MIN`, `SIZEOF`,
  `_start * 2`, `0 - _start`) is not relocated, as in ld and lld.
- A `--defsym` alias may name a symbol the linker makes (`a=__start_foo`,
  `__stop_foo`, `__ehdr_start`, `_end`, ...) though nothing else names it,
  and takes its value, as in GNU ld; a shared library exports it, as GNU
  ld and lld do, and `-r`, which makes no such symbols, refuses it (both
  refuse it). A bare-symbol alias inherits its target's visibility under
  the GNU drivers; run as ld.lld it keeps its own visibility, as lld does.
  An alias of a weak definition is GLOBAL, including for the
  `-Bsymbolic-non-weak` binding policies. Function-only binding uses its
  inherited function type too; LLD 23 can leave such an alias interposable
  because it assigns the type later. Under `--gc-sections` a
  `__start_`/`__stop_` target keeps the sections it bounds (GNU ld and lld
  refuse the link). An expression may read one too, as in GNU ld and lld
  (`--defsym top=_end+0x1000`, or a script's `n = (__stop_foo -
  __start_foo) / 8;`): `_end`, `end`, `_edata`, `edata`, `__bss_start`,
  `_etext`, `etext`, `__ehdr_start`, `__executable_start`, the
  init/fini/preinit array bounds and `__start_`/`__stop_` of an output
  section, each worth what the finished image gives the name itself; such a
  read keeps no section under `--gc-sections`, as in GNU ld. An alias of a COMMON is the
  COMMON's one slot (under `-r`, the one `-d` gives it) and an OBJECT in
  `.symtab` and `.dynsym`, and an alias of a weak definition is GLOBAL,
  under `-r` too (GNU ld and lld). Every alias has size 0 there, as in GNU
  ld and lld, not its target's size. An alias that replaces an input's own
  definition of its name also gets size 0, as in lld (GNU ld keeps that
  definition's size).
- `-z relro`, `-z now` (PT_GNU_RELRO, in static executables too, with the TLS
  template `.tdata` leading the region as in GNU ld and lld), `--build-id`
  (`sha1`/`tree` 20 bytes, `md5` and `uuid` 16, `fast` 8 as in lld, `0x...`,
  and `sha256` a real SHA-256 as in mold; another style is an error in the
  ld.lld personality, and in the GNU one a warning that omits the note, as
  in GNU ld),
  `-z defs`/`--no-undefined`, `-init`/`-fini`, `-z max-page-size`.
- Under `--gc-sections` a name only collected code referenced is no import:
  it stays out of `.dynsym`, and an `--as-needed` library nothing live uses
  is not needed (lld; GNU ld drops the symbol but keeps the library).
  A call a relaxation dropped from live code (an executable's
  `__tls_get_addr` after general- or local-dynamic TLS relaxes to
  local-exec) still counts, as in GNU ld and lld.
- GNU-style, a kept shared library's strong reference makes an
  `--as-needed` library after it that defines the name needed, unless a
  kept library names it in DT_NEEDED; the referrer's own dependencies,
  missing or found only through its runpath, do not matter (GNU ld).
  Run as ld.lld, only the link's own references make one needed, as in
  LLD 23.
- Weak references alone do not make an `--as-needed` library needed; when
  nothing else does, they stay unbound as if nothing defined them, and a
  weak `name@VER` only that library provides is an error (GNU ld and lld).
- Undefined weak references generally stay in the loader's `.dynsym`; a
  word in writable data naming one is a
  symbolic relocation the loader fills, as in lld (ppc64's `.toc` words for
  crtstuff's `_ITM_*` hooks among them). An i386, x86-64, RISC-V or LoongArch
  position-dependent executable is the exception: there the words and code
  that name one take 0 (plus the addend) with no dynamic relocation, and
  only GOT entries and calls stay the loader's, as in GNU ld and LLD 23.
  GNU-mode x86-64/i386 PIEs also settle data-only undefined weak names to
  zero plus the addend and omit their dynamic symbols and relocations;
  a GOT or PLT reference makes the same name loader-bound instead.
  (glibc's RISC-V loader would leave a symbolic record's word 0). `-z nodynamic-undefined-weak` resolves them to
  zero (mold's executable default); `-z dynamic-undefined-weak` explicitly
  requests loader binding. In ld.lld mode, a PIE with an interpreter but no
  DSO inputs instead resolves undefined weak references to zero by default,
  as LLD 23 does. Offered DSOs count even if `--as-needed` drops them, and
  shared output still allows loader binding. Explicit weak-binding options
  override this ld.lld-mode default.
- Undefined references: error by default; warning under
  `--warn-unresolved-symbols` (a shared library's too); written anyway
  under `--noinhibit-exec`. gold's `--weak-unresolved-symbols` makes a reference nothing
  defines weak: no error, 0 in a static image and a weak undefined `.dynsym`
  entry for the loader in a dynamic one, as gold writes it. `--unresolved-symbols=ignore-all` and
  `ignore-in-shared-libs` waive the check of the shared libraries' own
  references; of those and `--(no-)allow-shlib-undefined` the last given
  decides it, as in GNU ld. `-z defs` instead yields to
  `--unresolved-symbols=ignore-all` given anywhere (GNU ld lets the later
  of the two win).
  `--fatal-warnings` turns warnings into failure with no output.
  `--no-allow-shlib-undefined` is the executable default; given last (or
  an `--unresolved-symbols` mode that reports shared libraries'
  references), it checks a `-shared` output's libraries too, as in GNU ld,
  whose own undefined references stay allowed. It checks the
  libraries loaded for DT_NEEDED too (see above). A reference that asks
  for a version (`lfun@V2`) wants a definition of that version, a
  library's or an object's `.symver` one: as in GNU ld, an unversioned or
  other-version definition is reported (`undefined reference to
  `lfun@V2'`), and so is the program's plain definition. Run as ld.lld,
  bald checks such a reference, as LLD 23 does, only when the library its
  version comes from is on the line. Run as ld.lld, the check covers
  every library on the line, a dropped `--as-needed` one too, whose
  DT_NEEDED entries all name libraries on the line, as LLD 23 does: it
  loads nothing for DT_NEEDED (not through `-rpath-link` either), so a
  library needing one the line lacks is not checked, while any library on
  the line answers the checked ones' references. It warns rather than
  fails under `--noinhibit-exec`. A name `-u` leaves undefined is not
  reported against a library that needs it (except under `--gc-sections`),
  as in GNU ld; lld reports it. `--error-limit=N` caps error lists.
- Loader flags: `-z nodelete`, `nodlopen`, `interpose`, `initfirst`,
  `global`, `nodefaultlib`, `nodump`, `loadfltr`, `origin` (DF_ORIGIN and
  DF_1_ORIGIN), `stack-size=N`, lld's `nognustack` (no PT_GNU_STACK at all);
  `--audit`, `--depaudit`, `--filter`,
  `--auxiliary`. An unrecognized `-z` keyword is reported.
- `-z execstack-if-needed` (mold): the stack is executable only if an input's
  `.note.GNU-stack` requests it, without a warning. A later `-z noexecstack`
  does not undo it; `-z execstack` still forces it.
- `.note.gnu.property` merging (CET IBT/SHSTK AND-merged; x86 ISA/feature
  "needed" OR-merged; "used" OR-merged but, as in GNU ld, kept only when
  every input has it; AArch64 BTI, PAC and GCS under
  [AArch64 ELF](#aarch64-elf)) with
  PT_GNU_PROPERTY, 12-byte entries on ELF32. An IBT output gets landing pads
  at every linker-made branch target: mold's x86-64 PLT (`endbr64; mov
  $n,%r11d; jmp *slot`, 32-byte PLT0, lazy slots enter through PLT0), the
  matching `endbr32` i386 PLT, and padded IFUNC stubs. `-z ibt`/`-z shstk`
  force the bits, `-z force-ibt` (lld) forces IBT and warns about each input
  lacking it unless `-z cet-report` reports it, `-z ibtplt` requests the pads only,
  `-z x86-64-baseline|v2|v3|v4` add ISA-needed bits, and
  `-z cet-report=warning|error` names inputs lacking IBT or SHSTK.
  GNU x86-64 IBT outputs also carry local `name@plt` symbols for binutils
  and debugger lookup, subject to symbol stripping and retention options.
  `-z rewrite-endbr` (x86-64 and aarch64) turns `endbr64`/`bti c` into NOP at
  the head of global functions only called directly (not address-taken,
  exported, loader-entered or veneer-entered).
- In GNU mode, `-z memory-seal` adds `GNU_PROPERTY_MEMORY_SEAL` to
  `.note.gnu.property`; `-z nomemory-seal` cancels it. The last option wins.
- `-z retpolineplt` (lld's Spectre v2 mitigation, x86-64 and i386; ignored
  elsewhere, as in lld) writes lld's retpoline PLT: x86-64's 48-byte header and 32-byte lazy entries (`mov slot(%rip),%r11; call
  thunk`, lazy slots at the entry's `push`), its `-z now` form (32-byte
  thunk header, 16-byte entries, slots left zero), and i386's PIC (`%ebx`)
  and absolute forms, which always bind lazily. IFUNC stubs (bald's `.iplt`,
  not lld's) load their slot into `%r11` (i386: `push %eax`, load into
  `%eax`) and jump to a 32-byte retpoline thunk after the stubs, keeping
  their `endbr` in an IBT output. It outranks the IBT PLT (`-z ibtplt`,
  IBT-marked inputs), as in lld, whose output then keeps the IBT mark;
  `-z force-ibt` and `-z ibt` are refused with it, as lld refuses
  `-z force-ibt`, and so is `-z mark-plt`, whose glibc rewriting would put
  indirect branches back. (lld 18 given IBT-marked inputs also writes an
  unused all-zero `.plt` and moves the retpoline entries to `.plt.sec`;
  bald writes the plain retpoline `.plt`.)
- `-z pack-relative-relocs` sizes `.relr.dyn` as lld does: when its own
  growth moves the sites it encodes so that they need more words, the image
  is laid out again with the larger section, which never shrinks; an encoding
  left shorter is padded with bitmap words that relocate nothing.
- `--use-android-relr-tags` uses Android's pre-standard RELR tags and section
  type. `--android-memtag-mode=<sync|async|none>`, `--android-memtag-heap` and
  `--android-memtag-stack` (spellings LLD 23 no longer accepts) write
  `.note.android.memtag` on their own. In ld.lld mode LLD 23's spellings
  work as in LLD 23: `-z memtag-mode=<none|sync|async>` (last wins),
  `-z memtag-heap` and `-z memtag-stack` give a dynamic AArch64 output
  DT_AARCH64_MEMTAG_MODE (1 for async), `_HEAP` and `_STACK`, and with
  `--android-memtag-note` (which a later `--no-android-memtag-note` does not
  cancel) an AArch64 image, not a `-r` output, gets LLD's note, placed after the build ID and before `.note.package`, as LLD
  orders them. Without a mode (or with `none`) each switch is a warned no-op,
  with LLD's wording. GNU ld 2.44 has no memory-tagging options, so
  `-z memtag-*` stays an ignored keyword there. (LLD 23 crashes writing a
  dynamic executable's tags; Bald writes them, and its shared libraries'
  tags match LLD's.)

### Debug information

- GNU links merge `.ctf` inputs in native Rust, including partial
  (`-r`) links; no runtime libctf library is required. The merger deduplicates
  recursive types and preserves conflicting definitions in compilation-unit
  child dictionaries. It reads CTFv1/v2 and GNU CTFv3 dictionaries in either
  byte order (wire versions 1, 3 and 4), including zlib-compressed dictionaries
  and GNU archives. It emits uncompressed GNU CTFv3 (preamble version 4).
  Output symbol/type indexes use internal strings and remain independent of
  ELF symbol order. Input type bindings are retained, including bindings GNU
  drops when filtering against final dynamic symbols; distinct variable-only
  metadata is retained too. Enum descriptors use the CTF data model's int size;
  narrow enum bitfields retain their slice encodings. Archives
  support a parent and its children; nested parents, incompatible data models,
  unsupported formats (including the rare upgraded-v1 wire version 2) and
  malformed metadata produce diagnostics. Aggregate limits bound expanded
  metadata/output to 256 MiB, types to 1,000,000,
  references to 8,000,000, string bytes to 128 MiB and dictionaries to 65,536.
  Large links can set positive decimal budget overrides with
  `BALD_CTF_MAX_BYTES`, `BALD_CTF_MAX_TYPES`, `BALD_CTF_MAX_REFERENCES`,
  `BALD_CTF_MAX_STRINGS` and `BALD_CTF_MAX_DICTIONARIES`. Byte budgets are in
  bytes, including expanded compressed input. Type/reference/string budgets
  count all inputs before deduplication; raising a budget permits greater
  memory use. For example, `BALD_CTF_MAX_TYPES=2000000` permits two million
  input types while keeping the other defaults. Type counts must remain below
  2,147,483,648, as required by the wire type ID space.
- Non-alloc sections (`.debug_*`, `.comment`) are emitted. SHF_COMPRESSED
  (`-gz` zlib/zstd) and legacy `.zdebug` inputs are decompressed, under `-r`
  too (the output is compressed again only for `--compress-debug-sections`). `-S`/`-s`
  strip: under `ld`, every section BFD calls debugging (`.debug*`,
  `.zdebug*`, `.line*`, `.stab*`, `.gnu.linkonce.wi.*`, `.gdb_index`);
  under `ld.lld`, `.debug*` only. gold's `--strip-debug-gdb` keeps only the debug sections gdb 7.4
  read (`.debug_abbrev`, `.debug_addr`, `.debug_frame`,
  `.debug_gdb_scripts`, `.debug_info`, `.debug_line`, `.debug_loc`,
  `.debug_macinfo`, `.debug_macro`, `.debug_ranges`, `.debug_str`,
  `.debug_str_offsets`, `.debug_types`), as gold does (with `--gdb-index`, a
  DWARF 5 unit whose ranges were in the dropped `.debug_rnglists` gets no
  address-table entries, where gold, reading its inputs, still lists them); `--strip-debug-non-line`, which rewrites
  `.debug_info` down to line-table units, is refused.
- `--compress-sections=<glob>=<zlib|zstd|none>` generalizes
  `--compress-debug-sections` to any non-allocated section; the last matching
  rule wins. Both apply to `-r` output too, as in GNU ld and lld; a section
  is kept compressed only if that makes it smaller. Dead code's addresses in
  `.debug_ranges` and DWARF 4 `.debug_loc` become 1 (lld), elsewhere 0. lld's
  `-z dead-reloc-in-nonalloc=GLOB=VALUE` picks the value for the non-allocated
  sections GLOB matches (the last matching rule wins; a 32-bit field holds
  the value truncated), as in lld.
- Both compression options work under `--incremental`, including `-r`.
  Structural relinks reuse unchanged compression shards by their fully
  relocated contents and codec settings. Changed shards are recompressed;
  ELF compression headers and section geometry are rebuilt. Sections below
  8 KiB use direct compression to avoid cache I/O overhead. Cached streams
  may reference proven input bytes instead of duplicating literal payloads.
- `--debug-names` merges compiler-provided DWARF 5 `.debug_names`
  indexes, coalescing names and abbreviations, rebasing CU indices (and
  widening their fields), and updating parent-entry references. It works
  with compression, `--gdb-index`, and separate debug files; the last
  `--debug-names`/`--no-debug-names` wins. It does not generate an index
  from ordinary DWARF. As in lld, DWARF64 indexes and `-r` are refused;
  type-unit indexes are refused explicitly. Unicode names retain the
  compiler's case-folded hashes; hashless tables support ASCII names.
- `--gdb-index` builds `.gdb_index` from the final image's DWARF. It matches
  `gdb-add-index` output (DWARF 3–5, type units, `--gc-sections` range lists,
  large C++ builds).
- `--separate-debug-file[=FILE]` writes DWARF to its own file linked by
  `.gnu_debuglink`, equivalent to `objcopy --only-keep-debug`,
  `--strip-debug` and `--add-gnu-debuglink` in one pass. As with
  `strip --strip-debug`, the program file's `.symtab` loses the symbols of
  the sections it drops (`--emit-relocs` and `-r` section symbols), and a
  section group left with no members goes too; the other symbols, and the
  relocations and groups that index them, follow to their new indices.
- Both debug rewriters support ELF32 and ELF64 in either byte order.
  DWARF and ELF fields follow the target byte order; `.gdb_index` stays
  little-endian as its format requires, and the debug-link CRC follows
  the executable's byte order.

### Identical code folding and ordering

- `--icf=all|safe` folds executable sections by content, relocation and
  unwind-rule equivalence (FDEs compared without their trailing
  `DW_CFA_nop` padding, paired by their offset in the section, and with the
  LSDA and personality they name), verifies final classes and drops
  duplicate FDEs; `all` also folds read-only data, and either mode folds
  `.data.rel.ro` (RELRO, read-only once relocated) as lld does. As in lld, a section's
  address is significant when any input's `SHT_LLVM_ADDRSIG` names a symbol
  in it, when an input without that table names one, or when it defines an
  exported symbol; a table whose `sh_link` is not the symbol table (`ld -r`,
  objcopy) counts as none, with lld's warning under `safe`. `safe` folds no such section; `all` may merge address-significant
  functions but not data, unless `--ignore-data-address-equality`. Off by
  default. `--print-icf-sections`
  reports folds; `--keep-unique` excludes a section. As in Mold, `.symtab`
  omits symbols defined in a folded section (the kept copy's symbols name the
  address); `--emit-relocs` keeps them, since its relocations index
  `.symtab`.
- `--symbol-ordering-file` places the sections defining listed symbols first
  in their output section, matching lld's order. `--warn-symbol-ordering`
  reports names nothing defines. In the `ld.lld` personality, unlisted
  sections retain their call-graph-profile order, as in LLD 23. The option
  cannot be combined with `--call-graph-ordering-file`.
- `--call-graph-profile-sort` (default on, as in lld) clusters
  `.llvm.call-graph-profile` edges with C³ (`=hfsort`) or lld's
  Cache-Directed Sort (`=cdsort`), producing lld's order for either, ties,
  self-calls and zero weights included. The last `--call-graph-ordering-file`
  supplies edges instead of the objects' profiles, including when the file is
  empty. `--print-symbol-order` writes the profile order before any explicit
  prefix, in `--symbol-ordering-file` form. Bald writes it for both algorithms.
- gold's `--section-ordering-file` lists input section names (globs allowed):
  the sections a line names, exactly or else by the first glob that matches,
  follow the unnamed ones in their output section, in the order of the lines,
  as gold lays them out.
- `--reverse-sections` and `--shuffle-sections[=SEED]` perturb input order
  within output sections, except constructor arrays, `.eh_frame` and
  `.init`/`.fini`. A seed reproduces its layout. lld's
  `--shuffle-sections=GLOB=SEED` moves only the input sections the glob
  names, among their own places (`-1` reverses them); repeated, each rule
  applies in turn. Seed 0 is a fixed seed, not lld's random one, and the
  permutation is bald's own.

### Linker scripts

`-T`/`--script` supports the language GNU ld's own default script
(`ld --verbose`) uses; programs linked with that script run.

- `SECTIONS`: load address, input-section selection and cross-object ordering
  (`*(.text.hot) *(.text)`), `.` arithmetic, `ALIGN`, symbol assignment,
  `KEEP`, `EXCLUDE_FILE`, `*(COMMON)`, `(NOLOAD)`, `ONLY_IF_RO`/`ONLY_IF_RW`,
  `/DISCARD/`, and `SPECIAL` (GNU's ppc32 scripts describe `.got` and `.plt`
  once per PLT ABI; as ld does for the secure PLT, the first pair is kept). `INSERT AFTER/BEFORE` adds sections to bald's default layout;
  each INSERT moves the commands since the previous one, in one script or
  across several `-T` scripts, as in GNU ld. A custom anchor defined only
  by the group being moved is an error, even if that description is empty.
  An exact default-layout description or another group can supply the anchor.
  INSERT scripts ahead of a
  script with a full `SECTIONS` command insert into its layout instead,
  and may name its `MEMORY` regions and `PHDRS` segments.
- A file an input description names without wildcards (`foo.o(.text)`) is
  loaded when the command line lacks it, found as named or in the `-L`
  directories, with the input modes in force at the end of the command line, as
  in GNU ld; a name found nowhere is an error, as in GNU ld.
  `archive:member`, `archive:` and `:member` select members as GNU ld does. A thin
  archive's member is known by the path it is opened by, the archive's
  directory joined to its stored name (`sub/deep/f.o` for `deep/f.o` in
  `sub/libt.a`), so patterns, maps and diagnostics use that path.
- Sorting as GNU ld sorts: `SORT_BY_NAME`, `SORT_BY_ALIGNMENT`,
  `SORT_BY_INIT_PRIORITY` (`.ctors.N`/`.dtors.N` count down from 65535),
  `SORT_NONE`, `REVERSE`, and their two-level nestings; `SORT(*)`/`REVERSE(*)`
  order the files, by archive then member name, before the sections in each.
- Numbers as GNU ld reads them: `0x`/`$` hex, a leading `0` for octal,
  the `h`, `o`, `d`, `b`, `x` radix suffixes and `K`/`M` multipliers.
  An unquoted hexadecimal-digit word with a radix suffix is a number even
  when it starts with a letter (`abch` is 0xabc; `add` and `cab` are 0).
  Quote such a word to use it as a symbol. An octal literal with an 8 or 9 in it (`019`) is an
  error rather than ld's value of its leading octal digits (1).
- `ASCIZ "string"` (ld's `\n`, `\r`, `\t` and octal escapes) and
  `LINKER_VERSION`, which writes `bald <version>` when
  `--enable-linker-version` precedes the script and nothing otherwise, as in
  ld. `-r` writes data commands and fill patterns too.
- `MEMORY`, `> region`, `AT> region`, `AT(...)`, `ALIGN_WITH_INPUT`,
  `LOADADDR`, `ORIGIN`/`LENGTH`, `REGION_ALIAS`. Load addresses follow ld's
  rules: a section with no `AT`, `AT>` or address that names the same
  region as the one before it (`>`, or `AT>` alone, which also sets where it
  runs; not a region its attributes pick) inherits its load region, and otherwise keeps
  the address-to-load-address difference of the last section in its region,
  rounded up to its alignment. A script of `MEMORY` without `SECTIONS`
  lays the image out as an empty `SECTIONS` would, each section in the
  region its attributes pick, which is GNU ld's layout under `-T`; read as
  an input file it does the same, where GNU ld applies its default script
  in those regions (so it loads the headers and puts `.note.*` first).
  Each allocated section leaves its region's counter at its end, even
  below where it was (`OVERLAY` members at the furthest). Sections
  starting at one address are overlays to ld, written with `OVERLAY` or
  not, and switch off its address-overlap check.
  A region declared twice is GNU ld's warning:
  the later `ORIGIN` and `LENGTH` apply, and both attribute lists (lld
  refuses the script). Region and alias identities carry across separately
  opened scripts, including nested input scripts. GNU reads explicit `-T`
  declarations before positional inputs; LLD keeps their input positions.
  Section `TYPE` expressions can read these regions and aliases. GNU uses
  final region declarations and page constants; LLD evaluates at the parser
  phase. Region-dependent TYPE/FILL queries reject cycles and nesting beyond
  32 queries. Region expressions depending on script symbols remain unsupported
  in `TYPE`.
- `PHDRS` (`FILEHDR`, `PHDRS`, `FLAGS`, `:name`, `:NONE`). As in GNU ld, a
  declared LOAD lays its sections out in the file by load address
  (offset = p_offset + lma - p_paddr) whatever their addresses, so one may
  span a gap or hold `OVERLAY` members, and its memory size runs by load
  address too; the LOADs go in the file by load address (the one holding
  the file header first), whatever order `PHDRS` declares them in. An
  allocated section in no LOAD (`:NONE`, or only a
  PT_NOTE) goes in the file past the loaded image, at an offset congruent
  to its address, with ld's "allocated section not in segment" warning;
  a PT_LOAD with `FILEHDR` or `PHDRS` after one without is GNU ld's
  error (ld.lld, and bald run as `ld.lld`, lay it out);
  `BYTE`/`SHORT`/`LONG`/`QUAD`
  and `=fill`; `DATA_SEGMENT_ALIGN`/`DATA_SEGMENT_RELRO_END`/`DATA_SEGMENT_END`.
- A script that splits RELRO sections into several runs gets one
  PT_GNU_RELRO, not lld 23's one per run: runs separated only by read-only
  data share a header, and otherwise only the first run is protected. glibc
  honours a single PT_GNU_RELRO either way.
- `OVERLAY` with `__load_start_*`/`__load_stop_*`. Each member that needs
  range-extension thunks or erratum stubs (Cortex-A53, Cortex-A8 and the
  other 32-bit ARM fixes) gets its own, as in GNU ld, and its branches go to
  them though the members share addresses.
- lld's `OVERWRITE_SECTIONS`: each description replaces the `SECTIONS`
  description of its name, in place, or joins the built-in layout when there
  is no `SECTIONS` command. Unmatched descriptions in a `SECTIONS` script
  are placed as orphans using lld's section-rank proximity rule; their
  addresses, data commands and symbols are evaluated at that position.
  Overwrite input patterns take precedence over ordinary `SECTIONS` patterns,
  and inputless overwrite descriptions inherit allocation and write flags.
  Run as `ld.lld`, so does any description whose body is only data commands
  (`.data2 : { LONG(1) }` after `.bss` is writable), as in lld.
- `INPUT_SECTION_FLAGS`, `INCLUDE`, `ENTRY`, `INPUT`/`GROUP`, `STARTUP`,
  `SEARCH_DIR`, `OUTPUT`, `EXTERN`, `PROVIDE[_HIDDEN]`, `ASSERT`, `VERSION`,
  `LD_FEATURE("SANE_EXPR")`.
- Expressions follow GNU ld's section model: a value is a number, an
  absolute address or an offset into an output section, and inside a
  section a number is an offset into it (`x = 0x10;` in `.data` is `.data`
  + 0x10). Symbols get the section ld gives them, constant subexpressions
  fold as ld's parser folds them, comparisons are unsigned, `/` and `%`
  signed, and `ALIGN` takes any alignment. A name read above the assignment
  that defines it has its final value. The location counter starts at 0,
  and a 32-bit output truncates script values to 32 bits as ld writes them
  (the vDSO's `vvar_start = . - 4 * PAGE_SIZE`). Expression functions include
  `LOG2CEIL`, `NEXT` and `BLOCK`.
- `FORCE_GROUP_ALLOCATION` and `--force-group-allocation` make a `-r` output
  place the surviving COMDAT group members as ordinary sections, with no
  SHT_GROUP or SHF_GROUP left, as GNU ld does; a final link allocates groups
  anyway.
- Orphans (sections a replacing script does not name) are placed as ld's
  `place_orphan` places them: with their own names, after the script's
  section of their class (`.text`, `.rodata`, `.data`, `.bss`, `.tdata`,
  `.interp`) or else the last one whose flags and type match, past that
  section's symbol assignments but before an assignment to `.`, and in the
  memory region of the section they follow. A description that only moves
  `.` (`.stack : { . += 0x40; }`) has no flags yet then, so none follows
  it. A loadable section left with no
  region once `MEMORY` declares some is ld's "no memory region specified"
  error, and thread-local sections split by others are ld's "TLS sections are
  not adjacent".
- LOAD segments break where ld's do (by load address: a changed
  address-to-load-address difference, a change of `MEMORY` region, a
  skipped page, loaded bytes after
  NOBITS, and off a shared page code meeting non-code under
  `-z separate-code` — ld's default on x86 — or writable after read-only),
  including ld's separate header segment when code comes first. In ld.lld
  mode a change of permissions breaks them as in lld (code joins read-only
  data under `--no-rosegment`, and the headers join code only then) and a
  skipped page does not. Every segment's `p_paddr` follows its sections'
  load addresses.
- A section whose address an expression gives (`.data 0x3001 :`,
  `.data ALIGN(4) :`) starts exactly there, as in ld: only a `: ALIGN(n)`
  moves it, its contents align against the address with padding inside the
  section, and `sh_addralign` is the largest power of two the address allows.
- `-r` links walk the script too: described sections take the location
  counter's address (orphans 0), bodies align against it, and the script's
  symbols are defined in the output.
- The linker's own sections (`.plt`, `.got`, `.got.plt`, `.rela.plt`,
  `.dynamic`, `.note.gnu.build-id`, `.eh_frame_hdr`, ...) are input sections
  a pattern can claim, as in ld: `.text : { *(.text) *(.plt) }` puts the PLT
  inside `.text` with no header of its own, and the kernel's
  `.notes : { *(.note.*) }` gathers its build ID. Output sections left empty
  are dropped, their symbols moving to a neighbour as ld's
  `_bfd_nearby_section` moves them: the allocated section kept before or
  after in the script, the later one when it is writable data (or the
  symbol's address reaches it), never an absolute value.
  In a description of their own name, script symbols and data commands take
  their place around them (`.eh_frame : { __eh_start = .; KEEP(*(.eh_frame))
  __eh_end = .; }`). The rebuilt `.eh_frame` records go where their pattern
  stands, after inputs placed ahead of them as in ld; every other linker-made
  section's contents go first in a section of its name, behind only its
  leading symbols, where ld puts them where the pattern stands (its `-z now`
  script's `.got : { *(.got.plt) ... *(.got) }` leads with the PLT slots).
- Input sections named like a section the linker makes (`.plt`, `.got`,
  `.dynsym`, `.interp`, `.note.gnu.build-id`, ...) go, without a script,
  into that output section after the linker's contents, as GNU ld takes
  them.
- Mergeable inputs (SHF_MERGE strings and constants) a script places are
  merged as ld merges them: per output section and class (flags, entry
  size, alignment), in input order, into one block where the script put the
  first input of the class, with duplicates kept once and a string ending
  another kept as its tail (run as ld.lld, only at `-O2`, as in lld).
  Orphans and code sections merge too.
- Without a script, string inputs are deduplicated but never stored as
  another string's tail, though GNU ld always does that and lld does at
  `-O2`. A deliberate difference: on a 62 MB debug C++ link it saved 0.6%
  of `.debug_str` and nearly doubled lld's link time.
- Inputs load in ld's order: a `-T` script ahead of some inputs loads the
  files its specs name literally (`crt0.o(.text)`) before them, which
  orders wildcard matches and merging by that load order.
- A section that places nothing and whose assignments add no bytes is not
  allocated, as in ld: at a fixed address it keeps that address, and the
  next section without one continues where the location counter was.
- `NOCROSSREFS` is enforced, including the one `OVERLAY` implies.
- ELF `-m` emulations constrain machine, class and byte order; without native
  object/DSO evidence they select the output target. Contradictory inputs are
  refused. `OUTPUT_FORMAT` class conversions (including x32) are not implemented.
  A three-name format uses its default unless `-EB`/`-EL` selects an alternate.
  Like LLD, Bald applies the final explicit endian flag to script constraints;
  BFD instead processes `-T` at its argv position, so a later endian flag can
  leave BFD's earlier format selection unchanged.
- `OUTPUT_FORMAT` for another machine is refused. `CREATE_OBJECT_SYMBOLS`
  places nothing, as GNU ld's ELF output shows. `TARGET(binary)` reads the
  files the script's later `INPUT` and `GROUP` entries name as `-b binary`
  does, until a `TARGET` naming an ELF format (or `default`); GNU ld also
  applies it to the command line's later inputs, bald only to the script's.
- GNU ld's default scripts for every output kind (`ld --verbose` with
  `-pie`, `-shared`, `-static`, `-z now`, ...) link programs that run on
  x86-64, i386, AArch64 and RISC-V. Under a `-z now` script's
  `.got : { *(.got.plt) *(.igot.plt) *(.got) *(.igot) }` the GOT's own
  slots come first and `.got.plt` after them (ld puts `.got.plt` first). A
  script's `__global_pointer$` is the gp riscv relaxation measures from.
- A script given as an input file rather than with `-T` (an implicit
  script) adds to the link as in ld: `INPUT`/`GROUP` files, `ENTRY` (unless
  `-e` names one), `EXTERN` as `-u`, `SEARCH_DIR` for the libraries it names,
  `INCLUDE` (found next to it, then in the `-L` directories),
  and its assignments outside `SECTIONS`, `PROVIDE` and expressions over the
  link's symbols included, as top-level script assignments: like a `-T`
  script's, an absolute one may be reached PC-relative from a PIE.
  GNU ignores `OUTPUT_FORMAT`/`OUTPUT_ARCH` there; `ld.lld` applies the first
  `OUTPUT_FORMAT`, including raw binary output. A `-r` link takes only
  constant assignments from one. A `SECTIONS` command describing output
  sections there draws GNU ld's "did you forget -T?" warning. GNU positional
  output sections follow the built-in script and its final location counter,
  including when they only introduce new section names. In the `ld.lld`
  personality, positional `SECTIONS` replaces the built-in layout as `-T`
  does. Explicit and positional layouts compose in source order.
- `ADDR`, `LOADADDR`, `SIZEOF` and `ALIGNOF` of a section that does not exist
  are ld's "undefined section" error only where they are evaluated: an
  untaken `?:` arm or an unused `PROVIDE` may name anything. The sections GNU
  ld's x86 backends make in every link (`.got`, `.got.plt`, `.igot.plt`,
  `.iplt`, `.rela.dyn` or `.rel.dyn`) always exist for these, empty if the
  link made none; ones made only when needed (`.dynamic`, `.plt`, ...) exist
  only then, as in GNU ld. A listed section that ends up empty is dropped
  without moving `.`, as in GNU ld, yet `ADDR` and `ALIGNOF` give the address
  and alignment it would have had: `.` (or its own address) aligned to its
  `ALIGN`, its empty inputs' alignment, or, for those x86 sections, the
  alignment GNU ld makes them with. Section and region names in these
  functions may hold `-`, `+`, `,` and `:` (`SIZEOF(.note.gnu.build-id)`), as
  GNU ld reads them. In GNU mode an `ADDR` or `LOADADDR` reference creates
  an empty description for `ALIGNOF`, which returns 1 without a stronger
  alignment; a `SIZEOF` reference alone does not.
- In ld.lld mode ordinary input sections in a `CLASS(name)` can spill to
  later references of that class when a MEMORY region is exhausted. Inputs
  keep their order, and exhaustion after the last reference remains an error.
- Pattern matching is indexed and binning stays parallel.

### Layout control

- `-N`/`--omagic` and `-n`/`--nmagic` produce a single LOAD segment (`-n`
  page-aligns data; `-N` packs it after text). In ld.lld mode a static
  image's LOAD starts at the code, leaving the headers unloaded, as in lld
  (whose own `-n` LOADs share pages and fault). GNU-style links load the
  headers: GNU ld leaves them out too, but then refuses a link that
  references `__ehdr_start`, as static glibc does.
- In ld.lld mode, `--no-rosegment` merges read-only data into the executable
  segment; a LOAD with no code stays read-only. GNU ld 2.44's
  `--no-rosegment` retains its default read-only segments under
  `-z separate-code`; `-z noseparate-code` merges read-only data with code.
- `-z nosectionheader` omits section headers.
- `--spare-program-headers=N` reserves PT_NULL entries.
- `--unique=PATTERN` gives each matching input section its own output
  section; `--unique` without a pattern does so for orphan sections (those no
  script, or GNU ld's built-in script, names).
- `--section-order=ORDER` (mold): `TEXT`/`DATA`/`RODATA`/`BSS` groups and
  section names in order, `=ADDR`, `%ALIGN`, `!SYMBOL`, and `EHDR PHDR`. LOAD
  segments are the resulting runs; RELRO is off unless `-z relro`; segment
  boundaries are page-separated unless a `-z separate-*` option says
  otherwise. Unplaced allocated sections are errors. `EHDR PHDR` must appear
  together at a page-aligned address or not at all, and is required for
  dynamically linked output. Refused with a `SECTIONS` script,
  `--section-start` or `-N`/`-n`.
- `--section-align=SECTION=ALIGN` sets (raises or lowers) an output section's
  alignment.
- `--physical-image-base=ADDR` numbers `p_paddr` and section LMAs from ADDR,
  keeping `p_paddr == p_vaddr` while possible, and defines
  `__phys_start_X`/`__phys_stop_X`.
- `--filler=HEX` fills file gaps between sections and after the headers, up
  to the symbol table. (Mold 2.42 accepts it but zeroes the gaps.)
- `-z keep-text-section-prefix` keeps `.text.hot`, `.text.unknown`,
  `.text.unlikely`, `.text.startup`, `.text.exit` and (as lld does)
  `.text.split` separate (binning is then serial).
- `-z separate-loadable-segments` is the default on x86, in ld.lld mode and
  for `--execute-only`: every LOAD segment starts on a new page in memory and
  file. Elsewhere the GNU-style default is `-z noseparate-code`, as GNU ld's
  (binutils enables `-z separate-code` by default for x86 Linux only), so an
  AArch64 or RISC-V executable has GNU ld's two LOADs. `-z separate-code` pads only around the
  executable segment; `-z noseparate-code` pads nowhere (the RELRO boundary is
  still padded) and, as in GNU ld, maps read-only data with the code in one
  R+X segment (as ld.lld, Bald keeps it a segment of its own unless
  `--no-rosegment`).
- `-Trodata-segment=ADDR` places the read-only segment after text.
  Under a script both are what `SEGMENT_START("rodata-segment", ...)` and
  `SEGMENT_START("ldata-segment", ...)` read, as in GNU ld.
  `-Tldata-segment=ADDR` places `.lrodata` and `.ldata` in their own segments
  at ADDR; `.lbss` stays after `.bss`, as in GNU ld.
- x86-64 medium/large-model data stays out of the small-model window, as in
  lld: `.lrodata` ends the read-only run ahead of the text, `.ldata` (in a
  LOAD of its own) and `.lbss` follow `.bss`. In ld.lld mode, large code
  (`.ltext`) precedes the small-model sections, and `-z lrodata-after-bss`
  moves `.lrodata` after `.lbss` and before `.ldata`. Without that option,
  a non-PIE whose `.lrodata` passes 2 GiB pushes the text out of reach of
  32-bit absolute relocations; GNU ld puts `.lrodata` after `.bss` instead.
  When `-Ttext` (or `--section-start=.text`)
  moves the text of the built-in layout, `.lrodata` follows `.bss` there too,
  as in GNU ld, rather than staying behind at the default image base (lld
  lays it out right after the moved `.text`). Generally, file contents after a NOBITS
  section start a new LOAD segment in the built-in layout.
- `-z common-page-size=N` feeds `CONSTANT(COMMONPAGESIZE)` and
  `DATA_SEGMENT_ALIGN`. `--sort-common[=ascending|descending]` (default
  descending).
- `--execute-only` (aarch64) makes text execute-only with ELF headers in
  their own readable segment; refused on other targets, as in lld.
- `-Map`/`-M` link maps. `--oformat binary|ihex|srec` (or a script's
  `OUTPUT_FORMAT`) writes the raw image, Intel HEX or S-records, laid out
  as GNU ld lays out such an image: no headers loaded, ld's x86 code
  separation and its RELRO page placement. The records break where ld's
  do; a link with unwind tables differs only by the 4-byte `.eh_frame`
  terminator bald writes. `-Ttext`/`--section-start` may name an address
  below the default base (`-Ttext=0x7c00`).
- `--section-start` and `-T` placement follow GNU ld: a section its default
  script names (`.text`, `.rodata`, `.data`, ...) restarts the layout at the
  address, while an orphan (`.farcode`) gets a LOAD of its own and the rest
  of the image stays where it would be without it. An orphan below the image
  goes first in the file and its LOAD carries the headers; so does a named
  section's below the base (`-Ttext=0x200000`, `-Tdata=0x100000`), and what
  precedes it in the layout resumes after the headers at the base. PT_LOADs are
  listed in ascending address order. `-Ttext` at (or just above) the image
  base moves the headers and what precedes the text to the page below it;
  where there is no room for that (a PIE's `-Ttext=0x1000`), the text's LOAD
  carries the headers from the base and what preceded it follows the image,
  as lld lays it out. With nothing ahead of the text, the headers go on its
  own page or the one below it, as GNU ld maps them: in a read-only LOAD of
  their own under `-z separate-code` (x86's default), in the text's LOAD
  otherwise, and under -N/-n in none (the text's LOAD starts at its address,
  as for a multiboot kernel or a boot sector). A static image's GOT
  (otherwise read-only, ahead of the text) goes with the writable data after
  it, as in GNU ld's layout.
  Two LOADs sharing a page are refused (GNU ld merges them into one RWX
  segment; bald used to write both, the later mapping hiding the other).
- ld.lld's LTO options (`--thinlto-jobs`, `--thinlto-cache-dir`,
  `--lto-partitions`, `--lto-whole-program-visibility`, the
  `--opt-remarks-*` family and the rest LLVMgold can express) become the
  LLVM gold plugin's options, and LLVM bitcode with no `-plugin` (clang
  `-fuse-ld=lld`) loads LLVMgold itself, from an LLVM at least as new as
  the bitcode's (see [LTO](#lto)). `--lto-CGO`, `--lto-newpm-passes`,
  `--lto-aa-pipeline`, the vtable checks, `--thinlto-single-module`,
  and `--load-pass-plugin` have no plugin counterpart and are refused.
  `--lto=full` and `--lto=thin` select unified LTO with an LLVM 20 or newer
  gold plugin (see [LTO](#lto)). `--lto-partitions` is read as ld.lld and
  wasm-ld 23 read it, a
  signed decimal kept in 32 bits (`4294967296` is 0 and refused, `-1` is
  4294967295), but at most 1024 partitions are asked of LLVM, where LLD
  allocates per partition and runs out of memory.

### Output content (mold options)

- `--zero-to-bss` stores an unrelocated, all-zero writable data section as
  `SHT_NOBITS` in a same-named NOBITS output section. Unlike mold, TLS data,
  `.data.rel.ro`, mergeable sections and C-identifier-named sections are left
  alone.
- `--discard-section=NAME` drops input sections of that exact name;
  `--no-discard-section=NAME` cancels it. Symbols defined there become
  undefined (mold); local references from kept code are errors (GNU ld).
- `--relocatable-merge-sections` makes `-r` merge sections by final-link
  rules (`.text.foo` into `.text`; mergeable `.rodata.*` into
  `.rodata.str<N>.<A>`/`.rodata.cst<N>`) and sorts `.init_array.<N>`
  priorities (mold's `-r` does not).
- `-z rodynamic` makes `.dynamic` read-only, outside RELRO, with no
  `DT_DEBUG`, as in mold and lld.
- `--no-apply-dynamic-relocs` leaves zero at every RELA dynamic-relocation
  place (not JUMP_SLOT lazy targets or RELR places), matching mold.
  `--apply-dynamic-relocs` is the default except on riscv64 and sparc64. The
  former is refused on the REL targets (i386 and 32-bit ARM), as by mold, and
  on SH-4, whose glibc loader still reads addends in place; it works on every
  other RELA target, 32-bit included. The latter is refused on sparc64.
- `--zero-to-bss` and `--no-apply-dynamic-relocs` disable the incremental
  patch path.
- `--package-metadata=JSON` writes a validated JSON `.note.package`. In GNU mode,
  `%XX` and named driver-safe escapes are decoded before JSON validation;
  bare `--package-metadata` clears the request without consuming an input.
- `--retain-symbols-file` keeps only listed symbols in `.symtab`, preserving
  dynamic exports in both GNU ld and LLD 23 modes.

### Diagnostics and reports

| Option | Output |
| --- | --- |
| `--print-memory-usage` | `MEMORY` region table (GNU ld columns) |
| `--check-sections` | Overlapping allocated sections (`OVERLAY` members exempt) |
| `-y`/`--trace-symbol`, `--cref` | Symbol definitions and references |
| `--print-gc-sections` | Removed sections |
| `--why-live=<glob>` | Reference chain keeping a symbol alive |
| `--why-extract` | Reference and symbol that pulled each archive member, including member-to-member chains |
| `--print-archive-stats` | Archive members against extractions |
| `--print-symbol-counts` | gold's per-input symbol counts |
| `--print-dependencies` | mold format: section-to-file and library-to-file dependencies |
| `--time-trace`, `--time-trace-granularity` | Chrome trace of link phases |
| `--stats`, `--perf` | Per-phase timers (`--perf` is mold's spelling) |
| `--orphan-handling=warn\|error\|discard` | Sections a script does not name |
| `--dependency-file` | Make rule listing every opened input, including `-l` results |
| `--verbose` | Every path tried and file opened |
| `-t`/`--trace` | Each input as GNU ld 2.42 names it (an archive once); `-t -t` adds each extracted member as `(archive)member`. Linker scripts given as inputs are not named, only the files they add |
| `--warn-common` | Common symbols merged or overridden |
| `--warn-backrefs`, `--warn-backrefs-exclude=<glob>` | lld's "backward reference detected" for each member extracted for a reference no archive GNU ld's scan reaches provides (not for a weak definition); the glob skips members by name, `archive(member)` |

- Executable stacks and RWX LOAD segments warn by default, as in GNU ld
  (`--no-warn-*` and `--error-*` forms). On sparc64, whose PLT is RWX, only
  `--error-rwx-segments` reports.
- `-w` silences warnings. Diagnostics demangle by default; `--no-demangle` or
  `--demangle=none` disables it. `--color-diagnostics=always|never|auto`.
- `-Map` and `-M` open with GNU ld's "Archive member included to satisfy
  reference by file (symbol)" section, which tools parse (glibc's build
  reads it from a `-r` link); `-r` links write maps too.

### Command-line compatibility

- Every value-taking long option accepts `--name=value`.
- Every option in GNU ld's, gold's and lld's `--help` is implemented,
  accepted as a no-op description of bald's behavior, or refused by name
  with a reason (MRI scripts, `--split-by-reloc`, remaining PE
  export-renaming modes, options for architectures bald does not target). A
  test (`crates/bald/tests/elf/metadata_diagnostics.rs`) walks all three help
  texts and fails on any unknown flag, covering one- and two-dash spellings
  (`-gc-sections`, `--Bstatic`).
- ELF `--version` reports the Bald implementation version and a compatibility
  level in the active driver's syntax: `GNU ld (bald-<version>; GNU Binutils
  compatible) 2.44` or `bald LLD 23.1.1 compatible (bald-<version>) (compatible
  with GNU linkers)`. These first lines are recognised by Linux's `ld-version.sh`, GCC configure,
  Meson and libtool. Run as lld-link, ld64.lld or wasm-ld, `--version`
  prints the same LLD line, which CMake and Meson detect LLD by. The
  compatibility versions describe the selected driver,
  not an upstream implementation. `-v` and `-V` print the same line and, as
  in GNU ld, continue linking any inputs.
- As in GNU ld (getopt's long-only mode), a multi-letter option with one
  dash is the long option of that name (`-eh-frame-hdr`, `-entry=main`,
  `-unresolved-symbols ignore-all`, `-orphan-handling=error`, `-hash-style
  sysv`), except ld 2.42's two-dash-only options and names starting with
  `l`, whose one-dash spellings are short-option clusters there. `-omagic`
  and `-output=x` set the output file, as in ld.lld too. Those ld.lld reads
  as the long option instead are refused with the two-dash spelling, since
  no link means ld's reading: `-export-dynamic-symbol=x` (ld's entry symbol
  `xport-dynamic-symbol=x`), `-export-dynamic-symbol-list`,
  `-undefined-version` (ld's undefined `ndefined-version`), `-mri-script`,
  and `-library=b` and `-library-path=d` (ld's library `ibrary=b`).
  `-architecture`, `-format` and `-no-omagic` are refused, as by ld;
  GNU mode resolves unambiguous long-option abbreviations using GNU's
  regular and two-dash-only option tables, including alias identities and
  ambiguity errors. LLD mode requires complete names. Otherwise, as
  getopt allows, short options take joined values (`-uSYM`, `-RPATH`,
  `-aarchive`). An unknown `-z` keyword warns and is ignored (run as GNU ld, `-z rel` and `-z rela` warn and are
  ignored, as in ld.bfd, while run as ld.lld they are refused except where
  they name the format bald writes: REL on i386 and ARM, RELA elsewhere),
  and of
  `-shared`, `-pie` and `-no-pie` the last given wins, both as in GNU ld
  (`-shared -no-pie` links a position-dependent executable). As there,
  `-shared` still makes unresolved symbols ignored when a later `-pie` or
  `-no-pie` wins (unless `-z defs` or `--unresolved-symbols` says
  otherwise); lld refuses `-shared -pie` and ignores `-no-pie` beside
  `-shared`.
- `--copy-dt-needed-entries` (`--add-needed`) is positional, as in GNU ld:
  the libraries that the shared libraries read after it (up to
  `--no-copy-dt-needed-entries`) name in DT_NEEDED, transitively, join the
  link after its inputs, found as GNU ld finds them (see "Libraries a shared
  library needs"; `-L` is not searched). They bind the link's references
  like `--as-needed` libraries: each gets a DT_NEEDED entry only if it
  answers one. bald stays silent where GNU ld warns of one it cannot find
  in a link that does not check shared libraries' references.
- Glob patterns (linker-script file and section names, version scripts,
  dynamic lists, `/etc/ld.so.conf` includes) match bytes: `?` and a bracket
  class consume one byte, and POSIX classes are the C locale's, whatever
  locale the environment names. GNU ld matches characters of the `LC_CTYPE`
  locale, so there `f?` matches `fé` under a UTF-8 locale and not under `C`.
- mold spellings `--nopie`, `--no-build-id`, `--dc`, `--dp` work.
  `--warn-once`, `--warn-constructors`, `-nodefaultlibs` and `-z nocombreloc`
  are accepted as no-ops, and so is lld's `--warn-ifunc-textrel`, which
  lld 18 and 23 accept and warn of nothing for.
- `-Ur` writes a relocatable object and binds its `__start_SEC`/`__stop_SEC` symbols to that component's own sections, as GNU ld does. `--no-mmap-output-file`
  (gold), `--accept-unknown-input-arch`, `--disable-multiple-abs-defs`
  (GNU ld 2.42 links ELF objects the same with it), `--warn-multiple-gp` and
  `--warn-alternate-em` (whose cases cannot arise on bald's targets) are
  accepted as no-ops; `--warn-section-align` and `--traditional-format` are
  accepted with a warning that bald ignores them.

### Process and wrapper options

- **Threads.** Worker counts are chosen from input sizes and counts.
  Explicit `--threads=N` accepts 1–4096 workers; larger counts are rejected
  before pool allocation. Environment and embedding counts are capped at 4096.
  `--threads=N`, `--no-threads` and `RAYON_NUM_THREADS` override the
  post-expansion pool; input loading may use a narrower pool. Automatic
  counts stay within a cgroup CPU quota. See [architecture](../DESIGN.md)
  for scheduling.
- **CPU placement.** With automatic worker counts on Linux, bald narrows its
  own CPU affinity: on hybrid Intel parts to the performance cores (links of
  16,384 or more inputs and 1 GiB use every core), and on SMT hosts, for links
  of 512 MiB or more, to one CPU on each of 16 to 32 physical cores. An
  affinity mask bald inherits is only ever narrowed. Explicit `--threads`,
  `--no-threads` or `RAYON_NUM_THREADS` leave affinity alone. Compilers
  started for GCC LTO run on the CPUs bald was given, not on its narrowed set.
- **`--fork`/`--no-fork`.** Forking is the default: the parent returns when
  the output is complete and the child tears down. If the child dies to a
  signal, or the parent is interrupted (it then kills the child), the parent
  removes the child's working file and restores a previous output the child
  was moving aside.
- **How outputs are written.** On Unix each output is written as
  `.<name>.bald-<pid>` beside its path and renamed into place once complete,
  so the path only ever names the previous output, the new one, or (when the
  previous output's storage was being reused) nothing: never a torn file,
  even after SIGKILL. An existing executable keeps its storage (it is renamed
  to the working name and back; a running one cannot be written and gets a
  new file). Shared libraries, Mach-O dylibs and bundles keep theirs only
  while no process has them open or mapped. A new file is swapped in
  atomically, never renamed over the old one (on ext4 that writes the whole
  file to disk during the rename), and the old file is deleted after the link
  is reported done. A link killed outright with its parent leaves its working
  file behind, as mold does. Outputs are not synced to disk, so a power loss
  right after a link can still leave a zero-filled file. Windows writes
  outputs in place.
- **`--quick-exit`** (default) exits without running exit handlers, freeing
  arenas in parallel on large links. `--no-quick-exit` returns through
  `exit(3)` so `atexit` handlers and destructors run (profilers, coverage,
  leak checkers). Output is identical.
- **`--detach`/`--no-detach`** are accepted and produce the same files. The
  separate debug file is always written before the build is released,
  because its `.gnu_debuglink` CRC comes from the finished debug image.
- **`--reproduce=FILE`** writes a tar of every file read (archives, shared
  libraries, scripts, `-l` results) with a `response.txt`; `bald @response.txt`
  in the unpacked directory reproduces the link byte for byte. Written for
  failed links too. As in ld.lld 23, an ELF link's response file starts
  with `--chroot .`, so absolute paths read during the link (a GROUP in
  libc.so) find their copies in the tar, and `-o`, `-Map`, `--why-extract`
  and `--print-archive-stats` keep only their file names.
- **`--repro`** (mold) writes the same archive to `<output>.repro.tar` with
  members under `<output>.repro/`. The layout is lld's: response-file paths
  point at the archived copies, and the link's own `--repro` and `--chroot`
  are omitted from the replayed command line.
  `--reproduce=FILE` takes precedence.
- **`--chroot DIR`** (`--chroot=DIR`, mold; not chroot(2)) resolves every
  absolute path the link opens under `DIR` after lexical cleaning (`..` stops
  at `DIR`): inputs, `-L` directories and `-l` results, `DT_NEEDED` and
  `-rpath-link` lookups, script `INPUT`/`GROUP`, and linker, version,
  dynamic-list and symbol files. Absolute `-o`, `-Map`, `--dependency-file`
  and `--separate-debug-file` paths are written under `DIR`; relative paths
  stay relative to the working directory (mold also prefixes relative
  `-Map`/`--dependency-file`). Position on the command line does not matter.
  `--sysroot`, `=`/`$SYSROOT` names, `--verbose`, dependency-file
  prerequisites and `--reproduce` archives use logical paths (mold's
  dependency file uses rebased paths). The incremental cache is disabled.
  Symlinks inside `DIR` resolve as on the host.
- **`-run COMMAND ARGS...`/`--run`** (mold) is refused by name. Select bald
  through the compiler instead: `--ld-path=` for clang, or `-B<dir>` naming a
  directory whose `ld` is a symbolic link to bald for gcc (see the
  [README](../README.md#installing)).

### Parse cache and incremental relinking

- **Cache.** `<output>.bald-cache` stores validated parse-derived tables and
  the state relinks need. `BALD_CACHE=0` disables reuse;
  `BALD_CACHE=/path/out.cache` keeps the cache at that path instead. One cache
  describes one output; concurrent links of one output are not supported.
- **Proof.** A relink reuses the cache only when it can prove what a full link
  of the current inputs would see: the command line (auxiliary files such as
  scripts, version scripts, dynamic lists and ordering files by content; the
  working directory; on Unix the umask), every opened input and failed
  library-search probe, the existing output, and the linker executable
  itself. A stale, damaged or unprovable cache means a full link. One known
  gap: an in-place edit of the output that restores its mtime within the
  kernel's ctime granularity of the link's last write goes unnoticed.
- **Null links and patches.** When nothing changed, the link stops without
  writing. Otherwise it may patch the existing output in place; a patch
  matches a full link in behaviour, not necessarily in bytes. `-r` outputs are
  not patched, nor is an output a patch would reach through a hard link. A
  patch keeps the output's mode, which a full link sets as the reference
  linkers do (0777 less the umask for executables).
- **`--incremental`** leaves room in the output so more edits can be patched,
  at the cost of a larger file.
- **Duplicate definitions.** Where input order picks between weak
  definitions a patch cannot prove identical, the link is full. A changed
  object's COMDAT copy (a C++ inline function, template or vtable) is taken
  to equal the copy the output already has, as the one-definition rule
  requires: a patch keeps that copy even when a full link would take the
  changed object's, which differs only if the two were compiled differently.
- **LTO.** A link that ran LLVMgold or GCC's `liblto_plugin` is reused only when nothing
  changed, and is never patched: any changed input, native objects included,
  means a full link, in which ThinLTO recompiles only the modules the edit
  reaches. An `--incremental` link that names no ThinLTO cache keeps one at
  the relink cache's path plus `.thinlto` (`<output>.bald-cache.thinlto`; none
  with `BALD_CACHE=0`), pruned after a week unused and to at most a tenth of
  the free space or 8 GiB; `--thinlto-cache-dir` and `--thinlto-cache-policy`
  (`-plugin-opt=cache-dir=`, `cache-policy=`) take precedence. With GCC 15 or
  later (both the driver `COLLECT_GCC` names and the `lto-wrapper` that runs
  it), such a link instead gives GCC's own partition cache,
  `-flto-incremental`, a directory at the relink cache's path plus `.gcc-lto`
  (absolute, as GCC's makefile needs) through the options bald's
  `lto-wrapper` proxy hands on, unless `COLLECT_GCC_OPTIONS` names one; GCC
  keeps its own entry limit (`-flto-incremental-cache-size`). GCC's plugin
  deletes the partition objects it is handed unless bald's own environment
  names the cache, which bald does not change, so the proxy hands it links
  to them in the cache's `.bald-links` instead. Besides the
  inputs and command line, the reuse proof covers the plugin, the libLLVM it
  loads (by size and times, found through its `RUNPATH`, `LD_LIBRARY_PATH`
  and the system library directories), a `--lto-sample-profile` by content
  and, when bald found the plugin itself, `PATH`, its directories' listings,
  the `clang` and `cc` on it and each installed LLVM's plugin. A plugin newly
  placed earlier in that compiler's own search, with the compiler unchanged,
  goes unnoticed. For GCC's plugin it covers instead `lto-wrapper`, the
  driver `COLLECT_GCC` names (`gcc` on `PATH` by default), the `lto1` and
  `as` that driver finds (asked with the `-B` prefixes of
  `COLLECT_GCC_OPTIONS`) and `lto1`'s libraries, a `specs` file the driver
  reads, the listings of the `-B`, `COMPILER_PATH` and `PATH` directories,
  and `COLLECT_GCC`, `COLLECT_GCC_OPTIONS`, `COLLECT_LTO_WRAPPER`,
  `COMPILER_PATH`, `GCC_EXEC_PREFIX`, `LIBRARY_PATH` and `GCC_COMPARE_DEBUG`;
  `-specs=`, `-fplugin=`, `-wrapper` and `@file` in `COLLECT_GCC_OPTIONS`
  keep the link in full. These toolchain files are not listed in
  `--dependency-file`, and warnings the plugin or compiler printed during
  the full link are not repeated. More than one plugin, `--save-temps`,
  `--time-trace`, `--chroot` and plugin options other than those that only
  steer code generation (`mcpu=`, `O<n>`, `thinlto`, `jobs=`, the cache
  options, `lto-partitions=`, `-function-sections`, `-data-sections` and a
  few others; for GCC's plugin, those its driver passes) keep every such
  link in full. Other custom plugins always link in full: their file,
  environment and side-output dependencies are outside this proof.
- Options that report what reading the inputs finds (`--reproduce`,
  `--why-extract`, `--print-archive-stats`, `--print-symbol-counts`,
  `--print-symbol-order`, `-y`, `--trace`, `--why-live`, `--cref`,
  `--print-dependencies`, `--print-gc-sections`, `--print-memory-usage`,
  `--verbose`; Mach-O `-t` and `-why_load`) always link in full. A null link or
  patch writes `--dependency-file` from the inputs the cache recorded.
- A forked link returns once the output is written and writes its cache
  afterwards; a link of the same output that starts meanwhile waits briefly
  for it rather than linking in full.

### LTO

`-flto` inputs are linked through the compiler's linker plugin
(`ld-plugin.h`: GCC's `liblto_plugin`, LLVM's `LLVMgold`); bald drives the
plugin and splices in the result. In GNU mode multiple `-plugin` entries
are tried in order, and each `--plugin-opt` belongs to the preceding plugin.
GCC and LLVM IR may coexist; references between their generated objects keep
the original definitions visible. Repeating the same plugin is diagnosed.
In ld.lld mode compiler-driver `-plugin` selection and GCC collect2's
`lto-wrapper`, `-fresolution=` and `-pass-through=` options are ignored;
LLVM LTO tuning options still apply.
With no `-plugin`, bald finds the compiler's plugin itself (GCC's for GCC IR,
LLVMgold for bitcode) only when an input is IR with no machine code; fat
(`-ffat-lto-objects`) objects otherwise link from their machine code, as in
GNU ld, so `gcc -fno-lto` and `-r` without `-flto` neither compile their IR
nor turn them slim. With `--fat-lto-objects`, bald instead selects embedded
`.llvm.lto` bitcode through LLVMgold, including lazy archive members;
`--no-fat-lto-objects` selects machine code, and the last spelling wins.
If the plugin found declines to load (GCC's does under
`-fno-use-linker-plugin`), the link goes on the same way. Slim IR without a
plugin to compile it is an error.

LLVM reads bitcode only from its own release or an older one, so for LLVM
bitcode bald reads the release that wrote each file the link loads,
extracted archive members included (from the block that starts it), and
checks the plugin it found against the newest. If that
plugin's LLVM is older, bald takes LLVMgold.so from the nearest installed
LLVM at least as new: `clang` and `clang-<major>` on `PATH` (through their
symlinks, to `../lib`), `/usr/lib/llvm-<major>` (Debian, Ubuntu,
apt.llvm.org), `/usr/lib64/llvm<major>` (Fedora), and Homebrew's `llvm` and
`llvm@<major>`. With none, the link fails naming the release to install
(on Debian and Ubuntu, `llvm-<major>-linker-tools`). `-plugin` always wins,
and `--verbose` reports the choice. So `clang-23 -flto -fuse-ld=lld` links
with LLVM 23's plugin even where the system `clang` is LLVM 18; GNU-style
drivers pass their own plugin anyway.

`--lto=full` and `--lto=thin` select the corresponding unified pipeline for
`-funified-lto` bitcode. The last mode wins, independently of whether clang
wrote the input with `-flto=full` or `-flto=thin`. Automatic plugin discovery
requires LLVM 20 or newer for these modes, including for older bitcode; an
explicit older plugin reports the required version.

`--lto-basic-block-sections=labels` and `--lto-basic-block-address-map` emit
`.llvm_bb_addr_map`. Bald selects the code-generation spelling from the
loaded LLVM runtime. LLVM 19 supports both spellings; LLVM 20 removed
`labels`. LLVM 18 and older provide maps and basic-block sections through a
single setting, so requesting both independent features requires LLVM 19 or
newer.

- IR and native definitions compete as in GNU ld and lld: strong beats
  common beats weak, so a native weak or common definition no longer
  preempts a strong IR one. Two strong definitions (IR/IR or IR/native) are
  a `duplicate symbol` error unless `--allow-multiple-definition` is given.
  On a weak/weak tie the first in command-line order wins, counting an IR
  file at its own position, as in GNU ld and lld; between two extracted
  archive members, the one extracted first. As GNU ld and ld.lld, a numeric or symbolic `--defsym` or
  script assignment preempts an IR definition of its name. GCC may still
  inline its body, as it does with GNU ld's PREEMPTED_REG resolution.
  Visibility constraints from IR declarations and preempted definitions
  survive even when optimization removes every reference carrying them.
- The plugin's objects take the place of the first claimed IR file, as in GNU
  ld (lld appends them), so `.init_array` and other section contents follow
  GNU ld's order. References that code generation adds (library calls such
  as `memset`) are read after every input, as GNU ld's rescan and lld read
  them, after the original IR references have completed extraction. They
  bind to a shared library defining the name, one linked
  `--as-needed` included (as in lld, which then needs it), rather than
  extracting an earlier archive's member; the IR's own references extract
  what they did before the plugin ran, even those code generation removed
  or made weak. In GNU mode a reference codegen made weak stays WEAK in
  the output, as with GNU ld; ld.lld mode restores its strong binding.
- GNU mode keeps a shared library needed by strong IR references before
  optimization, even if optimization eliminates those references. ld.lld
  mode determines as-needed liveness from the generated objects.
- An IR definition a shared library on the line references (strongly or
  weakly) stays exported, as in GNU ld and lld: the plugin is told it
  prevails non-IR-only, and the definition goes to `.dynsym`.
  An `--exclude-libs` archive's IR definitions are never exported, so the
  plugin is told they prevail IR-only unless a native input references
  them, as GNU ld tells it; their `.symver` aliases go with them.
- IR archive members are extracted like native ones, before the plugin runs:
  a member loads only if it defines a symbol still undefined (from `-u`,
  `--undefined-glob`, the entry, `--defsym` and script reads, or a loaded
  input), iterated to a fixed point. GCC IR is read from its
  `.gnu.lto_.symtab`, LLVM bitcode from its IR symbol table, as lld does.
  An unneeded member is never compiled: it cannot clash with a program that
  overrides one of its functions, and its constructors do not run. A member
  not known to load never preempts IR. Bitcode without a readable symbol
  table (from before LLVM 5, or in an unknown layout) is offered to the
  plugin whole.
- Libraries the plugin adds (GCC's `-pass-through=-lgcc_s`, `-lc`) are
  linked `--as-needed`, as GNU ld's copies of those already on the line
  are, and statically after a `-Bstatic` that is still in effect at the
  last input (as `gcc -static` passes on some targets).
- Plugin messages are printf-formatted. `LDPL_ERROR` fails the link, and
  `LDPL_FATAL` ends it immediately, as in GNU ld.
- `--wrap` with LLVMgold matches lld: the plugin gets the names through
  `get_wrap_symbols` (no inlining), and calls full LTO bound inside the merged
  module are redirected to `__wrap_` too. GCC's plugin has no such interface,
  so its output is wrapped as GNU ld wraps it (undefined references only).
- ELF ld.lld `--thinlto-emit-index-files` writes per-module `.thinlto.bc`
  indexes and still links the image; `--thinlto-emit-imports-files` adds imports
  lists. `--thinlto-index-only[=FILE]` writes indexes without an image and can
  list the backend objects in FILE. `--thinlto-prefix-replace=old;new[;native]`
  puts indexes under `new` and uses the optional `native` prefix in that object
  list. An empty native prefix keeps the default; repeated options use the last
  setting. A separate index process allows linking an image after LLVMgold's
  index backend exits, or rewriting a native-prefix object list. Other index-only
  links use the direct backend path; ordinary links run only the normal backend.
- Same-named archive members get distinct module names (`lib.a(x.o)#2`), so
  ThinLTO can link them.
- ELF `--lto-emit-asm` preserves the main output and writes LLD's `.lto.s`,
  `.lto.<partition>.s`, and per-module assembly names. On Linux/glibc, completion
  publishes staged multi-task files after LLVMgold's successful exit without running a
  second compiler. Other hosts use an isolated compatibility worker; that
  fallback adds plugin startup and has not been performance-qualified.
- A link of nothing but bitcode is an ELF link under an ELF `-m` emulation
  (as clang passes) or when bald runs as `ld.lld`, as in ld.lld.
- Bitcode for another target than the link's (its first object's or shared
  library's, else its first bitcode's) is refused before anything is
  compiled, as ld.lld refuses it; an archive member's or `--start-lib`'s
  once it is extracted (ld.lld refuses it unextracted too, ld.bfd never).

**GCC compiler processes.** GCC's LTO runs its whole-program and LTRANS
stages as compiler processes the plugin starts through `lto-wrapper`. Bald
substitutes a per-link proxy for `lto-wrapper`, and for executables and PIEs on
Linux it adjusts those processes; Bald's own environment is unchanged.

- At 16 MiB or more of claimed IR, the compilers run with
  `GLIBC_TUNABLES=glibc.malloc.hugetlb=1:glibc.malloc.mmap_threshold=67108864`
  (appended to any existing value), which backs their heaps with transparent
  huge pages. This made four GCC LTO application links 1.7-5% faster in our
  measurements (geomean 3%); huge pages can raise the compilers' peak RSS. A
  `GLIBC_TUNABLES` that already sets either tunable is left alone, so
  `GLIBC_TUNABLES=glibc.malloc.hugetlb=0` opts out.
- On hosts with more than 48 CPUs, a link with at least 128 IR inputs and
  128 MiB of IR, compiled with `-flto=auto` and no partitioning options, gets
  `-flto=48`, bounding how many memory-heavy LTRANS compilers run at once. An
  explicit `-flto=N` opts out.
- When that limit applies, `MAKE` is unset, `/usr/bin/make` and
  `/usr/bin/taskset` exist and the CPUs span several L3 caches, Bald rewrites
  GCC's LTRANS makefile to use `taskset`. The first job (GCC's costliest
  partition, usually the critical path), when its IR has at least two
  sections of 384 KiB or more, runs on one CPU whose L3 cache it has to
  itself. The other jobs run on CPUs outside that cache. Setting `MAKE` opts
  out.

### 32-bit x86

`-m elf_i386` is a full ELFCLASS32 target: static and dynamic executables
(PIE and non-PIE), shared libraries, PIC and absolute i386 PLTs,
`.rel.dyn`/`.rel.plt` with in-place addends, `-r`, `--emit-relocs`,
`-z pack-relative-relocs` (4-byte RELR words) and linker scripts. TLS covers
LE, IE, GD and LD; executables relax GD/LD to LE in both the
`call ___tls_get_addr@PLT` (with the SIB `lea`, or the base-register one and
its `nop`) and `-fno-plt` forms (static links need no `___tls_get_addr`),
and an imported variable's GD to IE (`movl %gs:0, %eax; subl
x@gottpoff(%reg), %eax`, an `R_386_TLS_TPOFF32` slot), as GNU ld does (lld
loads an `R_386_TLS_TPOFF` slot with `addl`); shared libraries keep them. A
GD sequence an executable keeps (not the psABI's bytes) with no
`___tls_get_addr` definition is refused. TLS descriptors (`-mtls-dialect=gnu2`:
`R_386_TLS_GOTDESC`/`R_386_TLS_DESC_CALL`) are kept in shared libraries
(`R_386_TLS_DESC`, the argument in the descriptor's second word) and relaxed
in executables to LE, or to IE for an import, as GNU ld and lld do.
`@gottpoff` (`R_386_TLS_IE_32`) slots hold the
negated offset (`R_386_TLS_TPOFF32`); an executable relaxes `@indntpoff`
(`R_386_TLS_IE`) to local-exec for its own thread-local, as GNU ld and lld do,
and a PIC output refuses it otherwise. `R_386_TLS_LE`/`LE_32` are refused in
a shared library, as by lld (GNU ld emits a dynamic `R_386_TLS_TPOFF`). `R_386_SIZE32` is the
symbol's size, or a dynamic `R_386_SIZE32` when the loader binds the symbol,
as on x86-64 (GNU ld; lld, 23.1.1 included, has no i386 SIZE32); an
executable's undefined weak symbol has size 0 and no record, as with GNU ld.
`R_386_TLS_LDO_32` against another module's thread-local is refused
("unresolvable"), as by GNU ld. `R_386_GOT32`/`GOT32X` without
a base register is the slot's absolute address, refused in PIC output as by
GNU ld (LLD 23 links it). An `R_386_32` word naming an import is a symbolic dynamic
`R_386_32` in a PIE or a shared library (an i386 PIC PLT entry jumps through
%ebx, so its address is no use to another module) and in an executable's
writable data, as with GNU ld; only an executable's read-only reference gets
a canonical PLT entry or a copy. In GNU mode `-z nocopyreloc` instead uses
symbolic `R_386_32` and `R_386_PC32` records for imported data, including
read-only bytes; `-z text` still refuses those text relocations. An
executable's `R_386_PC32` naming a library's variable in writable data is a
dynamic `R_386_PC32` too, no copy (so a protected variable works), as with
GNU ld; in ld.lld mode so is any import's, in writable data or, under
`-z notext`, in read-only bytes, where its `R_386_32` words likewise stay
symbolic, as with lld. For the
same reason a PIC image's pointer
to its own IFUNC, in data or in a GOT slot, is the resolver's answer
(`R_386_IRELATIVE` at the word; a GOT load reuses the `.igot` slot), as with
GNU ld, rather than the canonical `.iplt` stub (a word with an addend is the
stub's address plus it, `R_386_RELATIVE`, as with lld: GNU ld's IRELATIVE
would call into the resolver's middle), and `.dynsym` exports such
an IFUNC (protected, `-Bsymbolic`, or a PIE's) as `STT_GNU_IFUNC` at its
resolver, as GNU ld does (lld 18 exports a protected one's stub, which
crashes a caller in another module); an `R_386_GOTOFF` or
`R_386_PC32`/`PC16`/`PC8` to it, which only the stub could satisfy, is
refused there, as by GNU ld (lld makes the stub the address everywhere). Non-PIC code's
`R_386_PC32` call to (or address of) a shared library's function in a PIE
cannot land on its PLT entry, which needs %ebx: as in GNU ld and lld, the
loader fills it with a dynamic `R_386_PC32`, a text relocation in code, so
refused unless `-z notext` (GNU ld's default), and likewise one naming an
undefined weak symbol the loader may bind. Its `R_386_PC16`/`PC8` or
`R_386_GOTOFF`, which no dynamic relocation fills, is refused there ("symbol
'f' cannot be preempted; recompile with -fPIE", as by lld). A PIC
output refuses `R_386_16`/`R_386_8` against anything that moves, as lld does.
`R_386_PC16` is wrapped within -0x10000..0xffff and refused outside it, as by
GNU ld and lld. A shared
library's `R_386_PC32` to a symbol the loader may bind elsewhere is a
dynamic `R_386_PC32`, as with GNU ld and lld; in read-only bytes that is a
text relocation, refused under `-z text` (lld's default; an `R_386_GOTOFF`, `PC16` or
`PC8`, which no dynamic relocation fills, is refused).
`R_386_32` in read-only sections of a PIC output is refused by default, as
in lld, and becomes a DT_TEXTREL relocation under `-z notext` (GNU ld's
default). Tests run against the host's 32-bit glibc: executables,
bald-built shared libraries loaded by gcc- and bald-linked programs,
unwinding, and IFUNC in static and dynamic links.

### Linux kernel

x86-64 `defconfig` (6.12.103) links with bald: `vmlinux.o` (a `-r` link of a
2847-member thin archive), `vmlinux` under its linker script with
`--emit-relocs --orphan-handling=error -z max-page-size=0x200000
--build-id=sha1`, the 64- and 32-bit vDSOs, the boot decompressor, the
real-mode trampoline, `setup.elf` and `bzImage`. objtool, kallsyms,
`sorttable` and `relocs` accept the output, and the image boots under QEMU
with KASLR to userspace with a boot log matching the ld-linked kernel.

### `--emit-relocs`/`-q`

Keeps input relocations, rewritten against output sections and symbols.
Records survive `--gc-sections`, string merging (a fragment's relocation
follows the surviving copy) and PLT-routed calls; `.symtab` gains the
undefined entries imported calls need; each `.rela.*` has SHF_INFO_LINK with
`sh_link`/`sh_info` set. A record naming an empty section (crtstuff's
`.tm_clone_table`) keeps that section's header for its symbol, as GNU ld
does. Combined with `-s`/`--strip-all` it is refused, as lld refuses it
(outside `-r`). A fuzzer checks every emitted record against the bytes at
its address.

## Mach-O

- arm64 and x86-64 executables, dylibs and relocatable objects. Stubs/GOT,
  non-lazy binds, compact unwind, ad-hoc code signatures. Universal inputs
  select the target slice. `MH_DYLIB_STUB` libraries are accepted as dependencies.
- `-init_offsets` converts live constructor pointers into four-byte,
  header-relative records in read-only `__TEXT,__init_offsets`. Initializer
  order and dead-strip roots are retained; imported or coalescible targets
  use stubs. The offset must fit in 32 bits. As in LLD, relocation addends
  and references into the removed pointer table are errors. Such images
  relink in full when inputs change. Existing `-init` LC_ROUTINES_64
  semantics still run that routine before the constructor table.
- Dynamic executables enter `_main` by default; `-static` enters `start`.
  `-e` overrides the entry. Dylibs and bundles have no implicit entry roots.
- `-segprot` applies to `__TEXT` and custom segments as well as data segments;
  changing `__LINKEDIT` protections is an error.
- With `-arch`, an object built for another architecture is skipped with a
  warning, as ld64 and ld64.lld skip it; what it defines is then undefined.
  `-arch_errors_fatal` makes it an error, as in ld64.
- Symbol tables keep local functions and data, omit assembler temporaries,
  and include the synthesized image-header symbol.
  Absolute exports and their aliases carry the raw `N_ABS` value in dyld's
  export trie, independent of the image base, as Apple's ld does. Bald
  omits LLD's base subtraction, which changes the value dyld resolves.
  ARM64 four-byte absolute fields accept unsigned values through `0xffffffff`
  and signed 32-bit constants, preserving their in-place signed addends.
- `-r` objects follow ld64 -r: an `LC_DYSYMTAB` (locals, then defined and
  undefined externals, each sorted by name); a weak definition stays
  weak_def_can_be_hidden when every copy was, so final images keep it
  private; losing copies of duplicate weak definitions are left out (DWARF
  naming one no longer keeps it); `-x` renames locals to auto-stripped
  `l<N>` labels.
- The deployment target comes from `-platform_version` or ld64's older
  `-<platform>_version_min` options (`-macos_version_min`,
  `-ios_version_min`/`-iphoneos_version_min`, `-tvos_version_min`,
  `-watchos_version_min`, `-maccatalyst_version_min`, their `_simulator_`
  forms, ...), which clang's Darwin driver passes on non-Apple hosts.
  `-sdk_version` sets the SDK version those record (otherwise the minimum);
  as in ld64 it is ignored beside `-platform_version`.
- `-ld_classic` and `-ld_new`, which pick Xcode 15's linker
  implementation, are accepted and ignored in an ld64 command line (one
  with `-arch`), not read as `-l` libraries.
- Of ld64's other options: `-no_weak_imports` refuses a weak import and
  `-no_inits` a static initializer, with ld64's messages.
  `-image_base`/`-seg1addr` moves a dylib or bundle with classic fixups;
  as in ld64 it is ignored, with a warning, for a PIE executable and with
  chained fixups (an executable linked `-no_pie` or `-static` is refused).
  A common symbol without an alignment of its own is aligned to its size, up
  to `-max_default_common_align` (0x8000 by default), as in ld64.
  A common definition does not extract an archive member defining that name,
  as in ld64.lld. `-commons ignore_dylibs` (the default) keeps an object's
  common over a dylib definition; `use_dylibs` binds to the dylib, and `error`
  refuses a conflict. A regular object definition still takes precedence.
  `-lazy-l`, `-lazy_library` and `-lazy_framework` link as plain
  dependencies with ld64's deprecation warning; `-multiply_defined` takes
  any treatment, as ld64 ignores it. `-random_uuid`, `-bitcode_bundle`,
  `-keep_dwarf_unwind`, `-no_keep_dwarf_unwind`, `-warn_compact_unwind`,
  `-no_eh_labels`, `-merge_zero_fill_sections`, `-dirty_data_list`,
  `-order_file_statistics`, `-exported_symbols_order`,
  `-allow_dead_duplicates` and `-sectobjectsymbols` are accepted and
  ignored with a warning, as ld64.lld does. `-weak_reference_mismatches`
  takes only `non-weak`, Bald's behaviour.
- A dylib re-exports the dylib symbols `-reexported_symbols_list` names
  (as ld64: plain names, and patterns matching the image's imports), and
  those an export list (`-exported_symbol(s_list)`) names, as ld64 and
  ld64.lld do: an export-trie entry with `EXPORT_SYMBOL_FLAGS_REEXPORT` and
  the dylib's ordinal, weak (and the image `MH_WEAK_DEFINES`) if the
  dylib's definition is, and an undefined symbol. A listed name the image
  defines or nothing defines is an error, as is the list outside a dylib.
  Unlike ld64.lld, an executable re-exports nothing, as in ld64. `-u` and
  the lists' plain names that a dylib defines are undefined symbols of
  the image even if no object refers to them. `-alias` also accepts dylib
  symbols: alias chains export the new name with the original import name
  and source ordinal, preserving weak definitions and export-list filters.
  Object references to these aliases bind to the original dylib name.
  An undefined `-alias` base is warned about ("undefined base symbol"), as
  in ld64.lld.
  Such images relink in full.
- `-warn_duplicate_libraries` reports repeated archives and dylib install
  names; `-warn_unused_dylibs` reports explicit dylibs supplying no live
  symbols. `-no_warn_*` disables them. Unchanged links repeat requested
  diagnostics.
- `-demangle` applies to undefined and duplicate C++ symbols in final and
  partial links.
- Text stubs (`.tbd`) are read in TAPI versions 1 to 4 (YAML, including block
  sequences) and 5 (JSON). An arm64 link also accepts arm64e and arm64e.x1 text-stub targets.
  Allowable clients in stubs and binary `LC_SUB_CLIENT` commands restrict direct
  linkage. `-client_name` sets the client; otherwise its name is inferred from
  the output basename, removing `lib` and the suffix beginning with `.` or `_`.
  As in LLD 23, a permitted client must begin with the inferred or explicit name.
- Non-object archive members, including Rust metadata and 32-bit objects, are
  skipped. `-all_load` and `-force_load` warn about them.
- Dylib identity versions default to 0.0.0. Version options require `-dylib`,
  and exported and unexported symbol lists cannot be combined.
- Missing `-u` roots obey `-undefined` treatment and remain undefined symbols
  in dynamic-lookup output. Unreferenced thread-local variables can be stripped;
  live TLV descriptors retain their initializer data through their relocations.
  Common definitions carrying DWARF receive `N_GSYM` debug-map records.
- A public library (`/usr/lib/<name>`, or a top-level framework binary in
  `/System/Library/Frameworks`) that a linked dylib re-exports, inlined in
  its stub or found under `-syslibroot`, is linked directly as ld64 and
  ld64.lld link it: its symbols bind to it, and it gets its own load command
  (after the command line's, by install name, weak if its re-exporter is)
  when one is used. A private library's exports bind to the library that
  re-exports it. `-no_implicit_dylibs` binds them all to the re-exporter.
- `-upward_library`, `-upward-l` and `-upward_framework` make a dylib load
  the library with LC_LOAD_UPWARD_DYLIB, as ld64 writes it (ld64.lld ignores
  these options). Any other output loads it as an ordinary dependency, with
  ld64's warning.
- An input renamed with identical bytes null-links only when the debug map
  does not name it; one whose `N_OSO` (or `N_SO`) path the output holds,
  as rustc's renamed codegen units are, has the debug map patched in place
  to name the new path, as a fresh link writes it (a full link if the image
  cannot be patched).
- `--icf=all` splits eligible sections into function atoms and folds
  equivalent content and relocation graphs, keeping unwind records and
  aliases. It can merge functions whose addresses the program compares.
  `--icf=safe` folds, as ld64.lld does, functions whose names clang's
  `-faddrsig` tables (`__llvm_addrsig`) leave out, whoever can see them; in
  an object without a table it folds what deduplication folds. The tables
  are not output. Tests run arm64 and x86-64 outputs with and without
  folding, including exceptions through folded functions.
- Deduplication of identical functions runs at `-O1` and above or with
  `-deduplicate`, not by default as in ld64 (which only `-O0` and
  `-no_deduplicate` turn off). This is deliberate: a folded image cannot take
  bald's same-size in-place relink patches, so a default fold would send
  every default-flag relink (rustc never passes `-no_deduplicate`) back to a
  full link. The cost is a somewhat larger `__text` where a build relies on ld64's default.
- Weak definitions coalesce at load time as with ld64. A dylib's references to
  its own exported weak definitions (calls through a stub, GOT loads and data
  pointers) are weak-bound, so dyld points them at the copy every image
  agrees on, such as an executable's override. Classic dyld info gets a
  weak-bind stream plus rebases for the linked default pointers; coalescing
  may keep those defaults without rewriting them. Chained fixups get
  weak-lookup imports. Both formats set `MH_BINDS_TO_WEAK`. An executable
  does this only for weak definitions a linked dylib also exports weak. A name several dylibs export resolves to a
  strong export in preference to a weak one, whatever the link order, as in
  ld64. Not done: an executable's own references to a symbol a dylib exports
  weak are bound to that dylib and not weak-bound, and no ld64 difference
  from that has been found.
- `-flat_namespace` binds every import by flat lookup, in both fixup
  formats. A flat-namespace dylib reaches its own exported definitions as
  ld64.lld does, through a stub, a GOT slot or a pointer bound by flat
  lookup, so another image can interpose them; unlike ld64.lld, a stub's
  slot is bound at load time rather than lazily.
- arm64 branches (`b`, `bl`) that may not reach their targets, in an image
  whose sections span 128 MiB or more, go through `adrp`/`add`/`br x16`
  thunks in islands right after the calling atom; later branches to the
  same target share a thunk while it is in reach, and a call to an import
  reaches its stub through one. A branch that reaches its target goes there
  directly. Unlike ld64 the thunks get no symbols. Such an image is never
  patched or relinked incrementally: each relink is a full link.
- Objective-C selector stubs carry local symbols. `-objc_stubs_small` uses
  12-byte arm64 selector stubs that load the selector and branch to the
  dispatcher; x86-64 warns and retains its fast form. The last of
  `-objc_stubs_small` and `-objc_stubs_fast` selects the policy. Compact
  selector stubs currently use full relinks rather than retained patches.
- `-dead_strip` keeps an `S_ATTR_LIVE_SUPPORT` atom only when it refers to
  something live, and then keeps what it refers to, as ld64 does.
- LTO: see [LLVM LTO (Mach-O and PE)](#llvm-lto-mach-o-and-pe).

## PE/COFF

x86-64 and ARM64 PE32+ executables and DLLs, and 32-bit x86 (i386) PE32
ones, from COFF objects, import libraries and static archives.

### 32-bit x86

- i386 is chosen by `-m i386pe`, `/machine:x86`, or the first i386 object
  (LLVM bitcode included). The image is PE32: 4-byte import tables, `jmp
  [abs32]` thunks with HIGHLOW base relocations, and IMAGE_REL_I386
  relocations (including the SECTION/SECREL/DIR32NB ones debug info uses).
- C names carry the leading underscore. GNU-style links default the entry to
  `_mainCRTStartup`/`_DllMainCRTStartup@12` and take `-e` verbatim;
  lld-link-style links decorate `/entry`. DLL exports use C names;
  `--kill-at`, `--add-stdcall-alias` and `--enable/--disable-stdcall-fixup`
  are supported. An undefined export or lld-link `/entry` name takes the
  first stdcall (`_x@N`) or fastcall (`@x@N`) definition of it, and in
  lld-link mode a vectorcall (`x@@N`) or C++ (`?x@@Y...`, any machine) one,
  as lld-link's findMangle() does. Image bases follow ld (0x400000, 0x10000000, auto base from
  0x61500000) and large-address-aware is off unless asked for.
- MinGW C++ programs and DLLs (constructors, TLS, exceptions via crtend's
  `.eh_frame` terminator, auto-import pseudo-relocations) run under Wine as
  GNU ld's do.
- lld-link mode: `/safeseh` (lld's x86 default) builds the SafeSEH table from
  `.sxdata` and refuses objects without `@feat.00` bit 0; images without
  SafeSEH data set NO_SEH, as does `/noseh`. Delayed imports use x86 thunks
  and `___delayLoadHelper2@8`; PDBs, resources and LTO work.
  `/incremental` is ignored for i386.

### Linking

- Sections merge into `.text`/`.rdata`/`.data`. AMD64 relocations
  REL32/ADDR64/ADDR32NB; `.reloc` base relocations for ASLR. Executable
  padding is `int3` (x64) or `brk` (ARM64).
- In lld-link and ld.lld MinGW modes, output sections are keyed by their
  normalized name and output characteristics: code/data kind, read/write/execute,
  SHARED, DISCARDABLE and caching/paging bits. Contributions with different
  characteristics keep separate headers even when both headers have the same
  name. GNU-style links retain name-based grouping. Named synthetic tables use
  their standard permissions. An explicit GNU `__CTOR_LIST__`/`__DTOR_LIST__`
  reference still requests one contiguous sentinel-terminated list.
- Valid extended COFF relocation tables (65,535 or more relocations in one
  section) are decoded with strict sentinel and bounds checks.
- **Imports.** Import libraries (`.lib` or MinGW `.a`) in short-import and
  grouped `.idata$*` form build the import directory, ILT/IAT and hint/name
  data. `__imp_` references resolve to IAT slots and bare imports to jump
  thunks. A code import gets a thunk only when a section the image keeps
  names it bare (calls it or takes its address): the thunks lld-link
  makes under `/OPT:REF`. Without `/OPT:REF`, its default with `/DEBUG`,
  lld-link makes one for every code import it loads, one reached only
  through `__declspec(dllimport)`'s `__imp_` slot included, so its `.text`
  holds 6-byte (ARM64: 12-byte) thunks nothing reaches, and its PDB their
  publics and `S_THUNK32`s; later `.text` addresses differ accordingly.
  Bald leaves them out on purpose: no code, debugger or profiler can reach
  a thunk nothing names (the IAT slot it would jump through is there
  either way), and they would grow `.text` and every incremental link's
  layout by a thunk per `dllimport`-only import. Ordinal-only imports use
  the ordinal flag. `dlltool -y`
  delay-import libraries keep each DLL's header, members and tail together
  in `.idata$4`/`.idata$5`, as GNU ld's member-name order does.
- **Local imports.** In an lld-link-style link, an undefined `__imp_X` that
  no import library or alias supplies, where the link defines X itself,
  resolves as lld-link resolves it: to a pointer in `.rdata` holding X's
  address, with a base relocation, and with lld-link's warning ("a.obj:
  locally defined symbol imported: X (defined in b.obj) [LNK4217]", or
  `<root>:` for an `/INCLUDE`) for each object naming it, unless
  `/IGNORE:4217` silences it (other `/IGNORE` numbers are taken and
  ignored, as lld-link takes them). When X is an
  alias, the warning names its target; an `/ALTERNATENAME` of X counts
  only while something refers to X, as in lld-link. lld-link 23 does
  not pull an archive member for it (the link fails) and never says
  LNK4286; neither does bald. Under `/OPT:REF`, lld-link 23 collects a
  definition only the pointer names and leaves the pointer at the image
  base; bald keeps the definition alive. GNU-style links leave `__imp_X`
  undefined, as GNU ld does.
- **MinGW (GNU-style) links** follow GNU ld, so MinGW gcc can drive bald as
  its `ld`: a DLL exports every global symbol when the code exports none
  (GNU ld's built-in exclusions for runtime libraries, startup objects and
  import machinery apply; `--exclude-all-symbols` turns it off; data is
  exported as DATA); `--enable-auto-image-base` derives a DLL's base from
  its output name as ld does; the 64-bit DLL default base is 0x180000000;
  `-lNAME` searches `libNAME.dll.a`, `NAME.dll.a`, `libNAME.a`, `NAME.lib`,
  `libNAME.lib`, then `<prefix>NAME.dll` (with `--dll-search-prefix`),
  `libNAME.dll` and `NAME.dll` (`-Bstatic`: `libNAME.a`; `-l:FILE`: the
  file), skipping a library or DLL for another machine with ld's warning; and
  auto-import is on unless `--disable-auto-import`. x86 images take GNU
  ld's header defaults (OS version 4.0; subsystem version 5.2 on x86-64,
  4.0 on i386; image version 1.0 on i386; a 2 MiB stack reserve; the
  line-numbers-stripped flag; the debug-stripped flag whenever the image
  keeps no debug section, as bfd's `!hasdebug`; with `-s` the
  local-symbols-stripped flag) unless the command line sets them;
  lld-link-style links, the `ld.lld` MinGW personality and ARM64 keep
  LLD's 6.0 versions and 1 MiB stack. `ld.lld` also uses LLD's PE
  characteristics and debug-directory defaults. Its MinGW OS/subsystem
  versions use decimal u32 components narrowed to 16 bits; image-version
  switches are accepted and ignored, matching LLD 18 and 23. Repeated
  `--stack`, `--heap` and `--subsystem` reset omitted fields in `ld.lld`;
  GNU mode retains the earlier fields. GNU PE numbers use C base-zero
  parsing with leading ASCII whitespace and signs; LLD numbers use LLVM's
  strict base-zero grammar. Neither trims trailing or Unicode whitespace.
  GNU-style links also follow GNU ld in these: a `--version-script` that
  makes a symbol local keeps it out of the automatic exports (explicit
  exports stay; i386 names match without their leading underscore;
  ld.lld's MinGW driver refuses the option); `--require-defined=SYM` fails
  when nothing defines SYM; a `.def` file's `STACKSIZE`/`HEAPSIZE` apply
  only where `--stack`/`--heap` did not, and its `VERSION` is ignored;
  `-e` naming a number (`-e 0x140001010`) makes that address the entry;
  `--no-default-excludes` drops the built-in export exclusions (imports
  stay unexported); i386's `--enable-auto-image-base=VALUE` starts the
  range at VALUE; and native-subsystem images get a PE checksum (GNU ld
  checksums every image; bald spares other links the pass). The built-in
  export exclusions are lld's MinGW lists, which differ from GNU ld's in
  a few names (cygwin entry points, `DllMain` spellings, `__profc_` and
  similar prefixes, runtime archives GNU ld does not know). `-r`/`-i`/`-Ur`
  (GNU ld writes a relocatable COFF object) is refused. GNU PE
  `--section-start`/`-Ttext`/`-Tdata`/`-Tbss` place sections at absolute virtual
  addresses, relative to the image base for PE RVAs. Addresses must respect
  section/input alignment and the 32-bit RVA range; header/section overlaps
  are errors. GNU's unaligned or below-base malformed-image cases are refused.
  Explicit placements retain null-link reuse; edits use full layout instead
  of native section-moving patches. LLD mode retains its placement refusal.
  GNU PE `-b binary` inputs
  embed bytes in `.data`, defining `_binary_<original-path>_start`, `_end`
  and absolute `_size` symbols, with byte-wise GNU name mangling. LLD mode
  retains its binary-input refusal.
  AMD64 and ARM64 ADDR32 fields are range-checked in every personality:
  the target address plus its addend must fit the field. Unlike LLD,
  bald refuses to silently discard high address bits.
  Both targets emit HIGHLOW base relocations for image-defined ADDR32
  targets, including ARM64 where LLD omits the fixup. Absolute symbols
  remain absolute, and fixed images omit base relocations as requested.
  AMD64 REL32/REL32_1..5 displacements must fit signed 32 bits in every
  personality, including absolute targets. Only the final displacement is
  checked: an in-place addend may bring a distant symbol into range, even
  when GNU ld rejects the intermediate distance. A plain REL32 call or tail jump
  to an unresolved weak function at zero retains GCC's guarded-call
  convention (`if (f) f();`); address loads and ordinary non-weak absolute targets
  receive no such exemption. Explicitly forced missing targets retain LLD's
  truncated relative fields for inspection output only. Absolute ADDR32NB fields on AMD64 and ARM64
  must preserve the target through an unsigned 32-bit RVA, including the
  signed in-place addend. Native i386 wrapping and explicitly forced missing
  symbols retain their existing policies. i386 REL32 wraps modulo 2^32
  in both drivers. GNU COFF narrow PC-relative relocations check the final
  displacement after applying the addend. On x86, SECREL to an absolute
  symbol writes its value and SECTION writes 0.
- In a PE emulation (`-m i386pep`/`i386pe`, ld.lld's ARM64 `-m arm64pe`,
  which `clang --target=aarch64-w64-mingw32 -fuse-ld=lld` passes, or a
  `*-mingw32-ld` program name; ld.lld's `thumb2pe`, `arm64ecpe` and
  `arm64xpe` are refused) the emulation's long options also take one
  dash, as GNU ld's getopt_long_only reads them: `-heap 0x200000` is `--heap`, and
  `-Wl,-high-entropy-va` is `--high-entropy-va`, not `-h igh-entropy-va`.
  The DllCharacteristics switches (`--[disable-]dynamicbase`,
  `--[disable-]high-entropy-va`, `--[disable-]nxcompat`,
  `--[disable-]tsaware`, `--[disable-]no-seh`, `--[disable-]no-isolation`,
  `--[disable-]no-bind`, `--[disable-]wdmdriver`, `--[disable-]forceinteg`)
  and `--enable-reloc-section`/`--disable-reloc-section` imply one another
  as in GNU ld (`--high-entropy-va` implies `--dynamicbase`, which implies
  the relocation section; `--disable-reloc-section` drops an executable's
  `.reloc` and clears both). `--insert-timestamp` stamps the image with
  `SOURCE_DATE_EPOCH`, read as GNU ld's strtoll does (a non-numeric value
  is 0), or the current time; bald's default, unlike GNU ld's, stays zero
  (`--no-insert-timestamp`) for reproducible links. The lld-link personality
  also defaults to zero, unlike lld-link's clock stamp; `/TIMESTAMP:value`
  chooses a stamp and `/Brepro` hashes the output. `--pdb=` with no name
  writes the output's base name with `.pdb` in the working directory and
  records just that name, as GNU ld does; lld-link's empty `/pdb:` is its
  default name beside the output. `--base-file FILE` writes the RVAs
  of `.reloc`'s entries as 64-bit words in address order (GNU ld also
  lists debug sections' absolute relocations). `--base_file`, the spelling
  GNU ld's `--help` shows, is rejected as GNU ld rejects it. `--compat-implib`
  adds GNU ld's `___imp_` compatibility symbols to the import library.
  `--exclude-modules-for-implib=a.o,b.o` keeps the named objects (by the
  name the command line gave, or an archive member's own name) out of the
  automatic exports and puts them whole into the import library, under
  their own names, as GNU ld does. `--use-nul-prefixed-import-tables`
  is accepted and ignored.
  GNU ld defaults to long section names only when debug sections survive.
  `--enable-long-section-names` forces them, and
  `--disable-long-section-names` leaves each section header the first 8
  bytes of its name and writes no long name, debug sections' included, as
  GNU ld does. `--warn-duplicate-exports` warns of each export merged with
  another of its name, and fails the link when both have explicit
  ordinals that differ, as GNU ld does. `--leading-underscore` on i386 and
  `--no-leading-underscore` on x86-64 and ARM64 name GNU ld's default and
  change nothing; the other naming is refused.
- ld.lld's MinGW driver options work in GNU-style links as that driver
  passes them to lld-link: `--guard-cf`/`--no-guard-cf` (clang's
  `-mguard=cf`) with `--[no-]guard-longjmp` (on by default with
  `--guard-cf`; alone it warns as ld.lld does), `--delayload=DLL` (for
  short import members, as in lld), `--dependent-load-flag=`,
  `--functionpadmin[=N]` and `--Xlink=OPTION`, which takes an lld-link
  option.
- **Direct linking to a DLL** (MinGW links only; lld-link mode refuses a
  `.dll` input as lld-link and link.exe do). A `.dll` named on the command
  line or found by `-l` links as the import library GNU ld makes of it
  (pe-dll.c's `pe_implied_import_dll`): every named export, imported by
  name from the DLL its export directory names, with its name-table index
  as the hint. An export is DATA (no thunk; reached through `__imp_` or
  auto-import) when the address-table entry at its name index lies in the
  DLL's `.data`, `.rdata` or `.bss`; forwarders are ordinary exports.
  Exports with only an ordinal cannot be imported, as with ld. On i386 the
  symbol is the export name with the leading underscore (`mul@8` is
  `_mul@8`) except for fastcall `@name@N`, and a stdcall or fastcall
  reference to an undecorated export (a `--kill-at` DLL) imports it through
  the stdcall fixup, with ld's warnings. As in ld, a DLL's imports come
  after every other input, so archives anywhere on the command line define
  a name first, its descriptor follows the import libraries' in the import
  directory, and a second DLL whose export directory names the same DLL
  adds nothing. Incremental links record the DLL as an input: an unchanged
  DLL keeps null links and patches, and a changed one links in full.
- **Auto-import.** `--enable-auto-import` resolves references to DLL data
  without `dllimport` and emits MinGW v2 runtime pseudo-relocations (pointer
  addends and x86-64 relative references). Programs with live fixups must
  link and call the MinGW CRT's `_pei386_runtime_relocator`.
  With `--disable-runtime-pseudo-reloc`, GNU x86-64 links can place
  zero-addend absolute pointers in singleton import address tables for the
  Windows loader to fill, without CRT code. Changed inputs rebuild; null
  links retain their usual proof. Other references needing runtime fixups
  are rejected;
  `--enable-runtime-pseudo-reloc-v2` is the default format, and GNU ld's
  i386 `--enable-runtime-pseudo-reloc-v1` (fixups the loader patches
  through extra import descriptors) is refused. ARM64
  pointer fields work; split instruction relocations cannot be expressed in
  the MinGW protocol and are diagnosed (use `__declspec(dllimport)` or
  `.refptr` pointers). Auto-import links reuse unchanged outputs and rebuild
  after input changes.
- **`-lldmingw`** (or `/lldmingw`), which lld's MinGW driver passes to
  lld-link, is taken as lld-link takes it rather than as `-l ldmingw`: the
  link auto-imports, a DLL without exports exports every symbol, a DLL
  enters at `DllMainCRTStartup` (i386 `_DllMainCRTStartup@12`), a program
  without `/subsystem` is a console one entered at `mainCRTStartup`, and
  i386 SafeSEH is off by default. As in lld-link's MinGW mode, i386
  exports (`.drectve` ones too) name C symbols, so `-export:"sc@4"`
  exports `_sc@4` as `sc@4` and the import library names it as lld-link's
  does; `SAME_SIZE` and `ANY` COMDAT copies merge; a decorated reference
  (`_f@4`, `@f@4`) resolves to an undecorated definition `_f`, with a
  warning unless `-stdcall-fixup` asked for it (a cdecl reference never
  resolves to a stdcall definition, as GNU ld's fixup lets it); and
  `-wrap:` also redirects references to the object's own definition, as
  lld does. lld-link's MinGW options set what their GNU spellings set:
  `-auto-import[:no]`, `-runtime-pseudo-reloc[:no]`, `-stdcall-fixup[:no]`,
  `-kill-at`, `-output-def:` (written as lld-link writes it),
  `-export-all-symbols`, `-exclude-all-symbols` (which, as in lld-link,
  leaves an explicit `-export-all-symbols` on), `-lld-allow-duplicate-weak`
  (not `-l`) and `-wrap:`. As in lld-link, two weak definitions of a name
  with different fallbacks (GCC's `.weak.<name>.<other>`) and no strong
  one are a duplicate symbol (a warning under `/FORCE:MULTIPLE`), unless
  `-lld-allow-duplicate-weak`, `-lldmingw`'s default, keeps the first;
  GNU-style links keep the first, as GNU ld does. After `-lldmingw` every lld-link option also takes a dash, as
  lld's MinGW driver writes them (`-fat-lto-objects:no`,
  `-includeoptional:`), so a line copied from `ld.lld -###` links with
  Bald under its own name.
- **Librarian mode.** `lld-link /lib` is refused explicitly; use `llvm-lib`
  to create COFF archives.
- **COMDAT** selection `ANY`, `NODUPLICATES`, `SAME_SIZE`, `EXACT_MATCH`,
  `LARGEST`; associative `.pdata`/`.xdata` follow the leader. Mixed `ANY`
  and `LARGEST` copies merge as `LARGEST`, as lld-link merges them; a
  GNU-style or `-lldmingw` link also merges `SAME_SIZE` with `ANY` (GCC's
  and clang's typeinfo) as `SAME_SIZE`, as lld's MinGW mode does.
  A size mismatch is an error in every personality (GNU ld only warns).
- **GC.** `--gc-sections` (`/OPT:REF`) drops unreachable COMDAT code and data
  with their unwind and debug contributions. GNU mode also collects ordinary
  sections and retains its built-in constructor, TLS, resource and unwind roots. Entry points, exports,
  `/INCLUDE` roots and TLS metadata stay live. In an lld-link-style link,
  what a collected COMDAT refers to must still be defined, imported or
  linker-defined (or `/FORCE:UNRESOLVED` warns), as lld-link resolves
  symbols before `/OPT:REF`, and so must every undefined symbol an
  object's symbol table holds, also one only a dropped section
  (debug data, IMAGE_SCN_LNK_REMOVE) or none refers to; a GNU-style
  link, like GNU ld, checks only what it keeps.
- **ICF.** `/OPT:ICF` (`--icf=all`) folds identical functions and compatible
  unwind data by bytes and relocation graph, keeping symbol and debug aliases.
  `--icf=safe` (`/OPT:SAFEICF`) uses Clang's `.llvm_addrsig` to keep
  address-significant functions and exports distinct; objects without it
  protect their definitions and references, including targets in other
  objects.
- lld-link-style links default to `/OPT:REF` unless `/DEBUG` is given, and
  to `/OPT:ICF` whenever REF is on, as lld-link and link.exe do; GNU-style
  links default to neither, and `/INCREMENTAL` keeps both off. As in
  lld-link, `/OPT:ICF=N` is `/OPT:ICF`, and `/OPT:LBR`/`NOLBR` do nothing;
  bald merges no string tails, so `/OPT:[NO]LLDTAILMERGE` does nothing either.
- **Archives** (regular and thin) are extracted lazily by a reachability
  fixpoint in every PE driver, including GNU-style MinGW links, as in
  lld-link. Archive members remain available to references from later objects;
  the first archive provider wins regardless of the referrer's position.
  For example, `rt.o -lf1 o2.o -lf2`, where only `o2.o` references `foo`,
  takes `foo` from `f1`; GNU MinGW ld takes it from `f2`. This is an
  intentional PE compatibility exception. The fixpoint also includes roots
  from `.drectve` `/INCLUDE:` and transitive
  `/DEFAULTLIB:` (with ordered `/NODEFAULTLIB:` suppression).
  `/ALTERNATENAME:from=to` fallbacks resolve lazily without overriding real
  or COFF weak definitions. As in lld-link 23, the lld-link driver applies
  them in one pass in byte order of `from` (repeated only when a pass pulls
  an archive member), and only to a `to` that is by then defined, lazy, a
  COFF weak alias or an already applied alternate name: a chain `a=b`,
  `b=c` leaves `a` undefined unless `b` is referenced (also as the entry
  point or an export target) and sorts first. A name an import library
  supplies counts as lazy, and no alternate name of it applies.
  GNU-style links, whose `--defsym` and stdcall fixups become such
  directives, follow chains (GNU ld itself ignores `-alternatename`). `/FAILIFMISMATCH:key=value` rejects
  ABI-incompatible live objects.
- `.drectve` (`#pragma comment(linker, ...)`) takes lld-link's image
  settings, the last of each winning: `/SUBSYSTEM` and `/STACK` replace the
  command line's (a subsystem version sets the OS version too), `/ENTRY`
  applies unless the command line names an entry, and `/RELEASE` writes the
  checksum. Empty `/NODEFAULTLIB:` and `/DEFAULTLIB:` and a section merged
  into itself do nothing; other options lld-link refuses there (`/HEAP`,
  `/GUARD`, `/OPT`) are refused too. A GNU-style link ignores these image
  settings, as GNU ld does (it warns them unrecognized).
- `/MERGE:source=destination` also handles import, delay-import, export,
  exception, TLS, and constructor/destructor sections, including chains and
  embedded directives. Directory RVAs and sizes describe their reserved ranges
  within the destination; SECTION/SECREL relocations and PDB contributions use
  the physical section. With several characteristic variants of one name,
  `/MERGE` selects the first matching output, as LLD does; other variants stay
  separate. Destination permissions still apply. Merges involving
  `.rsrc` or `.reloc` are rejected as in lld-link. Directory merges use full
  links after edits; unchanged images may still be reused from the cache.
- The exception directory (`.pdata`) is registered and sorted for SEH and C++
  unwinding. The TLS directory points at `_tls_used` when present
  (`__declspec(thread)`), its Characteristics carrying the largest `.tls`
  input alignment as lld-link's do (GNU ld leaves them 0).
- Instruction graphs and PE directories match `lld-link` across imports,
  common/weak symbols, COMDAT deduplication and archive extraction. Images
  are not byte-identical because section layout differs.

### DLLs and exports

- `-shared` builds a DLL: `.drectve` `/EXPORT:` directives
  (`__declspec(dllexport)`) produce `.edata` and IMAGE_FILE_DLL.
- `--export-all-symbols` exports external definitions, including absolute
  definitions as DATA exports (GNU ld), filtered by
  `--exclude-symbols` and `--exclude-libs` (comma- or colon-separated; `ALL`
  excludes every archive) and by `.drectve` `-exclude-symbols:` directives,
  which rustc emits for MinGW targets. On i386, user exclusions name the C/export
  spelling (one leading underscore removed), retaining any stdcall suffix; they
  do not match a raw COFF spelling or every same-base stdcall overload. GNU
  supports exact fastcall exclusions; lld-link retains its separate fastcall
  policy. LLD whole-archive members have loose-object automatic-export
  eligibility even in a runtime-named library; lazy runtime members remain
  excluded. Explicit exports override filters. Archive
  filtering covers regular and thin archives. LLVM bitcode from an
  excluded archive is exported like the rest, as GNU ld (with GCC's LTO
  plugin) exports it: its definitions reach the export filter in the
  objects code generation made, which no archive holds; symbol exclusions
  still apply. On an executable, as in GNU ld
  and lld's MinGW driver, it gives the image an export table of its own
  symbols, and `--output-def` lists them without a `LIBRARY` line.
  In GNU-style links `--output-def` names an export's own symbol where it
  differs (`Add = Add@8` under `--kill-at`, a `.def` rename), by its C
  name, as GNU ld does, so tools importing from the file bind the symbol
  it really is.
- `--output-def` and `--out-implib` write a definition file and a
  short-import library. `/EXPORT:public=target,@ordinal` keeps sparse
  ordinals; `NONAME` exports bind by ordinal (one without an ordinal is
  refused under lld-link, as lld-link does, and numbered like any other
  in GNU-style links, as GNU ld does); `DATA`/`PRIVATE` carry into the
  side outputs. An explicit export of a symbol in a non-code section (one
  neither flagged code nor executable) is `DATA` in the import library
  even without the keyword, on purpose:
  lld-link 23 and GNU ld import it as code, binding its bare name to a
  jump thunk, so a client that names it without `dllimport` links and
  silently reads the thunk's bytes. Bald's member offers only `__imp_`, so
  MinGW auto-imports the value and an MSVC-style link reports the symbol
  undefined instead. Exports without an ordinal are numbered in name order after
  the highest explicit one, as lld-link does, or in GNU-style links from
  the table's base, as GNU ld does: 1, or the lower of the lowest explicit
  ordinal and the highest less the export count plus one when the highest
  exceeds that count. `/EXPORT:public=DLL.symbol` writes a forwarded export. Local
  export targets pull lazy archive members. A target an import library
  supplies exports its jump thunk (`/EXPORT:myexit=ExitProcess`) or, named
  `__imp_X`, its address slot, and `__ImageBase` exports RVA 0, as lld-link
  and GNU ld export them; an i386 C name finds its stdcall import
  (`_ExitProcess@4`) as lld-link's does. A PE32+ absolute target exports its
  value less the image base only when that unsigned 32-bit RVA preserves
  the address; unrepresentable targets are errors instead of GNU/LLD's
  truncation. PE32 retains native address wrapping, and explicitly forced
  missing exports retain their inspection-output policy. The
  import library is laid out
  like `llvm-lib`'s: both linker members, a `//` long-name table for DLL
  names past 15 bytes, and no bare-name index entry for `DATA` imports. A
  member's ordinal/hint field holds, under lld-link, the ordinal the export
  named or 0, as lld-link 23 writes it, and in GNU-style links the
  export's ordinal.
- Under lld-link an import member's symbol and name type follow lld-link
  23. The member is named for the export's name, with i386's `_` added
  unless the name is decorated (has an `@` or starts with `?`) or comes
  from `.drectve`, which keeps it as written. Only when lld-link's
  findMangle() found a decorated symbol for an undecorated target
  (`ren=std` of `_std@4`, `ren=cpp` of `?cpp@@YAXXZ`) is the member that
  symbol with the name in its place (`_ren@4`), imported UNDECORATE.
  Otherwise the target decides the name type: a `_x@N` symbol imports the
  member's name as it is, any other i386 `_x` imports it without its
  `_`, and the rest import it as it is.
- Bald does not copy lld-link 23's import members that import a name the
  DLL's export table does not list. lld-link 23 writes such a member, which
  binds to no export (a program linked against it fails to load), for a
  `.def` file's, `/EXPORT`'s or `.drectve`'s:
  - i386 rename of a symbol written decorated: `baz=_std@4`, `@fast@8`,
    `vec@@8` or `?cpp@@YAXXZ` imports `_baz` where the table lists `baz`
    (`_baz=_std@4` imports `__baz`, and `.drectve`'s
    `/EXPORT:_baz=_std@4` imports `_baz`), with or without `DATA` or an
    ordinal;
  - decorated name for a symbol findMangle() found, which lld-link puts
    into that symbol: `_ren@4=std` imports `ren` (`_ren@4@4`, UNDECORATE)
    where the table lists `_ren@4`, and likewise `@ren@8=std`,
    `ren@@8=std`, `?ren@@YAXXZ=std`, `ren@4=std`, `_ren@4=fast`,
    `_ren=vec`, `_ren@4=vec` and `_ren@4=cpp`, and on x64 `ren@@8=cpp`
    and `?ren@@YAXXZ=cpp`;
  - i386 decorated name for a C symbol: `_ren@4=foo`, `@ren@8=foo` or
    `?ren@@YAXXZ=foo` imports `ren@4` (NOPREFIX) where the table lists
    `_ren@4`.

  Bald's member there imports the listed name, by the symbol callers use
  for the target's calling convention: the target's decoration around the
  name, imported UNDECORATE, as lld-link names a symbol findMangle() found
  (`baz=_std@4` offers `_baz@4`, `@fast@8` `@baz@8`, `vec@@8` `baz@@8`,
  `?cpp@@YAXXZ` `?baz@@YAXXZ`; `/EXPORT:_baz=_std@4` in `.drectve`
  `_baz@4`); else a decorated name as it is, by name (`_ren@4`,
  `?ren@@YAXXZ`); else, on i386, the name with a `_`, NOPREFIX
  (`_ren=vec@@8` offers `__ren`). Members lld-link's binds (`NONAME`,
  `EXPORTAS`, `==`, `.drectve`'s `/EXPORT:baz=_std@4`, the x64 C++
  renames) are lld-link's.
- A name exported more than once resolves as in lld-link 23 under the
  lld-link driver. A later request for another target, or an identical
  one, is ignored; a command-line or `.def` request of the same target
  replaces a `.drectve` one silently; any other conflicting request,
  including a second directive, is ignored with a warning, so the first
  specification wins, as link.exe documents for LNK4197. lld-link 22 and
  older let the last directive win instead. Flags and ordinals never
  merge, and an ordinal requested twice is an error even for one name. An
  ignored request's other target must still be defined, as lld-link takes
  every export's target as a reference before it merges them. bald reads
  every directive first, so a member's directive keeps its target against
  a command-line export of the same name, as lld-link does for a member
  loaded by an object's reference, `/INCLUDE` or as a plain object.
  lld-link alone takes the command line's target when that export is the
  only thing pulling the member in, as it reads such a member's directives
  after the command line's exports. GNU-style links merge as GNU ld does
  (lld's MinGW driver keeps lld-link's rules): one entry per name, target
  and ordinal, the `.def` file's first and the first of identical ones
  kept whole; each name's entries then merge, silently, into the one whose
  target sorts first, taking the last explicit ordinal in that order and
  every flag.
- Module-definition `EXPORTS` read as a token stream, as lld-link and GNU
  ld read them: an export may span lines and a line may hold several. The
  attributes `DATA`, `NONAME` and `PRIVATE` are keywords only in upper case
  under lld-link (as lld-link 23 reads them) and in upper or lower case in
  GNU-style links (as GNU ld does); any other spelling names the next
  export. Under lld-link, ordinals read as lld-link 23 reads them: `@`
  takes the next token, even on the next line; one it cannot read as a
  16-bit number, or 0, gives no ordinal; the last ordinal counts; an `@`
  word that is no number names the next export; and `NONAME` must
  follow the ordinal. In GNU-style links an `@` word is an ordinal only
  when it is `@` alone or `@` before a digit, as GNU ld's lexer reads it;
  any other, a fastcall `@name@N`, names the next export there too, as in
  GNU ld and ld.lld. Its number reads as GNU ld's `strtoul(..., 0)` does:
  `@0x10` is 16 and `@010` is 8. GNU-style links reject the other forms,
  as GNU ld does.
  `CONSTANT` (upper case under lld-link, either case in GNU-style links)
  makes lld-link's import member IMPORT_OBJECT_CONST, offering the bare
  name and `__imp_`, as lld-link 23 does (also with `DATA`); GNU ld's
  import libraries have no such form and GNU-style links ignore it.
  `DESCRIPTION "text"` is ignored in GNU-style links, as GNU ld ignores
  it, and an error under lld-link, which has no such directive. A client
  linked against a CONST member reads its bare name as the address slot,
  as `__imp_`, in lld-link-style and GNU-style links alike (no auto-import),
  as lld does.
  A comma in an export is an error under lld-link ("unknown directive"),
  as in lld-link 23; GNU-style links take commas after the ordinal and
  between exports, and refuse an ordinal after a comma or attribute, as
  GNU ld does.
- `EXPORTAS` (`foo EXPORTAS bar` in a `.def` file, `/EXPORT:foo,EXPORTAS,bar`
  on the command line or in `.drectve`) works as in lld-link 23: the export
  table lists `bar`, exports merge by that name (of two listed as `bar` with
  different targets, the later is dropped silently) and are numbered in its
  order, and the import library keeps `foo`'s symbols (`foo`, `__imp_foo`)
  in a member that imports `bar` by its IMPORT_NAME_EXPORTAS string; NONAME
  still imports by ordinal, PRIVATE has no member, and `bar` is taken as
  written, with no i386 decoration. In a `.def` file `EXPORTAS` (upper case
  only) takes the next token and ends the export. GNU ld has no `EXPORTAS`
  (it exports a symbol of that name); GNU-style links take it as ld.lld
  does, but merge and number the exports as GNU ld does others, by their
  own names, and their import members say `bar` with a name type where one
  gives it: GNU ld 2.42 reads no IMPORT_NAME_EXPORTAS member (lld-link,
  ld.lld, link.exe and bald do).
- A `.def` file's `foo == bar` differs by driver. Under lld-link it sets
  only the import library's name, as in lld-link 23: the table still lists
  `foo`, and the member named for `foo` imports `bar` by a name type where
  one gives it (on i386 UNDECORATE, then NOPREFIX, then NAME), else is a
  pair of weak aliases (`foo` and `__imp_foo`, just `__imp_foo` for DATA)
  of the member that imports `bar`, else imports `bar` by an
  IMPORT_NAME_EXPORTAS string. `==` may come anywhere among the attributes,
  takes the next token and the last one counts; `EXPORTAS` overrides it.
  (Bald passes it on as `/EXPORT:foo,==bar`, which its command line, unlike
  lld-link's, also takes; `.drectve` refuses it.)
  GNU-style links follow GNU ld, where the table lists `bar` instead (even
  beside an export of `bar` itself, which GNU ld lists twice) and the import
  library imports `bar` under `foo`'s symbols; `== bar` must follow the
  ordinal, attributes and commas and ends the export. lld's MinGW driver
  (`ld.lld -m i386pep`) keeps lld-link's meaning instead. GNU ld numbers
  the exports in the order of their own names, or of the listed names once
  `--kill-at` has renamed one, as bald does; it writes its name table in
  the same order, which leaves it unsorted when a `== bar` sorts elsewhere,
  where bald sorts it by the listed names as the loader's binary search
  needs. `--kill-at` takes the `@N` off `foo`, not `bar`, and
  `--add-stdcall-alias`'s plain alias lists its own name, as in GNU ld.
  Bald's import members say `bar` with a name type where one gives it; the
  others are IMPORT_NAME_EXPORTAS members, which lld-link, ld.lld, link.exe
  and bald read but GNU ld 2.42 does not (GNU ld's own import libraries
  use long-format members). `--output-def` lists such an export by its own
  name, as GNU ld does.
- Module-definition `SECTIONS`/`SEGMENTS` apply `READ`, `WRITE`, `EXECUTE`
  and `SHARED` like `/SECTION`.
- A GNU-style link takes a `.def` file's `IMPORTS` as GNU ld does:
  `internal = dll.name`, `dll.name`, `internal = dll.ordinal` and
  `dll.ext.name` (with `== name` for the name the DLL exports) import from
  the DLL as an import library would, after every other input. lld-link
  has no `IMPORTS` and refuses it, as do lld-link-style links.

### Options

- MSVC/LLD spellings with Windows response-file quoting and UTF-16 response
  files. Windows quoting applies when bald runs as `lld-link` or `link`,
  when the command line names `/out:`, or when the first response file
  read names it (`bald @link.rsp`); `--rsp-quoting` overrides. `/MACHINE`, SDK `/LIBPATH` lookup, `/DEFAULTLIB`, `/INCLUDE`,
  `/ALTERNATENAME`.
- Windows response quoting separates space, tab, LF and CR. Vertical tab and
  form feed remain literal bytes, including during Linux-hosted PE links.
  POSIX response quoting recognizes all six C whitespace bytes. Its backslash
  escaping follows LLVM: an escaped LF is retained, whereas GNU ld removes a
  backslash-LF pair. The first-response quoting autodetection rule above is
  unchanged; explicit `--rsp-quoting` or `-flavor link` avoids that ambiguity.
- GNU ld's PE options take one dash or two (`-Wl,-kill-at`,
  `-enable-stdcall-fixup`), as ld's do. An ELF link refuses them
  (`--dynamicbase`, `--heap`, `--pdb`, ...) as unknown flags, as GNU ld's
  ELF emulations do. GNU ELF `--out-implib` writes a symbol-only ELF import
  library with absolute global definitions; `--cmse-implib` selects the ARM
  Secure Gateway variant.
- `--subsystem <name|number>[:major[.minor]]` takes GNU ld's names
  (`native`, `windows`, `console`, `posix`, `wince`, `xbox`) or a number
  below 65536 in C syntax, and sets only the version parts given; anything
  else (lld-link's `efi_application`, say) is GNU ld's "invalid subsystem
  type". The version is read as GNU ld reads it, with `strtoul`
  (`console:` is version 0), and text left over after it is GNU ld's "bad
  version number" warning. Without `-e`, a GNU-style link takes GNU ld's
  entry: a DLL's is `DllMainCRTStartup` (`_DllMainCRTStartup@12` on x86),
  and an executable's follows its subsystem alone (`mainCRTStartup`,
  `WinMainCRTStartup` for `windows` and `wince`, `NtProcessStartup`,
  `__PosixProcessStartup`), never a wide startup a `wmain` suggests. A GNU-style executable whose entry symbol is not
  defined starts at `.text`, as with GNU ld, which warns only for an `-e`
  symbol.
- GNU `--build-id[=style]` writes a debug directory with a CodeView record
  naming no PDB, as lld-link's `/BUILD-ID` does; `0x<hex>` sets its GUID as
  GNU ld reads it and `none` writes none. A GNU-style link puts its debug
  directory (also `--pdb`'s) in a `.buildid` section, as GNU ld does. A
  GUID the style fixes stays in the image and the PDB across incremental
  relinks.
- GNU `-u`/`--undefined` pulls the archive member defining the name (a
  name nothing defines is no error, as in GNU ld and lld's MinGW driver).
  `--wrap sym` renames each object's undefined `sym` to `__wrap_sym` and
  `__real_sym` to `sym` before it is read, with i386's leading underscore
  kept in front as GNU ld does. References inside LLVM bitcode are renamed
  too, as lld renames them: the three names stay out of LTO
  internalisation (`sym` and `__real_sym` out of inlining), and calls full
  LTO binds to a `sym` defined in the merged module go to `__wrap_sym`.
  `--defsym name=value` defines an absolute symbol (32-bit, as
  COFF holds it) and `--defsym name=other` resolves `name` to `other`, as
  `/ALTERNATENAME` does; any other expression is refused.
- `/STUB:file` starts the image with the file, a DOS program of 64 bytes
  or more starting `MZ`, padded to 8 bytes, and points `e_lfanew` past it
  whatever it held, as link.exe and lld-link do.
- `/vfsoverlay:FILE` reads LLVM's YAML overlay for input and library lookup,
  including `/DEFAULTLIB` and `/NODEFAULTLIB`. File mappings, directory contents
  and directory remaps, case sensitivity, external status names, relative roots
  and external paths, and fallback precedence follow lld-link. As in lld-link,
  VFS status supplies a filename that the ordinary filesystem then opens;
  `use-external-names:false` does not make virtual file contents available to
  that opening. Overlay files and their mapped inputs participate in relink
  invalidation. LLVM is not needed to read an overlay.
- An lld-link-style link searches the working directory, the `/LIBPATH`s,
  then `%LIB%` split at `;` on every host as lld-link splits it (outside
  `-lldmingw`; GNU-style links read no `%LIB%`, as GNU ld reads none).
  `/print-search-paths` lists them as lld-link does, less lld-link's own
  Clang resource directories, which Bald does not search.
- `/SECTIONLAYOUT:file` puts the output sections the file names (one per
  line, its first word) first, in its order, and the rest after them in
  their own, warning of a name given twice, as lld-link does; `.reloc`
  stays last.
- `/FIXED` omits base relocations on x64. `/DYNAMICBASE:NO` keeps them but
  disables ASLR. ARM64 requires ASLR. `/NXCOMPAT:NO`, `/ALIGN`, `/FILEALIGN`
  set the corresponding header fields. `/CETCOMPAT` emits extended DLL
  characteristics.
- `/DELAYLOAD` (x64, ARM64 and i386) builds delay-import descriptors and
  lazy thunks using `__delayLoadHelper2` (`___delayLoadHelper2@8` on
  i386), with unwind records on x64 and ARM64.
- `/GUARD:CF` emits function, IAT and longjmp target tables and the
  load-configuration directory; `/GUARD:EHCONT` adds exception-continuation
  targets (x64 and ARM64). Modes combine; `NOEHCONT`, `NOLONGJMP` and `NO`
  disable them.
- `/LLDMAP` (and GNU `-Map`) writes lld's link map. `/MAP` writes
  link.exe's format, as lld-link 23 does: each output section's runs of
  input sections, the publics by value with their `library:object`, the
  entry point, the static symbols and, with `/MAPINFO:EXPORTS`, the
  exports. Its addresses are bald's, whose layout is not lld-link's (bald
  keeps `.idata`, `.edata` and `.bss` in sections of their own).
- Call-graph profile ordering uses ELF's C³ clustering, honoring live
  sections, ICF representatives and `$` section ordering.
  `/CALL-GRAPH-PROFILE-SORT:NO` disables it;
  `/CALL-GRAPH-ORDERING-FILE:<path>` and `--call-graph-ordering-file` add
  edge counts, and `/PRINT-SYMBOL-ORDER:<path>` writes the profiled
  sections' COMDAT symbols in the sorted order, as lld-link does. Profile-driven links reuse unchanged outputs and rebuild after
  input edits.
- `.res` inputs and embedded manifests are merged with `cvtres.exe` and
  `mt.exe` on Windows, or `llvm-cvtres` and `llvm-mt` elsewhere. The
  `/MANIFESTINPUT` merge is kept beside the relink cache under a digest of
  its inputs, so an unchanged relink neither reruns the merger nor loses its
  null-link and patch proofs. In a GNU-style link, the `.rsrc` directories
  of precompiled resource objects (windres, cvtres) merge with each other
  and with `.res` inputs into one directory, as GNU ld and lld's MinGW mode
  merge them; a resource defined twice is lld's "duplicate resource" error
  (`/FORCE:MULTIPLERES` keeps the first). An lld-link-style link takes one
  resource object alone and refuses more, as lld-link does.
- `/MANIFEST` writes the generated manifest (UAC settings and
  `/MANIFESTDEPENDENCY` values from the command line and objects) beside
  the image, or to `/MANIFESTFILE`, for a later `mt.exe` step, as CMake's
  Windows executable links expect. `/MANIFEST:EMBED[,ID=n]` embeds it
  instead; `/MANIFEST:NO` writes none. `/MANIFESTUAC:level=... uiAccess=...`
  settings go into it as written, and `/MANIFESTUAC:NO` leaves them out.
- `/DELAY:UNLOAD`, `/DELAY:NOBIND` and `/VERBOSE` are accepted and, as by
  lld-link, otherwise ignored, as are the link.exe options lld-link 23
  takes only for compatibility (MSBuild passes the first two on every
  link): `/ERRORREPORT:`, `/TLBID:`, `/TLBOUT:`, `/IDLOUT:`, `/IGNOREIDL`,
  `/LTCG[:...]`, `/LTCGOUT:`, `/ILK:`, `/MAXILKSIZE:`,
  `/ASSEMBLYDEBUG[:...]`, `/THROWINGNEW`, `/EDITANDCONTINUE`, `/FASTFAIL`,
  `/KERNEL`, `/PDBCOMPRESS`, `/EMITPOGOPHASEINFO`, `/NOCOFFGRPINFO`,
  `/NOEXP`, `/NOVCFEATURE` and `/GUARDSYM:`.

### DWARF and the COFF symbol table

GNU-style links keep the inputs' DWARF `.debug_*` sections as GNU ld does:
discardable, read-only sections after the others, in its script's order,
with long names written `/N` into the string table. Their relocations
apply (addresses as virtual addresses, section offsets), add no base
relocations, and name address zero for code that COMDAT selection or
`--gc-sections` dropped; debug information keeps nothing else alive. The
image ends with a COFF symbol table, so `nm`, `addr2line` and gdb read the
image as they read GNU ld's (gdb resolves the same lines and breakpoints):
the inputs' named function and data symbols (an external one only where
resolution chose it), then the linker's own definitions, import thunks and
`__imp_` slots. `-S` drops the DWARF, `-s` the symbol table too; `-x`
leaves the local symbols out of it and `--retain-symbols-file` keeps only
the names listed, as in GNU ld. GNU `-N` makes `.text` writable, as GNU
ld's PE emulation does.
lld-link-style links apply `/DEBUG` values in order, as lld-link does:
`/DEBUG` (`FULL`, `GHASH`, `NOGHASH`; `FASTLINK` warns and means `FULL`)
writes a PDB and keeps the DWARF, `DWARF` keeps the DWARF and writes the
symbol table, `SYMTAB` writes the symbol table, `NODWARF`/`NOSYMTAB` undo
those, and `NONE` resets them all; `/PDB` without a PDB-writing `/DEBUG` is
ignored. `DWARF` without a PDB still writes a CodeView debug directory
entry, its record all zeros (no signature), as lld-link does. Its symbol
table, like lld-link's, lists the linker's own symbols (`__guard_*`, the
pseudo-relocation list bounds) only where an input refers to them. GNU ld's table also
lists section and file symbols; bald's does not.
A GNU-style link writes every long section name (`/N`) into the string
table, as GNU ld does. An lld-link-style link, like lld-link, writes one
only for a discardable section such as `.debug_info`; a section mapped at
run time keeps the first 8 bytes of its name, as link.exe and lld-link
write it, so a program that looks its sections up finds them. Each long
name warns, as in lld-link, unless some `/DEBUG` value was `DWARF`. The
string table is written only when there is a long name or a symbol table.

GNU-style PE scripts accept exact `OUTPUT_FORMAT(pei-*)` and
`OUTPUT_ARCH` target constraints and check them against the input machine.
`INPUT`/`GROUP` scripts can carry these constraints. GNU PE `SECTIONS` scripts select and rename input sections, preserve first-match
selection, sort contributions, align them, define symbols and emit generated
bytes. `INSERT BEFORE`/`AFTER` fragments and full replacement scripts are
supported, including GNU ld's default `i386pep` script. KEEP rules participate in
section GC. Replacement scripts evaluate header sizes, explicit output addresses,
section queries and symbol arithmetic against the final image layout; their
constructor tables and native import directory/IAT retain their script positions.

Unsupported combinations are diagnosed: MEMORY/PHDRS region layout, separate
load addresses, and ICF with scripts. Native incremental proof recording remains
disabled for scripted images. F1645 records the implementation and reference
qualification; its earlier documentation-only resolution has been superseded.

GNU-style links define the symbols GNU ld's PE script and emulation do:
`__data_start__`/`__data_end__`, `__bss_start__`/`__bss_end__`,
`__IAT_start__`/`__IAT_end__`, the `___crt_x?_start__`/`_end__` and
`___tls_start__`/`___tls_end__` markers, `__rt_psrelocs_start`/`_end`/
`_size`, and the header settings as absolute values (`__dll__`,
`__major_os_version__`, `__section_alignment__`, ...). Input definitions
take precedence; `__end__` stays undefined, as in GNU ld.

### PDB

`--pdb` writes a deterministic PDB: per-object modules (each named in its
S_OBJNAME by the object's own record where it has one, as lld-link and GNU
ld copy it), merged CodeView types
in TPI/IPI, remapped function/local/inline symbols, source checksums and
relocated line tables. Type-server PDBs (`/Zi`) and precompiled types (`/Z7`
with `/Yc`/`/Yu`) are supported; include the PCH provider object. An object
whose type-server PDB is missing, unreadable or of another build links
without its debug information, with lld-link's LNK4099 warning. PCH types
use the scalar merger, and debug-type edits under PCH fall back to full links.
As in lld-link's PDBs, publics include import slots (`__imp_x`) and thunks,
and, as no functions, the delay-load code's symbols lld-link defines:
each DLL's resolver `__tailMerge_<dll>` (lowercased) and each load thunk of
an import by name `__imp___load_<name>`;
an archive member's module is named for the member and its object for the
absolute archive path, and relative object and source paths are made
absolute (the thunks are those of imports the image names bare; see
**Imports** above). A public is a function only when its COFF symbol has the
function type, as in lld (a MinGW import library's untyped thunks are
not); a GNU-style link's `--pdb` follows GNU ld instead, flagging every
public defined in code. The object Bald makes for the command line's
directives (`/include`, `/alternatename`, `/defaultlib`, and `/delayload`'s
`/include:__delayLoadHelper2`) and the one for `--defsym` get no module, as
lld-link and GNU ld have no such objects. Each input section in the image
has a section contribution, empty ones included, as in lld-link, but for
one case: lld-link merges `.bss` into `.data`, so when every `.bss` input
is empty it still records them, and their `S_COFFGROUP`, with no length
at the end of `.data`; Bald keeps `.bss` a section of its own and leaves
an empty one out of the image, so those empty inputs have no section to
be recorded in. An input section's contribution carries lld-link's
`DataCrc`: LLVM's JamCRC from 0 (zlib's CRC-32 from 0, not inverted at the
end) of the section's raw bytes in its object, before relocation, and
0xFFFFFFFF for a section with no raw data (uninitialized data), which is
what an LLVM built with zlib computes there (one without zlib writes 0);
`RelocCrc` is 0, as lld-link leaves it, and the linker's own
contributions have no CRCs. Nothing we know of reads them back (DIA
exposes them as `IDiaSectionContrib::get_dataCrc`/`get_relocationsCrc`);
the relocation pass takes each CRC as it copies the section, so a large
link pays almost nothing for it. The last module is lld-link's `* Linker *`: the PDB path in the DBI's
EC name table, the linker's `S_COMPILE3`, an `S_ENVBLOCK` (working
directory or `/PDBSOURCEPATH`, program, PDB and the options after
response-file expansion, inputs and bald's own process controls left out)
and an `S_SECTION` per image section, each followed by lld-link's
`S_COFFGROUP`s of its input sections' names (none in a GNU-style link, as
for MinGW); its contributions are lld-link's of linker-made chunks: import
thunks, the import, delay-import and export tables piece by piece,
delay-load code and unwind data, base relocation blocks, the debug
directory and its data, guard tables, each common symbol (whose span the
`.bss` group takes in), and, as in lld's MinGW mode, the head and
terminator of each of MinGW's constructor and destructor lists, in a
GNU-style link too. (lld's MinGW mode also bounds the runtime
pseudo-relocation list with two empty chunks; an empty list has no
storage in Bald, nor do its bounds contributions.) Before it, as in lld-link, each
DLL with import thunks has a `<dll>` module without a stream and an
`Import:<dll>` module with an `S_THUNK32` per thunk, both naming the import
library. Incremental patches keep these records as a fresh link writes
them; a re-placing
patch that changes the image's section table (`.reloc` grows, shrinks or
goes) updates the PDB's section headers, section map and `S_SECTION`
records to match. `/PDBPAGESIZE`, `/PDBALTPATH`, `/PDBSOURCEPATH`, `/TIMESTAMP`, embedded
`/NATVIS` and `/PDBSTREAM:name=file` (a named stream of the file's bytes;
one that cannot be read is skipped with lld-link's warning) are supported; as in lld-link, `/PDBSOURCEPATH` roots relative
module, object and source names, in its own path style (POSIX when it
starts with `/`, Windows otherwise), keeping a `\\server` or `//server`
network root; LLVM and native DIA read the injected sources. Name
and address indexes support CDB symbol lookup, source breakpoints, locals and
stacks. Application-level debugger parity is not yet validated (see
[Windows validation](../scripts/windows-perf.md)).

### Incremental relinking

`/INCREMENTAL` or `--incremental` enables reuse; `/INCREMENTAL:NO` keeps full
links. `BALD_CACHE=0` disables reuse but keeps the incremental layout; an
explicit `BALD_CACHE` path sets the cache location.

- Null links use the shared proof (content verification after timestamp
  changes, library-search misses), plus PDB and import-library outputs,
  compiler PDB dependencies, the working directory and `LIB`.
- Compatible AMD64 and ARM64 object edits patch contributions in place and
  update the PE/PDB GUID together. A rebuilt static library patches its
  changed linked members, named `library(member)`, when its symbol index
  (by member name), import records and bitcode are unchanged; native members
  the link left out may change freely. Members that share a name keep an
  offset-based name and link in full when their library changes. `.text`, `.data`, `.rdata` and `.xdata`
  use ELF's growth-slot ladder; function and unwind data may grow within a
  slot, and existing `.pdata` records are matched to their sorted positions.
- PDB: fixed-size CodeView line/checksum edits update pages directly. Broader
  edits reuse relocation bindings, rebuild changed debug modules and repair
  procedure references and DBI sizes. Streams keeping their page count update
  in place (including logical resizing), writing adjacent dirty pages in
  batches; resized streams use the MSF packer. Unchanged modules, symbol
  indexes and type indices are reused.
- Unique module-owned type payloads may change if their reference graph and
  deduplication are stable. Added calls may reuse retained bindings if every
  original call edge remains. New local type graphs replay the type interner
  against the module's original prefix. Additions that keep original type
  identities may renumber later modules (symbols, inlinee IDs and type
  records repaired together, with a saved baseline for chained edits and
  reversions).
- Full link required for: slot overflow; changed symbol/section identities or
  addresses; unavailable call bindings; removed original call edges; other
  new relocation bindings; moved base relocations; new unwind records;
  shared-type changes; new source names; a library that may select
  different members; ICF;
  renumbering when a baseline type disappears or several modules change type
  graphs; input-path renames; links running external resource converters.
  After renumbering, other modules keep code-only patching but lose type-edit
  proofs until a full link. Type-server PDBs use the narrower patch path.
- Supported cases are tested against scratch links with the same incremental
  layout.
- When the in-place patch cannot apply, a **re-placing patch** lays the
  changed objects out again within the image: sections that outgrow their
  slots, and new sections, go to tail reserves; external definitions keep
  their addresses (a moved function leaves a jump behind); the exception
  table, base relocations and the changed PDB modules, contributions and
  global references are rebuilt. It handles added code, string literals and
  helper functions, function growth in objects without `/Gy`, changed or
  removed types (appended to the type streams, renumbering nothing), and
  new imports (a new import directory in `.idata`'s reserve). A rebuilt
  library's index may change in entries naming the re-placed members. Its
  output matches a full link in behaviour, not bytes. It handles x64 and
  ARM64, `/GUARD:CF` tables, and an object's first edit (from where the
  full link recorded its contributions); a definition nothing else uses
  may move or go away. A new call into a library member the image lacks
  pulls that member in, with a PDB module, and a name moving between
  objects keeps its old address; so do rustc's codegen units coming and
  going. Data may move when every object using it re-places too, or to
  another object of the patch that can hold it at its old address, and a
  new static initializer takes a spare table entry. Incremental links keep
  what `/OPT:REF` would drop. It falls back when other data an unchanged
  object uses would move, a library could select different members, or a
  COMDAT is selected by contents.

### ARM64 and validation

ARM64 uses the same pipeline (machine inferred from objects) with
ADRP/ADD/LDR page-relative pairs, BRANCH26/19/14, ADDR64/ADDR32NB, an
`adrp`/`ldr`/`br` import thunk and 8-byte RUNTIME_FUNCTIONs. Branches that
may not reach their targets go through `adrp`/`add`/`br` thunks in islands
inside `.text`, right after the input section that needs them, as lld-link
places its thunks; later branches to the same target share an island's
thunk while it is in reach. An ADRP or ADR to an absolute address out of
its reach (such as a symbol `/FORCE:UNRESOLVED` leaves at zero) becomes a
MOVZ of the address (for ADRP, its page) into the same register, so the
reference reads that address where lld-link truncates the delta and reads
elsewhere; an address that is negative or above 0xffff is refused. It is
verified
with `llvm-readobj` and against `lld-link`; ARM64 execution on a native
Windows loader is not yet tested (a qemu carrier runs emitted code,
relocations and an import thunk).

x86-64 output runs under Wine: a Bald/LLD matrix (archive reachability,
COMDAT unwind associations, common/weak resolution, function and data imports
from several DLLs), MinGW-w64 C and C++ programs (stdio, archives, C++
exceptions), native TLS across threads, and bald DLLs (entry points, function
and data exports, rebasing).

## LLVM LTO (Mach-O and PE)

- Clang bitcode links on PE x64/ARM64 and Mach-O, including lazy regular and
  thin archives, mixed native objects, exports, compiler-requested libraries
  and CodeView debug info. MSVC `/GL` objects are not LLVM bitcode.
- GCC `-flto` MinGW objects (GIMPLE in `.gnu.lto_*` sections, marked
  `__gnu_lto_slim`) need GCC's linker plugin, which bald drives only for
  ELF: a PE link reports them as IR inputs without an available plugin.
  `-ffat-lto-objects` objects link from their machine code. A clang
  fat object (machine code with its bitcode in `.llvm.lto`) links from
  its machine code too, or with lld-link's `/fat-lto-objects` from its
  bitcode, loose or as an archive member, as in lld-link. ELF's
  `--fat-lto-objects` likewise selects `.llvm.lto` through the LLVM linker
  plugin, including lazy archive members; `--no-fat-lto-objects` (the
  default) selects machine code. The last spelling wins.
- PE and direct Mach-O links default to the installed libLTO selected by
  `cargo build`. PE falls back to the compiler's libLTO beside tools on `PATH`
  if that SDK is no longer installed. Bitcode from a newer LLVM than that
  libLTO's takes libLTO from the nearest installed LLVM at least as new, found
  as for ELF's LLVMgold (see [LTO](#lto)); the newest producer among the
  bitcode inputs and archives' bitcode members decides (a release only a
  member needs is passed over if not installed). With none, the link says
  which release to install. `--lto-library PATH`
  selects it (and selects PE). A bitcode-only lld-link command line takes
  the machine from the bitcode's triple, as lld-link does; a GNU-style
  bitcode-only PE link needs `-m i386pep` (or `i386pe`, `arm64pe`). Bald's `--lto-library`, `--lto-adapter` and
  `--lto-cache-dir` are not GNU options: an lld-link command line keeps
  lld-link's rules with them (e.g. refusing a SAME_SIZE/ANY COMDAT mix).
- ThinLTO compiles modules in parallel and honors `--threads=N` (on PE
  also lld-link's `/opt:lldltojobs=N|all`). Object caching:
  `--lto-cache-dir PATH` or `/lldltocache:PATH` (PE), `-cache_path_lto
  PATH` (Mach-O); on PE `/lldltocachepolicy:` prunes the cache as in
  lld-link. Changed modules and dependents recompile. An incremental link
  (`/INCREMENTAL` or `--incremental`) that names no cache keeps one at the
  relink cache's path plus `.thinlto`, pruned as on ELF (see
  [Parse cache and incremental relinking](#parse-cache-and-incremental-relinking));
  index-only and emitting links do not. A GNU-style (MinGW)
  PE link takes ld.lld's spellings of these as ld.lld's MinGW driver
  passes them to lld-link: `--thinlto-cache-dir=`,
  `--thinlto-cache-policy=`, `--thinlto-jobs=`, `--lto-CGO<n>` (the
  code-generation level, which ELF links refuse) and clang's
  `-plugin-opt=O<n>`, `-plugin-opt=mcpu=`, `-plugin-opt=jobs=` and
  `-plugin-opt=-<llvm option>`.
- Mixed full-LTO/ThinLTO inputs use separate pipelines with coordinated
  prevailing definitions, so module flags need not match. Native references,
  exports, interposition and selected archive members decide which
  definitions survive. COMDATs use native selection before combined
  optimization. Mach-O repeats LTO if code generation pulls more archive
  members.
- Mach-O `-object_path_lto PATH` keeps the native object (a directory of
  numbered objects when there are several). Unchanged links can reuse the
  output.
- Mach-O `-mcpu CPU` selects the LTO CPU default for both full LTO and
  ThinLTO, including the libLTO C API fallback. Per-function target
  attributes remain LLVM's own. CPU selections participate in cache identity.
  `-save-temps` uses the matching LLVM helper to save intermediate bitcode,
  resolution reports, ThinLTO indexes and each native task's object next to
  the requested output. Requested stages are regenerated after cache hits;
  ordinary image-only null-link proofs do not skip these side outputs.
- Options: `-mllvm OPTION` (also `/mllvm:OPTION` and `-mllvm:OPTION` on
  PE), `--lto-O0` to `--lto-O3` (`-lto-O0`…`-lto-O3` on Mach-O,
  `/OPT:LLDLTO=N` on PE, with `/OPT:LLDLTOCGO=N` for the code-generation
  level and `/OPT:LLDLTOPARTITIONS=N` for full LTO's partitions;
  `/lto-obj-path:` is taken and, as in lld-link 23 without
  `/thinlto-index-only`, writes nothing). ThinLTO
  caches are namespaced by backend arguments. ELF uses `--plugin-opt`
  instead.
- PE `/thinlto-index-only[:FILE]` writes the selected modules' `.thinlto.bc`
  files instead of linking an image. FILE receives the corresponding native
  module names. `/thinlto-emit-imports-files` adds `.imports` dependency
  lists during this stage; without index-only it has no output effect, as in
  lld-link. `/thinlto-prefix-replace:OLD;NEW[;NATIVE]` and
  `/thinlto-object-suffix-replace:OLD;NEW` map the index and module paths.
  Full-LTO inputs get empty index companions; unselected lazy inputs get
  none. `/lto-obj-path:FILE` retains the regular LTO native object during
  index-only. Index-only stages validate the configured cache directory and
  bypass the native-object cache.
- PE `/lto-sample-profile:FILE` and `/lto-cs-profile-file:FILE` apply sample
  and indexed context-sensitive profiles to full and ThinLTO.
  `/lto-cs-profile-generate` inserts context-sensitive instrumentation;
  combined with `/lto-cs-profile-file`, FILE names the runtime profile output
  and need not exist. Instrumented images need the profiling runtime, as in
  lld-link. Profile inputs are recorded as dependencies and included in
  reproduction archives. Their contents and generation mode contribute to
  the code-generation cache identity, so changing a profile at the same path
  forces recompilation.
- PE `/lldsavetemps` saves LTO's resolution report, intermediate bitcode,
  combined ThinLTO index and native objects, using lld-link's output and
  input-module filenames. `/lldsavetemps:STAGE` selects one stage per
  occurrence: `resolution`, `preopt`, `promote`, `internalize`, `import`,
  `opt`, `precodegen`, `prelink` or `combinedindex`. Repeated requests
  regenerate missing files, including with `/lldltocache` configured.
- PE `/dwodir:DIR` sends full LTO and ThinLTO split DWARF units to DIR,
  creating it as needed, and retains their skeleton references in the image,
  as lld-link does for clang-cl's `-flto -gsplit-dwarf` links.
- Mach-O takes ld64.lld's LTO options: `--thinlto-index-only[=FILE]` writes
  each bitcode input's `.thinlto.bc` (and FILE, the native objects they
  stand for) and no image; `--thinlto-emit-imports-files`,
  `--thinlto-prefix-replace`, `--thinlto-object-suffix-replace`,
  `--thinlto-jobs`, `--lto-partitions`, `--lto-debug-pass-manager` and
  `--lto-CGO<level>` (in a command line with `-arch`) reach the helper.
  `--thinlto-cache-policy` and ld64's `-prune_interval_lto`,
  `-prune_after_lto` and `-max_relative_cache_size_lto` prune the
  `-cache_path_lto` cache, combined in order as ld64.lld does, through the
  helper or libLTO's C API. Options needing the helper fail without one.
  Refused: `--lto-emit-asm` (ld64.lld does not take it), `--lto-obj-path`
  and `--thinlto-cache-dir` (spelled `-object_path_lto` and
  `-cache_path_lto`), `--lto-whole-program-visibility` and the PGO and
  remarks options.
- Emitted LTO output, as LLD 23 writes it, with no image linked: Mach-O's
  `--lto-emit-llvm` and lld-link's `/lldemit:llvm` write the optimized
  bitcode to the output (LLD writes each LTO task's module there in turn;
  Bald writes the last task's, which is what one ThinLTO job leaves).
  `/lldemit:asm` writes the regular LTO module's assembly to
  `<output>.lto.s` (`.lto.<n>.s` for later partitions) and each ThinLTO
  module's to `<its directory>/<output's name>.lto.<its stem>.s`;
  `/lldemit:obj` is the default. In a MinGW link, `--lto-emit-asm` is
  `/lldemit:asm` as ld.lld's MinGW driver passes it, and Bald takes
  `--lto-emit-llvm` too, as `/lldemit:llvm`. wasm-ld 23 has neither option.
  The output cache is bypassed. A helper with an older request ABI is
  refused, and discovery passes it over: rebuild it with `bald-lto-build`.
- **LTO helper.** `cargo build` compiles and embeds the matching LLVM shared
  helper using an installed SDK (`LLVM_CONFIG` selects it, `CXX` overrides the
  compiler). For another SDK or packaging, build a separate helper with
  `cargo run --locked -p bald-lto-build -- --llvm-config /path/to/llvm-config`,
  or with `bald-lto-build` installed by `cargo install --locked --git
  https://github.com/kevinheavey/bald bald-lto-build`; it carries the helper's
  sources. The default `lto` Cargo feature requires a usable shared LLVM SDK;
  a missing SDK or helper build failure stops the build with installation
  instructions. `--no-default-features` builds without the SDK and disables
  LLVM LTO and GNU plugin LTO (including GCC), while retaining object linking.
  On Windows, the prebuilt MSYS2 CLANG64 LLVM and Clang packages supply
  matching headers, import libraries and shared `libLLVM`/`libLTO.dll`.
  Set `LLVM_CONFIG` to that installation's `bin/llvm-config.exe`; Cargo uses
  its GNU-ABI C++ compiler even with an MSVC Rust host. The standard LLVM
  Windows installer links `LTO.dll` statically and is insufficient. The
  alternative `scripts/build-pe-llvm-sdk.py` builds a pinned MSVC DLL SDK.
  It is searched beside libLTO, in its adjacent `bin`, beside bald and on
  `PATH`, then checks a helper-only release catalog at
  `lib/bald/lto-helpers/helpers.json` beside the installation's `bin`, matching
  the exact LLVM runtime and this Bald's helper sources and verifying the
  helper's SHA-256. A matching release helper needs no SDK development files
  or runtime compilation. Without one, it tries the Cargo-built embedded helper from a private content-hashed
  cache; `--lto-adapter PATH` overrides. For a selected libLTO (including an
  explicit `--lto-library`) with none of these, bald builds the
  helper once into that cache when the LLVM's development files and
  `clang++` are installed, and otherwise says how to build it. A previously
  built helper is reused without those development files; its LLVM runtime
  must still be installed. A discovered
  helper that does not load with libLTO (built for another LLVM, or for
  another build of the same release so that libLLVM lacks a symbol it
  needs) is skipped; `--verbose` reports each one, and the error when
  nothing serves names them and why. On PE a missing or incompatible
  helper is an error. On Mach-O without a matching helper (always the case
  for Xcode's libLTO, which ships without the headers a helper needs), bald
  uses libLTO's C API as Apple's linker does: roots and names also defined
  natively are preserved, the rest internalized; ThinLTO and full-LTO inputs
  sharing a name compile together as full LTO; libLTO parses the optimization
  level once per process. A helper named with `--lto-adapter` or
  `BALD_LTO_ADAPTER`, or recorded in a packaged backend, that fails to load
  is still an error.
- The helper runs in process and shares the LLVM runtime with libLTO. Wasm
  uses the same helper. Native and Wasm ThinLTO caches fingerprint the helper,
  the loaded LLVM runtime (by address, not version string), backend arguments
  and codegen settings. PE profile paths and contents also participate in
  the identity. Profile and index-only native-object controls require helper
  request ABI 5; automatic discovery skips older helpers and can build a
  matching replacement as described above.
- Sessions sharing an LLVM runtime must use the same process-global backend
  arguments; conflicts are errors. Optimization level and thread count are
  per link. Entry into LLVM is serialized across sessions; LLVM parallelizes
  code generation within a link. Loaded LLVM libraries stay resident.

## AArch64 ELF

Static, `-fpic` and PIE executables; dynamic linking (PLT/GOT, JUMP_SLOT,
GLOB_DAT, RELATIVE); shared objects; TLS variant 1 (LE, IE, and GD via
TLSDESC or `-mtls-dialect=trad`'s `__tls_get_addr` call, kept in shared
objects and relaxed to LE/IE in executables, where the rewritten call needs
no `__tls_get_addr` definition, as in GNU ld; LD likewise); IFUNC
(`.iplt`, IRELATIVE); range-extension veneers for calls beyond ±128 MB in
thunk islands distributed through `.text`, so `.text` size is unbounded.
An island after a script's last input section goes before the section's
trailing commands (`. = ALIGN(8); _etext = .;`), as GNU ld places its
stubs, so a trailing alignment absorbs it rather than the section growing
past the script's end; the same holds for 32-bit ARM's thunks. Where
erratum stubs and an island meet, after the last input section or between
two, the island follows the stubs and any BTI landing pads follow it, so
none is written over another.

- **Less common relocations**, as GNU ld carries them out: the literal
  `ldr` of a GOT slot `-mcmodel=tiny` code uses (`GOT_LD_PREL19`, and
  `TLSIE_LD_GOTTPREL_PREL19` for initial-exec), the large model's
  initial-exec `movz`/`movk` of a slot's offset from
  `_GLOBAL_OFFSET_TABLE_` (`TLSIE_MOVW_GOTTPREL_G1`/`_G0_NC`), all keeping
  their slots in every output; signed and PC-relative MOVW
  (`MOVW_SABS_G0`–`G2`, `MOVW_PREL_G0`–`G3`). GNU preserves unchecked
  opcodes; ld.lld chooses MOVN using the shifted slice's bit 16, including
  unchecked forms. Both drivers select PREL_G3's MOVZ/MOVN opcode from the
  sign and complement the immediate for MOVN;
  and local-dynamic TLS (`TLSLD_*`): the small and tiny sequences keep the
  module's tls_index pair in a shared library and become `mrs x0,
  tpidr_el0; add x0, x0, #16` in an executable, as in GNU ld, and the
  DTPREL forms take a variable's offset in the TLS block. In a PIC output,
  narrow absolute fields against a global that does not move are refused
  as GNU ld refuses them in GNU mode (ABS16/ABS32 against an undefined weak
  reference; MOVW_UABS_G0_NC–G2_NC and G3 against any global) and as lld
  does in ld.lld mode (any of them against a symbol the loader may bind).
  GNU as and ld know no large-model local-dynamic form; `TLSLD_MOVW_G1`/`_G0_NC` and
  `TLSLD_LD_PREL19` are refused. lld 23 has the MOVW and `GOT_LD_PREL19`
  forms but none of the TLS ones.
- **GOT relaxation** (as lld and mold): an `adrp`/`ldr` GOT load
  (`R_AARCH64_ADR_GOT_PAGE` then `R_AARCH64_LD64_GOT_LO12_NC` on the next
  instruction, same symbol, zero addends, same register) of a defined,
  non-preemptible, non-IFUNC, non-absolute symbol becomes `adrp`/`add` with
  no GOT slot. A symbol any other reference needs a slot for keeps it for all
  references. A target more than ±4 GiB of pages from a relaxed site (data
  past a huge `.bss`) keeps its slot and every load of it, as in lld: the
  layout is redone with slots for such targets. `--no-relax` keeps every GOT
  load, as in lld (GNU ld never relaxes them).
- **Initial-exec TLS relaxation.** A validated same-register pair in an
  executable becomes MOVZ/MOVK for a local offset fitting 32 bits. For other
  forms a local offset fitting 16 bits uses a full MOVZ into the load's
  destination, preserving the GOT-page calculation in the base register.
  Other forms retain their GOT access. Both drivers avoid GNU ld and LLD's
  stale upper bits from an unmatched MOVK.
- **Undefined weak symbols.** A `b`/`bl` to one that no PLT entry stands
  in for (a static or static-pie link) becomes a NOP, as in GNU ld (lld
  branches to the next instruction); a dynamic executable (including a PIE
  that names its interpreter with `-dynamic-linker` but links no shared
  library) calls it through a PLT entry the loader may bind. An `adrp` to
  one addresses its own page, and an `adr`, a literal `ldr` or a relative
  word the place plus the addend, as in GNU ld and lld, so they are in range
  from code at any address. A PIE whose loader may bind it refuses these
  PC-relative forms ("recompile with -fPIC"), as both do. An undefined weak
  thread-local nothing binds sits at TP offset 0 (its address is the thread
  pointer) for local-exec and the TLSDESC and traditional general-dynamic
  sequences an executable relaxes to it, as in lld and GNU ld (whose static
  TLSDESC link crashes, and which keeps the traditional call); an
  initial-exec slot holds `0 - TP` as in GNU ld.
- **`--fix-cortex-a53-843419`** (passed by Ubuntu's `aarch64-linux-gnu-gcc`)
  works as in lld: each code range of an executable section (between `$x` and
  `$d`; sections without mapping symbols are not scanned) is checked for an
  ADRP at page offset 0xff8/0xffc followed by the erratum sequence. As in
  GNU ld's default `full` form (and `=adr`), an ADRP whose page an ADR
  reaches becomes that ADR; otherwise (and always under `=adrp`) the final
  load/store moves to an 8-byte stub (`<insn>; b <next>`) replaced by a `b`.
  Stub room is reserved for every site, so `=adr` does not shrink the image
  as ld's does; an unused stub reads as zeros, as in ld's stub section. Stubs follow the last input section of the output section, or the
  site's own section if out of range (under a linker script too, the next
  input section, or the data and assignments the script places after the
  last one, moving past them, as GNU ld's stub sections and lld's patch
  sections sit among the inputs; the same holds for 32-bit ARM's erratum
  stubs). Layout repeats until no new sites
  appear; patched sites stay patched. Stubs have no `$x` or
  `__CortexA53843419_*` symbols.
- **`--fix-cortex-a53-835769`** works as in GNU ld (lld lacks it): a 64-bit
  multiply-accumulate directly after an independent memory operation moves to
  a stub.
- Both are off by default, turned off by `--no-fix-cortex-a53-843419` and
  `--no-fix-cortex-a53-835769`, ignored by `-r`, and cost nothing when unused.
- **Branch protection.** `.note.gnu.property`'s
  `GNU_PROPERTY_AARCH64_FEATURE_1_AND` (BTI, PAC, GCS) is AND-merged; an
  object's bits are those of its note or of the `aeabi_feature_and_bits`
  subsection of its build attributes (`.ARM.attributes`, where GCC 16
  records `-mbranch-protection`), as in mold. A BTI output gives every
  indirect-branch target the linker makes a `bti c`: PLT0, every PLT entry
  (24 bytes, as in GNU ld), IFUNC stubs, and a pad
  (`bti c; b target`) before the input section of any veneer target lacking
  a landing pad (as lld; compilers omit them from functions only called
  directly), under a linker script too. It also writes `DT_AARCH64_BTI_PLT`. `-z pac-plt`
  authenticates the loaded address with `autia1716` before each entry's
  branch and writes `DT_AARCH64_PAC_PLT`; under `ld.lld` it also marks the
  output PAC (GNU ld does not). `-z
  force-bti` marks the output BTI and warns for each input lacking it;
  `-z bti-report[=none|warning|error]` reports those inputs (bare means
  `warning`); GNU mode reports only with `-z force-bti`, while LLD 23
  reports independently of forcing the output feature. `-z gcs=always|never|implicit` forces, clears
  or merges the GCS bit. As in GNU ld (not lld or mold), `-z gcs-report=`
  reports objects lacking it only under `-z gcs=always`, where it defaults
  to `warning`; `-z gcs-report-dynamic=` reports shared libraries lacking
  it only when the output is marked GCS, never under `-z gcs=never`, and
  defaults to `warning` under `-z gcs=always`, otherwise `none`. The output
  (and a `-r` output) gets merged build attributes, as GNU ld 2.46 writes
  them: an `aeabi_feature_and_bits` subsection matching the merged
  property, plus the required `aeabi_pauthabi` signing contract when present.
  Malformed PAuth contract records are errors. Other corrupt property notes
  (running past their section, or a feature word of another size) draw GNU
  ld's warning, and the object's properties are ignored.

## RISC-V ELF

**riscv64**: static and PIE executables (medlow and medany), dynamic linking
(PLT/GOT, JUMP_SLOT, symbolic R_RISCV_64), shared objects. The RV64GC set:
HI20/LO12, PCREL_HI20/LO12 with auipc-label indirection, GOT_HI20, CALL_PLT,
BRANCH/JAL and compressed forms, RELATIVE, ADD/SUB/SET; TLS LE, IE, GD
(`__tls_get_addr` with `tls_index`); IFUNC.

- In a position-dependent image, GNU ld's rewrites for targets beyond an
  `auipc`'s reach: a PCREL_HI20 whose absolute address a `lui` reaches (an
  undefined weak symbol's 0, from code linked above 2 GiB) becomes `lui`,
  and a call to an undefined weak function becomes `jalr ra, 0(zero)`.
- Padding between input sections in code is zeros, as GNU ld (whose RISC-V
  fill and default script give no pattern) and ld.lld write it.
- A SET_ULEB128/SUB_ULEB128 pair's difference that the bytes the assembler
  reserved cannot hold, or a negative one, is refused, as by GNU ld and
  lld. ADD/SUB/SET fields naming an import are refused ("unresolvable", as
  GNU ld), as is one naming a shared library's preemptible IFUNC, in both
  modes (LLD 23 writes a meaningless value from a stand-in address). Both
  modes also refuse a pointer word naming such an IFUNC with a non-zero
  addend (glibc would add it to the resolver), including a known IFUNC imported
  from another library. ld.lld mode refuses a ULEB128
  field naming a symbol the loader binds, as lld. R_RISCV_SET32 writes the
  low 32 bits in both modes, including when an intermediate address is in
  the unsigned upper half: SET32/SUB32 pairs must retain valid label differences.
  This deliberately omits LLD 23's incorrect signed intermediate check.
  In a PIC output R_RISCV_32
  refuses an undefined weak reference and HI20 any global symbol (GNU ld),
  and in ld.lld mode either one any symbol the loader may bind (lld).
  GNU mode applies `R_RISCV_TLS_DTPREL32`/`64` in allocated sections too,
  as GNU ld does (lld refuses them).

- **Relaxation** covers GNU ld's rewrites but those to compressed
  instructions (see "Not done" below): `auipc+jalr` to `jal` (with
  R_RISCV_ALIGN fix-up), `tp`-relative access within 2 KB drops
  `lui`/`add tp`, and `gp`-relative access within 2 KB of
  `__global_pointer$` drops `lui`/`auipc` (only when the link defines
  `__global_pointer$`). `--no-relax` and `--no-relax-gp` disable them.
  The `lui`/`add tp` forms are decided per symbol over all of an object's
  code: a high part goes only when every low part naming that symbol, in
  any of the object's sections (a hot/cold split), is rewritten with it.
  A section ICF folded, or kept for others folded into it, runs code another
  object decides for, so the symbols it accesses that way keep their high
  parts in both objects. Under `--emit-relocs` a `%tprel_lo` rewritten onto
  `tp` keeps its TPREL_LO12 record (its immediate is unchanged; GNU ld
  writes its internal TPREL_I/TPREL_S, lld the same TPREL_LO12); records of
  deleted instructions and of `gp`-rebased accesses are left out.
- Relaxation is planned once on the unrelaxed layout, as in mold, reserving
  the bytes a distance can still grow (up to the largest section alignment
  in between, or a page across segments). Script-pinned, absolute and
  linker-defined targets are not relaxed. The writer refuses any relaxed
  instruction or trimmed `R_RISCV_ALIGN` padding the final layout puts out
  of reach. Targets brought into range only by other relaxations stay
  unrelaxed (unlike ld.lld's fixed point); relaxed calls match mold's, and
  `.text` can be slightly longer than a fixed-point result.
- IE and GD sequences are kept as emitted, as GNU ld does. TLS descriptors
  (`-mtls-dialect=desc`) stay descriptors in shared libraries (16-byte GOT
  slot, `R_RISCV_TLSDESC`) and relax in executables: to IE via a TP-offset
  GOT slot for imports, else to LE (`addi` from `zero` if the offset fits 12
  bits, `lui`/`addi` otherwise). Unneeded instructions become NOPs.
- RELA dynamic relocation places are left zero, as GNU ld and mold do on
  RISC-V; `--apply-dynamic-relocs` writes link-time values.
- In static images and static PIEs a GD `tls_index` carries module ID 1 at
  link time instead of a `DTPMOD` relocation.
- **Incremental relinks** follow the x86-64 rules (see "Parse cache and
  incremental relinking"). Relaxation decides from relocations and addresses
  alone and touches only the relocated instruction (the `auipc+jalr` pair
  for a call, the whole NOP run for `R_RISCV_ALIGN`), so the patch windows
  are exactly those bytes. The cache records each section's deletions, and a
  same-size edit to a relaxed section copies the bytes between windows to
  where the deletions moved them. An edit inside a relocated instruction
  falls back to a full link. Under `--incremental`, a function grows in its
  slot only if it has no relaxable relocations. riscv32 is not patched; an
  unchanged relink takes the null-link path.

**riscv32** (`-m elf32lriscv`, `elf32lriscv_ilp32f`, `elf32lriscv_ilp32`;
recognized by ELF class) supports everything riscv64 does (static, PIE,
static-PIE, dynamic, shared, `-r`, `--emit-relocs`, `--gc-sections`, ICF,
call/`tp`/`gp` relaxation, all TLS models including descriptors, IFUNC, copy
relocations, canonical PLTs), with mold's RV32 differences:

- `R_RISCV_32` is the pointer relocation (dynamic `R_RISCV_RELATIVE` or
  symbolic `R_RISCV_32`); `R_RISCV_64` in allocated sections is refused.
- 4-byte GOT slots; `TLS_DTPMOD32`/`TLS_DTPREL32`/`TLS_TPREL32`; PLT,
  `.iplt` and the IE rewrite of a descriptor load with `lw` (PLT0 uses
  `srli 2`).
- `Elf32_Rela` (12 bytes, `DT_RELAENT` 12) in `.rela.dyn`/`.rela.plt` and in
  `-r` output; `-z pack-relative-relocs` writes 4-byte RELR words.
- Inputs must agree on float ABI and RVE, may not claim RV64ILP32, and a
  `.riscv.attributes` arch string must be `rv32…`.
- Non-PIE base 0x10000, 4 KiB pages (GNU ld's).
- Not done: GNU ld's relaxation of calls to `c.jal` (RV32) and of tail
  calls to `c.j`, and of `lui` to `c.lui`, on riscv64 and riscv32. Only size
  is at stake: on riscv64 sqlite, GNU ld makes 215 more `c.j`, yet bald's
  `.text` is 1.6 KB smaller.

**Tests.** `scripts/test-riscv-relink.py` checks seeded relinks (null, patch,
`--incremental`) of relaxed code against scratch links. riscv64 tests link and
run real glibc programs (static and dynamic) under qemu-user and compare
against GNU ld: static relocations and call relaxation, PIE function/data/TLS
imports, lazy binding and interposition, IFUNC, C++ exceptions across a DSO,
and normalized dynamic metadata. riscv32 has no glibc here: freestanding
self-relocating programs (RELA, RELR, IRELATIVE, TLS, every TLS model, IFUNC,
relaxation) run under `qemu-riscv32-static` for ilp32, ilp32f and ilp32d;
shared libraries and dynamic executables are compared with ld.lld's.

## 32-bit ARM ELF

EABI5 little-endian (`-m armelf_linux_eabi` or `armelf`, or inferred from
`EM_ARM`): static, dynamic, PIE and non-PIE executables, shared libraries and
`-r` from mixed ARM and Thumb-2 code. REL addends are decoded from and written
back into their instruction fields (branch, MOVW/MOVT, PREL31, data word),
including for `-r` and `--emit-relocs`.


- **Options**: `--thumb-entry=SYM`; `--fix-v4bx` (each marked `bx rn`
  becomes `mov pc, rn`) and `--fix-v4bx-interworking` (a branch to GNU ld's
  glue, `tst rn, #1; moveq pc, rn; bx rn`, one per site); `--long-plt`; `--use-blx` (always so for the ARMv5TE
  and later code bald links); `--[no-]fix-arm1176` (GNU ld's default: no
  BLX immediate for ARMv5T to ARMv6K code but ARMv6T2, so a call changing
  state goes through a thunk; a pre-ARMv7 image's thunks end with `bx`,
  which changes state on every core with Thumb); `--[no-]fix-cortex-a8`
  (GNU ld's default for ARMv7-A: a 32-bit Thumb-2 branch whose first
  halfword ends a page, after a 32-bit non-branch, to a target in that page
  goes through a stub elsewhere, found as ld finds them, a call through
  the PLT judged by its PLT entry; unlike ld, BE8 code is scanned too);
  `--[no-]merge-exidx-entries` — the unwind
  table drops what GNU ld's walk drops (a CANTUNWIND after a CANTUNWIND
  always, an inline entry equal to the one before by default), so it says
  what ld's says, though it may be longer.
- **Relocations** (mold's `arch-arm32.cc`): `R_ARM_ABS32`, `REL32`, `TARGET1`
  (ABS32, or REL32 under `--target1-rel`), `TARGET2` (GOT_PREL; REL32 for the
  bare-metal `-m armelf`, or as `--target2=rel|abs|got-rel` says), `CALL`, `JUMP24`, `PLT32`, `THM_CALL`,
  `THM_JUMP24`, `THM_JUMP19`, `THM_JUMP11`, `THM_JUMP8`, ARM and Thumb
  `MOVW`/`MOVT` (absolute, PC-relative and static-base-relative), `SBREL32`,
  the `ALU_SB`, `LDR_SB`, `LDRS_SB` and `LDC_SB` groups, `PREL31`, `BASE_PREL`,
  `GOTOFF32`, `GOT_BREL`, `GOT_PREL`, `TLS_GD32`, `TLS_LDM32`, `TLS_LDO32`,
  `TLS_IE32`, `TLS_LE32`, `TLS_GOTDESC`, `TLS_CALL`, `THM_TLS_CALL`, `V4BX`,
  `NONE`, and beyond mold's set `THM_ALU_ABS_G0_NC`–`G3_NC` (Thumb-1
  execute-only code building an address a byte at a time, as lld and GNU ld
  link it) and the data halfword and byte `ABS16`/`ABS8` (range-checked
  signed or unsigned, as GNU ld checks them). Both personalities apply
  the Thumb state bit after address and addend arithmetic, as AAELF32
  specifies. Others are refused by name (as
  readelf names them), as are absolute MOVW/MOVT, address bytes and narrow
  data words against movable symbols in PIC output and `TLS_LE32` in shared
  libraries. Absolute MOVW/MOVT against a global the loader may bind (an
  undefined weak symbol in a PIE, a library's preemptible absolute symbol)
  are refused in PIC output, as by GNU ld (against any global) and lld, and
  `TLS_LDO32` against another module's thread-local is refused
  ("unresolvable"), as by both; ld.lld mode also refuses one against a
  shared library's preemptible thread-local, as lld does (GNU ld binds it
  to the library's own block). An executable's `ABS32`/`TARGET1` word in
  read-only bytes naming an import stays a symbolic text relocation under
  `-z notext` in a PIE or in ld.lld mode, as with GNU ld and lld (GNU mode's
  position-dependent executable gives it a canonical PLT entry or a copy,
  but keeps one naming a protected import symbolic, as lld does, where GNU
  ld copies it or makes its entry canonical anyway). `R_ARM_TLS_DESCSEQ`-style relaxation
  hints and pre-EABI relocations are refused.
- **Static base / RWPI.** Both drivers use the word-aligned start of the
  target symbol's load segment as the addressing origin for `SBREL32`,
  MOVW/MOVT BREL and SB group relocations.
- **Interworking.** Calls become BL or BLX to match the target state. State-
  changing B/B.W and branches beyond their reach (±16 MiB for Thumb, ±32 MiB
  for ARM-state BL/BLX/B, checked exactly as in GNU ld and lld) go through
  16-byte thunks (Thumb
  and ARM entries) in islands planned like aarch64's. An M-profile core
  (Cortex-M) has no ARM state, so its thunks are lld's Thumb-only ones:
  `movw`/`movt`/`bx ip` for ARMv7-M and ARMv8-M, and the `push`/`ldr`/`pop
  {r0, pc}` sequence for ARMv6-M (PC-relative forms in PIC output). An
  output section holding thunks is 8-aligned, as GNU ld aligns its stub
  sections, so they sit on a word even in 2-aligned Thumb code; a group at
  an input boundary off a word starts after two bytes of padding (and two
  more after it keep what follows aligned), so a link whose every boundary
  in reach is off a word still gets its thunks, as in GNU ld and lld. Calls to
  undefined weak symbols become NOPs. A local IFUNC's address is its ARM-state
  `.iplt` stub, so a Thumb call to it becomes BLX (and a B.W goes through a
  thunk), as in GNU ld and lld. A conditional Thumb B.W (`THM_JUMP19`) to an import or
  a preemptible export goes to the PLT entry's Thumb stub, as in GNU ld and
  lld (it has no thunk, so the stub must be within ±1 MiB).
- **PLT/GOT.** GNU ld's 20-byte PLT0 and 16-byte entries (Thumb `bx pc` stub
  plus three ARM instructions; the ARM entry is the canonical address).
  `.got.plt` reserves three words; lazy slots point at PLT0;
  `_GLOBAL_OFFSET_TABLE_` names `.got`. COPY relocations, canonical PLT
  entries, IFUNC (`R_ARM_IRELATIVE` always in `.rel.dyn`) and `.ARM.extab`
  personality references via the PLT.
- **TLS**: variant 1, 8-byte TCB; LE, IE, GD/LD (`DTPMOD32`/`DTPOFF32`),
  descriptors kept in shared libraries (`R_ARM_TLS_DESC`, synthesized
  trampoline) and relaxed to IE/LE in executables.
- **Unwinding.** `.ARM.exidx`/`.ARM.extab` are collected; the index is sorted
  after relocation, gets `EXIDX_CANTUNWIND` for undescribed code (range
  thunks included) and a terminating entry, and is merged as
  `--[no-]merge-exidx-entries` says. Tables a script leaves to orphan
  placement (`.ARM.exidx.ramfunc`) join `.ARM.exidx`, as in lld. A table a
  script places (`.ARM.exidx : { *(.ARM.exidx*) }`, or STM32CubeIDE's
  `.ARM`) is completed the same way, and what the script assigns after
  its inputs (`__exidx_end = .`) lies past every entry, thunks' included;
  a thunk's entry that merging drops (after undescribed code) takes no
  room. `PT_ARM_EXIDX` and
  `__exidx_start`/`__exidx_end` are provided. Under `--gc-sections` index
  entries live with their code; `-r` keeps `sh_link`.
- **Flags and attributes.** Inputs must be EABI5; BE8 inputs are refused
  here. `.ARM.attributes` emit merged requirements in both personalities,
  rather than LLD's first input bytes (which can understate the required
  architecture). Attributes are merged (the architecture as GNU ld combines
  them, so ARMv7-M with ARMv6-M is v7; 8-byte stack alignment only if all
  inputs preserve it). Architectures GNU ld cannot combine (ARMv4 with
  ARMv6-M, ARMv8-A with ARMv8-M) and different profiles other than 'S'
  with 'A' or 'R' (A- with M-profile code) are refused, as in GNU ld. `e_flags` state the hard/soft float ABI
  that the merged `Tag_ABI_VFP_args` describes; mixing VFP-register and core-register argument passing
  fails naming the input.
- **Layout.** Non-PIE base 0x10000; 64 KiB segment alignment (mold's). Code
  padding is zeros, as in GNU ld (an ARM `nop` would also follow Thumb code).
- **Erratum veneers** (off by default, as in GNU ld):
  `--vfp11-denorm-fix=scalar|vector` moves an ARM-code FMAC/DS-pipeline
  VFP instruction whose input the next instruction (or, in vector mode, the
  one after) overwrites to a veneer; `--fix-stm32l4xx-629360[=default|all]`
  splits each Thumb-2 LDM/VLDM of more than eight words (every one under
  `all`) into loads of at most eight in a veneer, and refuses one that is
  not last in its IT block. Sites and veneer instructions are GNU ld's,
  but for a long `vldmdb`, whose veneer loads its highest registers first
  (GNU ld's loads the lowest first, from the wrong words). Big-endian (BE8)
  code is scanned and patched as well. Every veneer slot is the 24 bytes a
  VLDM's takes; an LDM's 16-byte veneer is followed by UDF to fill it (GNU
  ld packs the shorter veneer). A stub out of branch range is an
  error, not a site left unfixed.
- **Options.** Also accepted: `--target1-rel`/`--target1-abs`,
  `--target2=rel|abs|got-rel`, `--pic-veneer`, `--[no-]long-plt`. Refused
  here: `--be8`, `--be32`.
- **ARMv8-M Security Extensions.** Each entry function `foo` whose object
  also defines `__acle_se_foo` at the same address gets GNU ld's Secure
  Gateway veneer (`sg; b.w __acle_se_foo`) in `.gnu.sgstubs` (32-byte
  aligned and padded; place it with `--section-start` or a script), and
  `foo` names the veneer in `.symtab`. GNU ld's checks on the symbols apply.
  `--cmse-implib --out-implib=FILE` writes the import library of absolute
  veneer symbols (from the layout, so `-s` does not empty it); `--in-implib=FILE` keeps an earlier library's veneer
  addresses, adds new veneers after them, and refuses a moved
  `.gnu.sgstubs`. Entry functions of extracted archive members get veneers too,
  as in GNU ld.
- **Mapping symbols.** Input mapping symbols are kept. Erratum stubs get
  their own, as GNU ld's veneers do: `$a` for VFP11 veneers and
  `--fix-v4bx-interworking` glue, `$t` for STM32L4xx veneers and Cortex-A8
  stubs. So do the PLT (`$a` and `$d` for PLT0, `$t` and `$a` for each
  entry's Thumb stub and ARM code, as GNU ld marks them), the IFUNC stubs
  and the range-extension thunks (each run of Thumb code, ARM code and
  literal), so disassemblers and debuggers decode them in their own state.
  None are added under `-s` or `--discard-all`.

Tests (`crates/bald/tests/elf_target_suites/arm32.rs`) run armhf glibc C and C++ programs under
`qemu-arm`: all image kinds, lazy binding, ARM/Thumb calls and tail calls
(direct, across a library, 40 MiB apart), every TLS model in both dialects,
IFUNC, C++ exceptions (with `--gc-sections`, `--icf=all`, via `-r`, across a
library with interposition), and dynamic relocations matching GNU ld's.

## LoongArch ELF

**loongarch64** (`EM_LOONGARCH`, LP64D/LP64F/LP64S, `elf64loongarch`,
inferred from objects): static, dynamic, PIE and static-PIE executables,
shared libraries, `-r`, `--emit-relocs`, `--gc-sections`, `--icf`.

- **Relocations** (mold's set): B16/B21/B26, ABS_HI20/LO12/64_LO20/64_HI12,
  PCALA_HI20/LO12/64_LO20/64_HI12 (including PCALA_LO12 on `jirl`),
  GOT_PC_* and GOT_* in every code model, TLS_LE/IE (absolute and
  PC-relative, 32/64-bit), TLS_GD/LD, TLS descriptors (with the extreme code
  model's `TLS_DESC64_PC_LO20`/`HI12`, which mold lacks), CALL36,
  32_PCREL/64_PCREL, ADD/SUB 6/8/16/32/64 and ULEB128, PCREL20_S2 (and TLS
  GD/LD forms), ALIGN, RELAX, MARK_LA, MARK_PCREL. Refused by name: pre-2.40
  `R_LARCH_SOP_*`, absolute TLS descriptor forms, 24-bit ADD/SUB.
  An ADD/SUB field naming a shared library's symbol is refused
  ("unresolvable") in both modes, where GNU ld 2.44 and LLD 23 write a
  meaningless value; in a shared library one naming its preemptible IFUNC
  measures to the IFUNC's PLT entry in both modes, as GNU ld does.
  Deliberate choice: the psABI defines `R_LARCH_GOT_PCADD_HI20`,
  `TLS_GD_PCADD_HI20` and `TLS_LD_PCADD_HI20` without an addend
  (`GOT+G-PC`, `GOT+GD-PC`); Bald adds A to the slot address, as LLD 23
  does, so the instruction pair names slot + A. `TLS_IE_PCADD_HI20` must
  have a zero addend, an error otherwise: LLD 23 adds A there too, which
  points the load past the TP-offset slot.
  ABS_HI20/LO12/64_* and (on LA64) `R_LARCH_32` against a movable symbol are
  refused in a PIE or shared library ("recompile with -fPIC"), as in lld.
  On LA64 a `pcalau12i` high part (PCALA, GOT_PC, TLS IE/GD/LD) must reach
  the page of `target + 0x800` within ±2 GiB, and ABS_HI20 a 32-bit signed
  address, unless the 64-bit companion relocation of the extreme code model
  follows; past that the link fails (GNU ld and lld truncate).
  `__init_array_*`/`__fini_array_*`/`__preinit_array_*` without their
  section are the image base, as in lld (they were 0, out of `pcalau12i`'s
  reach in a static executable).
- **Dynamic linking**: 32-byte PLT0 and 16-byte `pcalau12i`/`ld.d`/`jirl`
  entries; loader-filled first two `.got.plt` words; symbolic `R_LARCH_64` for
  imported GOT slots; COPY and canonical PLT entries; IFUNC via `.iplt` with
  IRELATIVE in `.rela.dyn` (glibc rejects it in JMPREL).
- **TLS**: variant 1, TP at block start. GD `tls_index` uses GOT_PC
  relocations, so the symbol type picks the slot; LD code is GD code (one
  `tls_index` per symbol). Descriptors stay in shared libraries
  (`R_LARCH_TLS_DESC64`) and always relax to IE/LE in executables, even with
  `--no-relax`. LE in a shared object is refused ("recompile with -fPIC").
- **Relaxation** (mold's): `pcalau12i`+`addi.d` to `pcaddi`; GOT load of a
  constant address to `pcaddi` (or `pcalau12i`+`addi.d` beyond ±2 MiB);
  `pcaddu18i`+`jirl` to `b`/`bl`; LE `lu12i.w`/`add.d $tp` dropped within
  2 KiB of TP; one to three instructions of a relaxed descriptor sequence.
  `R_LARCH_ALIGN` padding is always trimmed; `--no-relax` disables the rest.
  Planned once on the unrelaxed layout, with out-of-reach results refused, as
  on RISC-V. With `--emit-relocs` only padding is trimmed.
- **Flags**: inputs must share a float ABI; the output takes the newest
  object ABI version.
- **Layout**: non-PIE base 0x120000000 (GNU ld); 64 KiB max page size
  (mold's; GNU ld uses 16 KiB).
- gas `L0^A` labels stay out of the symbol table like `.L` labels. A label in
  input `.eh_frame` (crtbeginT's `__EH_FRAME_BEGIN__`) resolves to where the
  section's records landed.
- No range-extension thunks (as in mold): compilers emit CALL36 beyond B26's
  ±128 MiB.

**loongarch32** (ELFCLASS32 RELA, `-m elf32loongarch`, text at 0x10000)
shares the above at word width, as in mold: `R_LARCH_32` pointers
(`R_LARCH_64` in allocated sections refused), 4-byte GOT and `.got.plt`,
32-bit DTPMOD/DTPREL/TPREL/DESC, `ld.w` PLT and IE loads, PLT0 scaling by 4.
Relaxation leaves `pcalau12i` pairs alone (mold rewrites only `.d` forms)
while CALL36, LE and descriptor sequences shrink and ALIGN padding is trimmed.

Tests: LA64 runs glibc C programs (and clang-compiled C++) under
`qemu-loongarch64-static` — all image kinds, shared libraries against GNU ld
both ways, every TLS model and dialect in normal, medium and extreme code
models in executables, IFUNC, C++ exceptions across a DSO; dynamic relocations
are compared with GNU ld and relaxed code with mold. The emulator's glibc
predates descriptors, so a library's extreme-model descriptor sequences are
decoded and checked against their slots instead. LA32 has no qemu or libc here:
freestanding programs (static, relaxed and not, `--gc-sections`/`--icf`,
static PIE, relinked `-r`) run on `qemu-loongarch64` from an ELF64 wrapper;
relaxed code is compared with mold and shared libraries and a dynamic
executable with ld.lld.

## SuperH SH-4 ELF

Little-endian `sh4-linux-gnu` (`-m shlelf_linux` or `shlelf`, or inferred
from `EM_SH`): static, dynamic, PIE and non-PIE executables, shared libraries
and `-r`, following mold's `arch-sh4.cc`. Inputs are ELFCLASS32.

- SH-4 relocations are RELA in form only: addends live in the relocated word
  and `r_addend` is zero. bald reads the word (as mold and GNU ld do). `-r` and
  `--emit-relocs` write zero addends with rebased in-place words, as GNU ld
  does. Dynamic relocations are ordinary RELA. Relocated places
  are always written, so `--no-apply-dynamic-relocs` is refused.
- **Relocations** (mold's set): `R_SH_DIR32`, `REL32`, `PLT32`, `GOT32`,
  `GOTOFF`, `GOTPC`, `TLS_GD_32`, `TLS_LD_32`, `TLS_LDO_32`, `TLS_IE_32`,
  `TLS_LE_32`, `NONE`; debug sections may use `DIR32` and `TLS_LDO_32`. Others
  (e.g. `R_SH_IND12W`, `R_SH_GOTPLT32`) are refused by name, as is
  `TLS_LE_32` in shared libraries. Nothing is relaxed.
- **GOT/PLT.** PIC code keeps `_GLOBAL_OFFSET_TABLE_` (start of `.got`) in
  `r12`. 16-byte PLT0 and 20-byte entries loading their `.got.plt` slot from a
  literal and passing the `.rela.plt` offset in `r1`; PIC form via `r12`,
  executable form absolute. `.got.plt` reserves three words; lazy slots point
  at PLT0.
- **Import addresses.** Non-PIE executables use canonical PLT entries and
  copy relocations (including the personality routine in non-PIC
  `.eh_frame`). In a PIE, addresses of imports are symbolic `R_SH_DIR32`
  dynamic relocations; GCC's literal pools in `.text`, and the toolchain's
  own `Scrt1.o`, then need text relocations. Because the platform's own
  startup file needs them, SH-4 defaults to `-z notext` (as GNU ld and mold
  link it) and a PIE gets `DT_TEXTREL`; other targets default to `-z text`
  in the ld.lld personality and `-z notext` in the GNU one. An explicit `-z text` still refuses them.
- **TLS**: variant 1, 8-byte TCB; LE, IE (`TLS_TPOFF32`), GD/LD
  (`TLS_DTPMOD32`/`TLS_DTPOFF32`). No descriptors; executables keep GD/LD.
- **Not supported**: IFUNC (no `IRELATIVE` in glibc's SH loader;
  `STT_GNU_IFUNC` refused by name), FDPIC objects, absolute `.eh_frame`
  pointers in PIC output.
- **Flags.** Processor variants (sh1…sh4a, DSP, `sh2a-or-sh*`) merge like GNU
  ld's `sh_merge_bfd_arch` to the variant whose run set is the intersection;
  unrunnable combinations are refused. (mold writes 0.)
- **Layout.** Non-PIE base 0x400000; 64 KiB alignment (GNU ld's
  `shlelf_linux`). `DW_EH_PE_absptr` is 4 bytes in any ELFCLASS32 input.
- ICF compares in-place addends and ignores the words relocations overwrite.

Tests (`crates/bald/tests/elf_target_suites/sh4.rs`) run glibc C programs under `qemu-sh4`:
static, dynamic, PIE, lazy and eager binding; a shared library with copy
relocations, canonical PLT entries, callbacks and TLS; forced unwinding
through library and executable (library linked by bald or GNU ld); every TLS
model in non-PIE, PIE, PIC and static images; `--gc-sections --icf=all
--emit-relocs`; `-r` `.text`, library dynamic relocations and static `e_flags`
matching GNU ld. No SH `g++` is available, so C++ is untested.

## ppc64le ELF

ELFv2 (`EM_PPC64`, e_flags ABI 2; `-m elf64lppc`, or inferred): static,
dynamic and PIE executables, shared libraries and `-r`. A little-endian
object claiming ELFv1 is refused.

- **TOC.** `.TOC.` (r2) is `.got` + 0x8000, stored in `.got[0]`. Input `.toc`
  follows `.got` (both RELRO). `.got` is writable and placed there even in
  static links.
- **Calls.** Same-module `bl` enters the local entry point (from
  `STO_PPC64_LOCAL`, kept in output symbols). Calls leaving the module
  (imports, preemptible exports, IFUNCs) use a stub that saves r2 at
  `24(r1)`; the following `nop` (or `cror 15,15,15`/`31,31,31`) becomes
  `ld r2, 24(r1)`. A `bl` through a stub with no `nop` is refused, as by GNU
  ld and lld, except a recursive call in the callee's own file. Calls to
  undefined weak functions branch to themselves.
- **PLT.** As in GNU ld, the code is `.glink` (which ld's scripts put in
  `.text`) and `.plt` is the writable slot table the loader fills (RELRO
  under `-z now`; other targets call it `.got.plt`). `.glink` holds the
  shared `mtctr r12; bctr`, mold's lazy resolver and one glink stub per
  entry; `DT_PPC64_GLINK` points 32 bytes before the
  first. `DT_PPC64_OPT` is 0 (no `__tls_get_addr_opt` or local-entry PLT
  optimization), except that images with a Power10 PLT call set the
  multi-TOC bit (2), as GNU ld does. Imports get no canonical PLT entry;
  address references take symbolic `R_PPC64_ADDR64`. Data a non-PIC access
  names directly is copy-relocated.
- GOT address and DTP-relative entries include the symbol addend in both
  drivers, as ELFv2 specifies. The relocation addresses the entry itself.
- **TLS**: variant 1 (TP = block + 0x7000, DTP = block + 0x8000). Shared
  libraries keep GD/LD (`DTPMOD64`/`DTPREL64`). Executables rewrite, keyed on
  `R_PPC64_TLSGD`/`TLSLD`/`TLS` markers: GD to IE (possibly external) or LE,
  LD and IE to LE, including Power10 PC-relative forms
  (`GOT_TLSGD_PCREL34` etc.). The rewrites preserve the destination register
  of the argument setup, which may move its result to r3 before the call.
  Sections whose calls lack markers are left as compiled.
- **IFUNC** calls use `.iplt` stubs. An IFUNC's address is a stub that finds
  its `.igot` slot via the link register (`mflr r0; bl tail; .quad slot -
  here`), so it works from Power10 code and any module (GNU ld uses
  IRELATIVE per pointer). `IRELATIVE` stays in `.rela.dyn`.
- **Power10** (`-mcpu=power10`, `R_PPC64_REL24_NOTOC`): imports and IFUNCs
  are called via PC-relative stubs (`pld r12, slot@pcrel; mtctr r12; bctr`).
  `--power10-stubs=no` and `--no-power10-stubs` use link-register PC capture
  instead, including local thunks, so NOTOC calls can run on Power9. GNU
  `auto` enables Power10 stubs only for inputs with Power10 PC-relative
  relocations; ld.lld `auto` enables them for NOTOC calls.
  Mixed with TOC code via thunks, as in mold: Power10→TOC enters the global
  entry with r12 set (`pla r12, f@pcrel; mtctr r12; bctr`); TOC→Power10 with
  local entry 1 saves r2 first (`std r2, 24(r1); b f`).
- **Range thunks** for `bl` beyond ±32 MiB, using aarch64's islands: TOC
  callers via r2 (`addis`/`addi`/`mtctr`/`bctr`), Power10 via `pla`. r2-saving
  thunks out of `b` range take a second 16-byte slot (as mold's 24-byte
  thunks); `pla` thunks that would straddle a 64-byte boundary get a `nop`.
  A thunk 1 GiB or more from its target, or outside the 32-bit TOC-relative
  range, builds the whole 64-bit offset from
  r2 (`lis`/`ori`/`sldi`/`oris`/`ori`/`add`, two slots, three with the r2
  save) where GNU ld and lld load it from `.branch_lt`; a thunk that cannot
  reach (a `pla` beyond ±8 GiB) is refused.
- **Relocations**: medium and small code model 16-bit TOC, GOT, TP and DTP
  halves (`_LO`, `_HI`, `_HA`, `_DS`, `_HIGH*`), `REL24`/`REL14`, `REL16*`,
  `ADDR16*`, `ADDR32`/`ADDR64`, `REL32`/`REL64`, inline-PLT markers, and
  Power10 `PCREL34`, `GOT_PCREL34`, `PLT_PCREL34`, `TPREL34`, `DTPREL34`.
  Others are refused by name, as are LE forms in shared libraries, TP- and
  DTP-relative forms against a shared library's variable, and absolute
  forms against a shared library's function. Fields are range-checked as
  lld checks them: `@ha`/`@h` values (plus 0x8000 for `@ha`) must fit 32
  signed bits, 16-bit fields 16 signed bits (`ADDR16` signed or unsigned);
  the `_HIGH*` forms are unchecked. GNU mode's position-dependent
  executable gives a writable `ADDR32`, `ADDR16`, `REL32` or `REL64` field
  naming a weak reference the loader may bind a dynamic record of the same
  type, as GNU ld 2.44 does (ld.lld mode writes the link-time value, as
  lld). ld.lld mode refuses a `DTPREL64` word naming another module's
  thread-local, where LLD 23 writes a stand-in value (GNU mode writes the
  record GNU ld writes).
- **Options.** GNU ld's PowerPC tuning options (`--[no-]tls-get-addr-optimize`,
  `--[no-]toc-optimize`, `--[no-]plt-align`, `--no-multi-toc`,
  `--emit-stub-syms`, ...) are accepted and change nothing;
  `--plt-static-chain`, `--plt-thread-safe`, `--tls-get-addr-regsave` and
  `--no-save-restore-funcs` are refused.
- **`-Os` save/restore routines** (`_savegpr0_N`, `_restgpr0_N`,
  `_savegpr1_N`, `_restgpr1_N`, `_savefpr_N`, `_restfpr_N`, `_savevr_N`,
  `_restvr_N`) come from a synthetic archive member taken on demand.
- Base 0x10000000, 64 KiB max page size (GNU ld). `--gc-sections`, `--icf`,
  `-r`, `--emit-relocs` and static PIE work. In GNU mode, `--emit-relocs`
  rewrites retained GD, LD and IE TLS records with the relaxed instructions,
  including Power10 PC-relative sequences.
- **Not done:** GNU ld's `.toc` optimizations, lld's `pld`→`pla` relaxation
  (mold lacks both), the `__tls_get_addr_opt` fast path, and multiple TOCs
  beyond the 64 KiB small-model (`R_PPC64_TOC16_DS`) reach.

Tests run glibc C and C++ programs under `qemu-ppc64le`: static, PIE,
non-PIE, lazy and eager; libraries with every TLS model; IFUNC; C++
exceptions across a library; LD_PRELOAD interposition; copy relocations;
`-Os` routines; `-r` relinked by bald and GNU ld; GC and ICF; Power10
programs with PC-relative TLS and mixed TOC calls (`qemu -cpu power10`);
range thunks (with shrunk branch range); a freestanding self-relocating
static PIE. Symbolic dynamic relocations match GNU ld's.

## ppc64 ELF (big-endian, ELFv2)

`EM_PPC64`, big-endian ELFCLASS64 with e_flags ABI 2, used by musl.
The ABI is selected from regular objects or shared libraries. Inputs with
unspecified ABI bits are accepted, while objects carrying ELFv1 `.opd`
descriptors and explicit ABI mismatches are rejected. `-m elf64ppc` accepts
both big-endian ABIs.

Calls, local entries, PLT, TLS relaxation, IFUNC stubs, Power10 PC-relative
forms, and range thunks use ELFv2 rules with big-endian instruction and data
fields. Static, dynamic, PIE, static PIE, shared-library, `-r`, and LLVM
LTO output are supported. ELFv2's limitations listed above still apply.
Musl itself does not support GNU IFUNC loading; IFUNC stub coverage uses a
freestanding static relocation loop.

Tests in `crates/bald/tests/elf_target_suites/ppc64be_elfv2.rs` run GCC and Clang Power8/Power10
programs and partial links against LLD under QEMU, plus static IFUNC and
LLVM LTO. With `BALD_PPC64BE_MUSL_ROOT` naming an ELFv2 musl sysroot (with PIC `libc.a` for static PIE), they
also run threaded static, PIE, and static-PIE programs with cross-DSO calls,
TLS, and range thunks.

## ppc64 ELF (big-endian, ELFv1)

`EM_PPC64` big-endian ELFCLASS64 with e_flags ABI 1 or 0 (`-m elf64ppc`, or
inferred): static, dynamic and PIE executables, shared libraries and `-r` from
glibc C and C++. Shares ppc64le's relocation, TLS, call-planning and thunk
code (monomorphized by ABI), plus ELFv1 specifics following mold's
`arch-ppc64v1.cc` and GNU ld. Big-endian I/O as for s390x.

- **Function descriptors.** A function symbol's value is its `.opd`
  descriptor (code, TOC, environment): function pointers, `R_PPC64_ADDR64`,
  GOT slots, `.symtab`/`.dynsym`, `e_entry`, and DT_INIT/DT_FINI (`_init`'s
  and `_fini`'s descriptors). `bl` targets the descriptor's code address.
  Unlike mold, bald keeps the compiler's `.opd`, split per descriptor (with
  its `.rela.opd` slice) and redirects `.opd` section-symbol references to the
  function, so GC and ICF need no special cases and folded functions keep
  distinct addresses. The descriptor's `R_PPC64_TOC` targets `.TOC.` and gets
  `R_PPC64_RELATIVE` in PIC output. COMDAT descriptors in ungrouped `.opd`
  resolve like weak symbols. `DT_PPC64_OPD`/`DT_PPC64_OPDSZ` are not written.
- **Calls and PLT.** Cross-module calls use a 16-byte stub that saves r2 at
  `40(r1)` and points r11 at the `.plt` slot; a shared tail loads entry
  and TOC; the caller's `nop` becomes `ld r2, 40(r1)`. The stubs are
  `.glink` and the slots `.plt`, GNU ld's names. `.plt` holds one
  descriptor per import after a reserved one (`R_PPC64_JMP_SLOT` copies the
  callee descriptor). Lazy glink stubs (`li r0, index; b resolver`, or
  `lis`/`ori` from 0x8000) sit 32 bytes past `DT_PPC64_GLINK`; mold's resolver
  loads `_dl_runtime_resolve` and the link map from the reserved slot. No
  `DT_PPC64_OPT`.
- **IFUNC.** Address is the `.igot` descriptor slot filled via
  `R_PPC64_JMP_IREL` (`.rela.iplt` in static links); calls use `.iplt` stubs.
  `JMP_IREL` records are written last in `.rela.dyn`. An IFUNC a library
  exports and calls is bound locally and exported as a plain function (GNU ld
  leaves it preemptible).
- TOC, TLS, relocations and TOC long-branch thunks as on ppc64le; executables
  rewrite GD/LD/IE as GNU ld does (mold's ELFv1 port does not). No local
  entry points or Power10: PC-relative forms and `REL24_NOTOC` are refused.
- `-Os` routines as on ppc64le, big-endian. Base 0x10000000, 64 KiB pages;
  `--gc-sections`, `--icf`, `-r` (GNU ld links it), `--emit-relocs`, static
  PIE.
- **Not done:** pre-binutils-2.20 dot-symbol (`.foo`) cross-module calls; GNU ld's `.toc`/`.opd`
  optimizations.

Tests (`crates/bald/tests/elf_target_suites/ppc64be_elfv1.rs`) run glibc programs under `qemu-ppc64`:
static, PIE, non-PIE, eager and lazy (`LD_BIND_NOT`); descriptor conventions
of `e_entry`, symbols, DT_INIT/DT_FINI; a library with every TLS model and an
exported, self-called IFUNC paired with GNU ld both ways, with matching
symbolic dynamic relocations; IFUNC; `-Os` routines; `-r` relinked by both;
GC and ICF; clang-compiled C++ exceptions; LD_PRELOAD interposition; copy
relocations; range thunks; a freestanding static PIE.

### Third-round cross-target relocation policies

GNU mode accepts full negative bitfield magnitudes for s390x 8/16/32-bit,
SPARC 8/16/UA16/32/UA32 and m68k 8/16-bit absolute fields: an n-bit field accepts
`-2^n .. 2^n-1`. LLD mode retains its narrower checked ranges on supported
targets. Its narrow absolute fields also reject loader-bound weak and
preemptible absolute symbols. GNU SPARC address pieces and m68k narrow
fields use symbolic records when the loader must bind them; SPARC instruction
records preserve opcode and register bits. GNU PIE PC32 words naming a
loader-bound undefined weak symbol on PowerPC32, m68k and SH4 likewise keep
their own relocation types.

PowerPC32 GNU `TPREL32` words can be loader-filled, including symbol-less
records for a library's own TLS block; `DTPREL32` imports and preemptible
definitions keep symbolic records. LLD mode diagnoses imported DTP offsets
instead of writing a stand-in value. m68k and SH4 local-dynamic offsets to
another module's TLS are diagnosed. SPARC `TLS_DTPOFF32/64` words also work
in allocated sections. A non-PIE SPARC executable uses a canonical PLT for
an imported IFUNC even from writable data, so an addend is applied to the
function address rather than to its resolver.

## s390x ELF (big-endian)

z/Architecture 64-bit (`-m elf64_s390`, or inferred from `EM_S390`): static,
static-PIE, dynamic, PIE and non-PIE executables, shared libraries and `-r`
from glibc C and C++, following mold's `arch-s390x.cc`.

- **Byte order (all big-endian targets).** Big-endian inputs (objects,
  archive members, shared libraries) are transcoded on input: headers, symbol
  and relocation tables, `.dynamic`, version and hash tables, group and
  extended-index words and compression headers are swapped; section contents
  stay in target order. `.eh_frame` and `.note.gnu.property` are read
  big-endian. Every synthesized structure is written big-endian (headers,
  symbol tables, dynamic and hash tables, relocations, RELR, GOT, PLT/IPLT,
  notes, `.eh_frame`/`.eh_frame_hdr`, compression headers, `--emit-relocs`,
  script data, all `-r` output). Little-endian links do no extra work. Mixed
  byte orders are refused naming the input. `-EB` is accepted for big-endian
  targets and `-EL` for little-endian; the opposite is refused.
- **Relocations**: every `R_390_*` mold applies: absolute `8`, `12`, `16`,
  `20`, `32`, `64`; `PC16`, `PC32`, `PC64`, `PC12DBL`/`PC16DBL`/`PC24DBL`/
  `PC32DBL` and `PLT` forms; `PLT32`/`PLT64`; `GOT12`/`16`/`20`/`32`/`64`;
  `GOTPLT*` (as GOT); `GOTENT`, `GOTOFF*`, `PLTOFF*`, `GOTPC`, `GOTPCDBL`;
  TLS `TLS_GD32/64`, `TLS_GDCALL`, `TLS_LDM32/64`, `TLS_LDCALL`,
  `TLS_LDO32/64`, `TLS_IEENT`, `TLS_GOTIE12/20/32/64`, `TLS_IE32/64` (not in
  PIC), `TLS_LE32/64` (not in shared libraries), `TLS_LOAD`. Narrow absolute
  fields against movable targets are refused in PIC output, as are
  PC-relative references to preemptible symbols from shared libraries.
  `lgrl` via `R_390_GOTENT` of a link-time PC-relative symbol becomes `larl`.
  `R_390_GOTPLTENT` (which mold lacks) loads the address slot, like the other
  `GOTPLT` forms; GNU ld uses the lazily bound `.got.plt` slot, which holds
  the same function once bound. `R_390_PLT32` is `L + A - P`, and
  `PC24DBL`/`PLT24DBL` fill the last three bytes of `bprp`.
  In a fixed-position executable, a PC-relative reference to a library's
  function other than a `brasl`/`brcl` call (`larl f` or `larl f@PLT`)
  publishes a canonical PLT entry for ordinary functions. A protected
  function reached through `f@PLT` keeps an ordinary callable entry, as in
  LLD, without claiming to preempt that function. Under `-z notext`, PIC
  read-only words stay symbolic. GNU non-PIE mode keeps COPY/canonical PLT
  for ordinary imports; protected words stay symbolic to preserve pointer
  equality (GNU ld 2.44 instead permits dangerous protected copies).
- **Undefined weak addresses.** GNU-mode LARL rewrites preserve the symbol
  addend when materializing a constant address, including in PIEs and locally
  bound shared-library references. A short displacement uses LAY; larger
  signed or unsigned 32-bit values use LGFI or LLILF. Fixed images can retain
  a reachable PC-relative LARL for larger values; a position-independent
  address that cannot be materialized in one instruction is diagnosed.
  GNU ld instead replaces these addresses with zero regardless of addend.
- **PLT/GOT.** mold's 48-byte PLT0 and 16-byte entries; lazy slots point at
  PLT0. `.got` has three reserved words with `_DYNAMIC` first
  (`_GLOBAL_OFFSET_TABLE_`); `.got.plt[0]` is `_DYNAMIC`. COPY, canonical PLT,
  IFUNC (`larl`/`lg`/`br` stubs, `R_390_IRELATIVE`), and
  `--hash-style=sysv` with 8-byte `.hash` words.
- **TLS**: variant 2. Executables relax GD to IE or LE and LD to LE (the
  literal-pool word becomes a GOT or TP offset; `brasl __tls_get_offset`
  becomes `lg %r2,0(%r2,%r12)` or a no-op, and the rewritten call needs no
  `__tls_get_offset` definition, as in lld). Shared libraries keep them
  (`R_390_TLS_DTPMOD`/`DTPOFF`); IE uses `TLS_TPOFF`.
- **Layout.** Non-PIE base 0x1000000; 4 KiB alignment; code padding `nopr`.
- `.eh_frame` rebuild, `--gc-sections`, `--icf`, `--emit-relocs`,
  `--build-id`, `--compress-debug-sections` and `-r` (GNU ld links it) work.
  An unchanged relink takes the null-link path; changed inputs are not
  patched in place, so a full link runs.

Tests (`crates/bald/tests/elf_target_suites/s390x.rs`) run glibc C and C++ programs under
`qemu-s390x`: static, static-PIE, non-PIE, PIE, eager and lazy
(`LD_BIND_NOT`); a shared library with TLS, IFUNC, callbacks and written data
paired with GNU ld both ways; dynamic relocations matching GNU ld; every TLS
model, and a freestanding static program whose relaxed calls name no
`__tls_get_offset`; C++ exceptions across a library and through `--gc-sections`,
`--icf=all` and `-r`; linker-script data.

## m68k ELF (big-endian, 32-bit)

`m68k-linux-gnu` (`-m m68kelf`, or inferred from `EM_68K`): static, dynamic,
PIE and non-PIE executables, shared libraries and `-r`, following mold's
`arch-m68k.cc`. Big-endian ELFCLASS32 RELA inputs are swapped and widened.

- **Relocations**: the full static set: `R_68K_32/16/8`, `PC32/16/8`,
  `GOT32/16/8` (PC-relative; against `_GLOBAL_OFFSET_TABLE_` it is the GOT
  address, otherwise the slot, as in GNU ld; mold handles only the former),
  `GOT32O/16O/8O`, `PLT32/16/8`, `PLT32O/16O/8O` (mold refuses these), and TLS
  `TLS_GD*`, `TLS_LDM*`, `TLS_LDO*`, `TLS_IE*`, `TLS_LE*` (not in shared
  libraries). Debug sections may use `R_68K_32` and `TLS_LDO32`. 16/8-bit
  fields are range-checked as GNU ld does (absolute: signed or unsigned;
  others: signed). Narrow absolute fields against movable targets are refused
  in PIC output, as are PC-relative references to preemptible symbols from
  shared libraries. No relaxation.
- **GOT/PLT.** PIC code keeps `_GLOBAL_OFFSET_TABLE_` in `%a5`. mold's
  18-byte PLT0 and 14-byte entries (`.rela.plt` offset in `%d0`,
  PC-relative memory-indirect `jmp`), one form for all output kinds (GNU ld
  uses 20-byte entries; `objdump` labels PLT entries by that layout).
  `.got.plt` reserves three words; lazy slots point at PLT0. Non-PIE
  executables use canonical PLT entries and copy relocations.
- **TLS**: variant 1 with PowerPC's biases (TP = block + 0x7000, DTP offsets
  + 0x8000). LE, IE (`TLS_TPREL32`), GD/LD (`TLS_DTPMOD32`/`TLS_DTPREL32`);
  static executables keep GD with module 1. No descriptors.
- **Not supported**: IFUNC (`STT_GNU_IFUNC` refused), absolute `.eh_frame`
  pointers in PIC output, `R_68K_GNU_VTINHERIT`/`VTENTRY`.
- **Flags.** Inputs with 0 (68020+) take the one variant others name (68000,
  CPU32 or a ColdFire ISA); two different variants are refused. (mold writes
  0.)
- **Layout.** Non-PIE base 0x80000000; 8 KiB alignment; `nop` padding.
- `.eh_frame` rebuild, `--gc-sections`, `--icf`, `--emit-relocs`,
  `--build-id`, `--hash-style=sysv`, `-z pack-relative-relocs`,
  `--compress-debug-sections` (`Elf32_Chdr`) work.

Tests (`crates/bald/tests/elf_target_suites/m68k.rs`) run glibc C programs under `qemu-m68k`:
all image kinds, lazy and eager binding; a shared library (32- and 16-bit GOT
offsets) with copy relocations, canonical PLT entries, callbacks and TLS,
linked by bald, GNU ld and mold in every pairing, with dynamic relocations,
symbols and TLS segment matching GNU ld; forced unwinding; LD_PRELOAD
interposition (and not under `-Bsymbolic`); every TLS model in non-PIE, PIE,
`-fPIC`/`-fpic` and static images; an assembly fixture exercising every
narrow, GOT- and PLT-relative form; `--gc-sections --icf=all --emit-relocs`;
`-r` `.text` matching GNU ld. No m68k `g++`, so C++ is untested.

## 32-bit PowerPC ELF (big-endian)

`powerpc-linux-gnu` secure-PLT ABI (`-m elf32ppclinux` or `elf32ppc`, or
inferred from `EM_PPC`): static, dynamic, PIE and non-PIE executables, shared
libraries and `-r` from glibc C, following mold's `arch-ppc32.cc`. Big-endian
ELFCLASS32 RELA inputs. `--secure-plt` is accepted; `--bss-plt` is refused.

- **Relocations**: every `R_PPC_*` mold applies plus simple extras:
  `ADDR32`/`UADDR32`, `ADDR16` and `_LO`/`_HI`/`_HA`, `UADDR16`, `ADDR24`,
  `ADDR14*`, `ADDR30`, `REL32`, `REL24`, `REL14*`, `REL16*`, `PLTREL24`,
  `LOCAL24PC`, `PLTREL32`, `GOT16*`, inline-PLT `PLT16_LO/HI/HA` and `PLT32`
  (`-mlongcall`, `-fno-plt`, `PLTSEQ`/`PLTCALL` markers), TLS `GOT_TLSGD16*`,
  `GOT_TLSLD16*`, `GOT_TPREL16*`, `TPREL16*` (not in shared libraries),
  `DTPREL16*`, `DTPREL32`, and `TLS`/`TLSGD`/`TLSLD` markers. Debug sections
  may use `ADDR32` and `DTPREL32`. Full-value halves and branches are
  range-checked; `ADDR16` as GNU ld checks it (signed in code, unsigned for
  `andi.`/`ori`/`xori`, either for `cmpli`, a wrapping halfword in data).
  Narrow absolute fields against movable targets are refused in PIC output,
  as are PC-relative references to preemptible symbols from shared
  libraries.
- **`.got2`.** `-fpic` code keeps `_GLOBAL_OFFSET_TABLE_` in r30 with 16-bit
  GOT offsets. `-fPIC` code uses a per-object `.got2` of `R_PPC_ADDR32`
  words (ordinary absolute data; RELRO with `.got`). Inline PLT slots are
  r30-relative in PIC output as GNU ld decides (`.got2` + addend when the
  addend is ≥ 0x8000, `_GLOBAL_OFFSET_TABLE_` otherwise) and absolute in
  other output, where the `addis` from r30 becomes a `lis`, as in GNU ld;
  they are eagerly bound GOT slots. `-r` adds an object's `.got2` output
  offset to its nonzero `PLTREL24` addends, as GNU ld does. Executable `.got2` words take symbolic relocations;
  only non-PIC half-address references copy data or use canonical PLT
  entries.
- **PLT/GOT.** As in GNU ld, the PLT code is `.glink` and the slots are
  `.plt` (ld's scripts put `.glink` in `.text`). mold's secure PLT: 64-byte
  header, 36-byte self-locating
  entries (`bcl 20,31`), independent of the caller's r30 (`PLTREL24` addends
  are ignored). `.plt` holds `_DYNAMIC`, resolver and link-map words, then
  slots pointing at the header; `DT_PPC_GOT` names `.plt`, `DT_PLTGOT` its
  first slot. Calls reach PLT entries directly (mold uses a thunk). `.got`
  reserves one `_DYNAMIC` word. IFUNC stubs are 36 bytes with
  `R_PPC_IRELATIVE` in `.rela.dyn`. `_SDA_BASE_` is `.sdata` + 0x8000, or 0
  without `.sdata`.
- **Range thunks**: 32-byte PIC thunks beyond ±32 MiB, including to PLT
  entries.
- **TLS**: variant 1, PowerPC biases. No sequences are rewritten (as mold):
  GD/LD keep `__tls_get_addr` calls (static `tls_index` names module 1), IE
  reads a GOT slot. Shared libraries get `R_PPC_DTPMOD32`/`DTPREL32` and
  `TPREL32`.
- **Attributes.** `.gnu.attributes` (float, vector, small-struct return ABIs)
  merge as in GNU ld; an unset ABI agrees with any; conflicts are refused.
  (mold concatenates.)
- `.eh_frame` (`R_PPC_REL32`; `R_PPC_ADDR32` for a non-PIC personality, with
  canonical PLT when imported) rebuild. Non-PIE base 0x10000000; 64 KiB
  alignment; `nop` padding. `--gc-sections`, `--icf` (branch opcode and
  AA/LK bits kept), `--emit-relocs`, `--build-id`, `--hash-style`,
  `-z pack-relative-relocs`, `-z now`/`lazy`, `--compress-debug-sections` and
  `-r` (GNU ld links it) work.
- **Not supported** (nor in mold): BSS PLT (`-mbss-plt` code refused by
  name), small data (`R_PPC_SDAREL16`, `-msdata`), `SECTOFF*`,
  `GOT_DTPREL16*`, `R_PPC_EMB_*`.

Tests (`crates/bald/tests/elf_target_suites/ppc32.rs`) run glibc C programs under `qemu-ppc`:
static, non-PIE, PIE, eager and lazy; `-fpic` and `-fPIC` libraries with TLS,
IFUNC, callbacks and written data, cross-paired with GNU ld; dynamic
relocations and symbols matching GNU ld (relocations also mold); every TLS
model; inline PLT calls; static IFUNC; thunks across 40 MiB; forced unwinding
with and without `--gc-sections`, `--icf=all`, `--emit-relocs`; `-r`. No
powerpc `g++` or `rcrt1.o`, so C++ and static PIE are untested.

## SPARC V9 ELF (sparc64, big-endian)

`sparc64-linux-gnu` (`-m elf64_sparc`, or inferred from `EM_SPARCV9`):
static, dynamic, PIE and non-PIE executables, shared libraries and `-r` from
glibc C and C++, following mold's `arch-sparc64.cc`. Big-endian ELFCLASS64
RELA inputs.

- **Relocations**: every `R_SPARC_*` mold applies: `8`, `16`, `32`, `64`,
  `UA16`/`UA32`/`UA64`, `5`/`6`/`7`/`10`/`11`/`13`/`22`, `REGISTER`; `HI22`,
  `LO10`, `HH22`/`HM10`/`LM22`, `H44`/`M44`/`L44`, `HIX22`/`LOX10`, `OLO10`
  (second addend in the upper 24 bits of the type word, copied through by
  `-r`/`--emit-relocs`); `DISP8`–`DISP64`, `PC10`/`PC22`,
  `PC_HH22`/`PC_HM10`/`PC_LM22`, `WDISP16`/`19`/`22`/`30`; `WPLT30`,
  `PLT32`/`PLT64`, `HIPLT22`/`LOPLT10`, `PCPLT10`/`22`/`32`; `GOT10`/`13`/`22`,
  `GOTDATA_HIX22`/`LOX10`, `GOTDATA_OP_HIX22`/`LOX10`/`OP`; `SIZE32`/`SIZE64`; TLS.
  Narrow absolute fields against movable targets are refused in PIC output,
  as are PC-relative references to preemptible symbols from shared libraries.
  Differences from mold: `WDISP16` uses bits 21:20 and 13:0 (GNU ld and the
  ISA; mold is wrong), and narrow absolute fields accept signed or unsigned
  values (GNU ld). `SIZE32` is the size of the symbol's definition,
  wherever it lives, a shared library's `.dynsym` size included (mold; GNU
  ld 2.42 writes the address and refuses a library's symbol); so is `SIZE64`.
  `GOTDATA_OP` loads of local, non-preemptible symbols relax to `add`
  (address) or `mov` (absolute) where `%hix`/`%lox` reach the value
  ([-2^32, 2^32) from the GOT, or absolute); beyond that the load is kept, as
  in GNU ld. Every `GOTDATA_OP` target therefore gets a GOT slot, as GNU ld
  allocates one (mold relaxes every load and truncates). `PC22`/`PCPLT22`
  (32-bit distance) and `H44` (below 2^44) are range-checked as GNU ld
  checks them.
- **PLT.** No `.got.plt`: `.plt` is writable, 256-byte-aligned code that
  DT_PLTGOT names. The first four 32-byte entries are reserved for the loader
  and left zero. Small entries are `sethi (. - .PLT0), %g1; ba,a %xcc, .PLT1`
  plus six `nop`s. Beyond 1 MiB (32764 entries), mold's large form: blocks of
  160 24-byte stubs followed by 160 data words, `JMP_SLOT` naming the word
  with minus the `call` address as addend. Canonical PLT entries and COPY for
  non-PIE imports.
- **Dynamic relocations** leave places zero (glibc adds the place's contents
  to the addend). `--no-apply-dynamic-relocs` is the default and
  `--apply-dynamic-relocs` is refused. `.got[0]` holds `_DYNAMIC`. `.got` is
  writable and placed above code even in static images (reached with
  zero-extended `sethi`).
- **IFUNC.** 16-byte canonical `.iplt` stubs save `%o7` and call a shared
  body that finds the `.igot` slot with `call . + 8`. `R_SPARC_IRELATIVE` goes
  in `.rela.iplt` (static) or `.rela.dyn`.
- **TLS**: variant 2 (`%g7` at block end). Executables relax GD to IE/LE and
  LD to LE with mold's rewrites (GOT-offset `add` becomes `ldx` or
  `add %g7`; the call becomes `nop`, or for IE takes its delay-slot
  instruction; relocations are applied backwards per section). Shared
  libraries keep them (`R_SPARC_TLS_DTPMOD64`/`DTPOFF64`, IE
  `TLS_TPOFF64`); kept calls reach `__tls_get_addr` through its PLT entry.
- **Layout.** Non-PIE base 0x100000; 8 KiB alignment (GNU ld uses 1 MiB:
  `-z max-page-size=0x100000`); `nop` padding. Header flags take the
  strictest memory model (TSO > PSO > RMO) and the union of UltraSPARC/HAL
  bits; mixing UltraSPARC and HAL is refused. `-relax` (from GCC's driver)
  means `--relax`.
- `.eh_frame` (`R_SPARC_DISP32`/`DISP64`/`64`/`UA64`/`32`/`UA32`) rebuild,
  `--gc-sections`, `--icf`, `--emit-relocs`, `--build-id`, `--hash-style`,
  `--compress-debug-sections` work; GNU ld links bald's `-r` output.
- **Application registers.** `STT_SPARC_REGISTER` entries retain the register
  number in `.dynsym` and each has a `DT_SPARC_REGISTER` index, including
  distinct nameless scratch reservations. Reservations in shared libraries
  are ABI metadata, not unresolved data references. GNU ld can consume the
  resulting libraries.
- **Not done**: static PIE (no sparc64 `rcrt1.o`). Unaligned `R_SPARC_64` in PIC gets `R_SPARC_64` or
  `R_SPARC_RELATIVE` (mold), not `R_SPARC_UA64` (GNU ld).

Tests (`crates/bald/tests/elf_target_suites/sparc64.rs`) run glibc C programs under
`qemu-sparc64`: static, non-PIE, PIE, eager and lazy; a shared library with
TLS, IFUNC, callbacks and copy-relocated data paired with GNU ld, symbolic
relocations matching GNU ld; LD_PRELOAD interposition; every TLS model;
IFUNC; a 33,000-import PLT (large entries), lazy, eager and address-taken;
an assembly fixture checking every relocation form; header-flag merging and
refused options. C++ is built with `clang++ --target=sparc64-linux-gnu`
where the sysroot's `libstdc++.so.6` allows: exceptions across a library and
through `--gc-sections`, `--icf=all` and `-r`.

## Big-endian forms of the little-endian targets

aarch64_be, armeb, big-endian RV64/RV32 and sh4eb (mold's ARM64BE, ARM32BE,
RV64BE, RV32BE, SH4BE) support everything their little-endian sections list
in the other byte order (IFUNC excepted on SH-4). The target is machine plus
`EI_DATA`; mixed-order links are refused naming the input. Emulations:
`aarch64linuxb`/`aarch64elfb`, `armelfb_linux_eabi`/`armelfb`,
`elf64briscv`/`elf32briscv` (plus `_lp64`/`_ilp32` float-ABI spellings),
`shelf_linux`/`shelf`; each is refused for inputs in the other order. `-EB`
accepted, `-EL` refused.

- **Input** is transcoded as for s390x. ARM REL addends are decoded from
  big-endian fields (Thumb-2 as two big-endian halfwords), as are SH-4's.
- **Instructions and data.** AArch64 and RISC-V instructions stay
  little-endian; only data relocations (`ABS`/`PREL`; RISC-V word,
  `ADD`/`SUB`/`SET`, `32_PCREL`) write big-endian, and linker-made code and
  padding stay little-endian. SH-4 code, PLT and padding are big-endian.
- **BE8.** Big-endian ARM objects are BE32. Final links produce BE8, as mold
  does: relocate in BE32 order, then byte-reverse `$a` words and `$t`
  halfwords (not `$d`), and set `EF_ARM_BE8`. Linker-made code is
  little-endian with big-endian literals; `.ARM.exidx` is big-endian data.
  `--be8` is required; BE32 images (`--be32` or neither) are refused. `-r`
  output stays BE32 without the flag, with REL addends re-encoded big-endian.
- **Dynamic tables** are big-endian; on armeb the in-place addends the loader
  reads are too.
- Layout as for the little-endian namesakes.

Tests (`crates/bald/tests/elf_target_suites/big_endian_variants.rs`) use freestanding programs
(no big-endian glibc here) whose startup applies RELATIVE/RELR/IRELATIVE,
sets up TLS and provides `__tls_get_addr`, then checks data of every width,
function pointers, every TLS model, IFUNC, ARM/Thumb interworking and thunks,
and ARM TLS descriptors. Each is also linked from its little-endian twin, and
the two images must match in everything but byte order. aarch64_be, armeb
(BE8), sh4eb and all twins run under qemu (static, static PIE with and
without RELR, `--gc-sections --icf=all`, `--emit-relocs`, from `-r`, through
veneers and thunks); big-endian RISC-V has no qemu and is checked via its
twin. Shared libraries and their users are compared with mold, GNU ld where
available, and the twins.

## WebAssembly

Bald links wasm32/wasm64 through `bald --wasm`, `bald -m wasm32`,
`bald -m wasm64`, or the standalone `bald-wasm` binary: static C/C++ and Rust
links, full LTO and ThinLTO, shared memory, per-thread TLS, relocatable
output, shared libraries and PIE main executables, with WASI and Emscripten
acceptance programs. `scripts/package-wasm-toolchain.py` builds an
installation including the SDK's WebAssembly LTO runtime, usable through
Clang's linker-path selection and relocatable as a unit. With
`--incremental` or a named `BALD_CACHE`, an unchanged relink leaves the
output alone (the null link above, keyed the same way), and
objects whose function bodies and data changed without changing size are
patched into the output in place; under `--incremental`, bodies are padded
so they can also grow or shrink in place. See "Relinks" and "Patches" in the
backend documentation. See
[the WebAssembly backend documentation](../crates/bald-wasm/README.md) for
commands, tests and parity gaps.

Bald follows the current wasm-ld release (wasm-ld 23); older releases are not
a target. As wasm-ld does, PIC output imports `env.__stack_pointer` only when
code uses it; a shared library's default entry is `__wasm_call_ctors`, so it
is exported unless `--no-entry`/`--entry` say otherwise, and other output
exports it only when asked, even when code (a reactor's `_initialize`) calls
it. `__wasm_apply_data_relocs` exists, and is exported, only when it applies a
relocation (PIC data addresses, or dynamic data imports stored in non-PIC
data), and a reference to it from an input stays undefined, as in wasm-ld 23.
`--cooperative-threading` (Clang 23's `wasm32-wasip3` links) works as in
wasm-ld 23 for executables, reactors, shared libraries and PIE (in wasm64
with `i64` TLS base functions, where wasm-ld 23's are `i32` and its output
invalid). As in wasm-ld, `-r --shared` and
`-r --unresolved-symbols=import-dynamic` write relocatable output with a
`dylink.0` section, and `-r` output defines its memory (imported as
`env.memory` with `--import-memory` or `--shared`). The stack comes first in memory
unless `--no-stack-first` is given. `--export`
and `--export-if-defined` can name the non-PIC `__stack_pointer`, used or not,
`__tls_base` with or without shared memory, and `__indirect_function_table`
when the module has a table; `--export-dynamic` and `--export-all` export the
stack pointer, and the other mutable globals the linker makes such as the
shared-memory `__tls_base`, only when the inputs allow mutable globals. As in wasm-ld, an
`--export` naming no definition is left out under `--allow-undefined`,
`--unresolved-symbols=ignore-all` or `import-dynamic`, a warning under
`--warn-unresolved-symbols`, and an error otherwise; a weak undefined function
is silently left out. `--export-all` exports what wasm-ld defines: always
`__wasm_call_ctors` (empty if nothing needs it, and then exports are not
wrapped to call it), `__dso_handle`, `__wasm_first_page_end` and, without
shared memory, an immutable `__tls_base` (mutable for PIC TLS, which Bald sets
at startup where wasm-ld 23 miscomputes it; see the WebAssembly [parity
notes](../crates/bald-wasm/PARITY.md)); for non-PIC output also the table it
defines, the stack pointer, `__memory_base` (0), `__table_base` and the
`__rodata_start`/`__rodata_end` bounds of read-only data; for a PIE also
`__data_end`, the `__rodata_*` bounds and `__wasm_apply_global_relocs`.

Exports follow wasm-ld's symbol order: memory first, early linker symbols,
input names in their first-seen order, then optional linker symbols and
writer-generated symbols. Data-address globals follow that order too.

### Compatibility option spellings

Bald accepts the GNU, gold, mold and LLVM option vocabulary in either ELF
personality; values and target-specific effects still follow the selected
frontend. The additional spellings include mold's `-nopie`/`--nopie`, gold's
`--no-threads`, and gold's `--demangle[=STYLE]` with `none`, `auto`, `gnu-v3`, `java`, `gnat`, `dlang`
or `rust`. Obsolete `gnu` and unknown style names are rejected. Gold forwards `--plugin-opt`
values to its plugin; mold accepts unknown values without applying them when
there is no LTO input. Bald retains these spellings on that basis. Native IR
still passes its options to the selected backend for validation.

These spellings were checked with GNU gold 1.16 (binutils 2.42) and mold
2.30.0. Gold's option definitions are in
[gold/options.h](https://sourceware.org/git/?p=binutils-gdb.git;a=blob;f=gold/options.h),
and mold describes its compatibility vocabulary in its
[manual](https://github.com/rui314/mold/blob/main/docs/mold.md).
GNU numeric options use the pre-C23 `strtoul` grammar: leading ASCII space,
an optional sign, `0x` hexadecimal, a leading zero for octal, or decimal.
GNU `0b` behavior depends on the reference's C library build and is not
promised. LLVM integer options use their signed or unsigned decimal/base-zero
reader, including `0b` and lowercase `0o`, without leading spaces or plus.

GNU PE links continue to accept Windows-producer `/EXPORT:` and `-EXPORT:`
directives as a compatibility extension, using their existing LLVM grammar
and archive/LTO roots. GNU's exact lowercase `-export` spelling uses the GNU
DEF grammar and is processed after archive extraction. Producer syntax is
retained while parsing, including when one object mixes both spellings.

AArch64 ELF PAuth supports authenticated data, GOT and TLS descriptor relocations,
IFUNCs, and signed relative-relocation compression. GNU core-info properties and
modern PAuth build attributes preserve the complete platform/schema identity.
See [AArch64 pointer authentication](aarch64-pauth.md) for the runtime signing
contract, compatibility checks, supported forms, and executable qualification.
