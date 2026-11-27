# Format and option compatibility

Supported behavior and limitations per format and target. See
[usage](../README.md) for invocation.

Formats: ELF (x86-64 and the targets below), Mach-O (arm64, x86-64), PE/COFF
(x86-64, ARM64) and WebAssembly. Mach-O and PE/COFF cross-link natively on
Linux given target objects and SDK libraries.

## ELF

x86-64 links static musl/glibc executables, dynamic executables, PIE,
static PIE (`-static-pie`), shared libraries and relocatable (`-r`) objects;
`-r` preserves COMDAT groups. Other architectures have their own sections
below.

### GNU ld and LLD behaviour

ELF links follow LLD 23 unless GNU ld's behaviour is requested with
`--personality=gnu`, by running bald as `ld.bfd`, or with
`BALD_PERSONALITY=gnu` (see the [README](../README.md)). Where this reference
says bald does what GNU ld does, that describes the GNU personality.

### Core linking

- Archives (GNU and thin) are extracted lazily, so circular dependencies link
  without `--start-group`. In GNU mode, when several archives provide a
  symbol, bald extracts the member GNU ld's scan would reach first (the
  referencing input's archive, the rest of its group, then later inputs), and
  an object or shared library read later that defines the name binds it
  without extracting anything. Only where GNU ld would report the symbol
  undefined does bald take lld's choice (`--warn-backrefs` reports these).
  Once one reference extracts a provider, the symbol is defined, so twin
  archives built from the same sources give one copy of each member. In LLD
  mode bald takes lld's choice throughout: the first provider on the command
  line, settled depth first, and no common symbol is upgraded from an archive
  member unless `--fortran-common` is given.
- In GNU mode a common symbol pulls in an archive member defining the name
  only when read before the archive, inside its group, or before an archive
  defining it strongly, as GNU ld does. Besides `-u`, the entry symbol and
  every symbol a `--defsym` or script expression reads extract members.
- `-l` skips a library whose ELF class, byte order or machine differs from the
  first ELF input's ("skipping incompatible").
- An object, or a shared library not under `--as-needed`, defining a name
  after an archive providing it keeps the member out for later references.
  Hidden, internal or protected references bind to no shared library, so they
  still extract members. A shared library's versioned undefined reference
  extracts nothing. An `--as-needed` library's references extract members
  only once something before it needs the library.
- GNU mode selects shared-library archive members lazily and adds `DT_NEEDED`
  (SONAME or member name); the library must still be deployed. Static and
  `-r` links reject selected dynamic members. LLD mode warns and skips them.
- `--start-lib`/`--end-lib` treat objects like archive members;
  `--whole-archive` does not apply to them.
- `-b binary` embeds a data file with `_binary_<name>_start`/`_end`/`_size`
  at GNU ld's addresses. Non-alphanumeric bytes of the path become `_` (UTF-8
  multibyte characters give several). Symbols are `NOTYPE` in both
  personalities (LLD 23 uses `OBJECT`).
- `.deplibs` (`#pragma comment(lib, ...)`) names resolve like `-l`, including
  from bitcode and newly selected members; `--no-dependent-libraries`
  disables this.
- COMDAT groups deduplicate; `.gnu.linkonce.*` deduplicates by name and
  against a single-member COMDAT group signed with its key (lld does this only
  for `get_pc_thunk`; bald does it for all). A name defined only in a
  discarded copy is undefined: a strong reference to it is an error, a weak
  one from another file binds to zero.
- GNU mode accepts split-stack objects without prologue rewriting (supply the
  runtime). LLD-mode final links reject them.
- A second strong definition of an absolute symbol with the same value is not
  a duplicate (GNU mode: any value; LLD mode: non-zero only).
- `--gc-sections` keeps or drops a COMDAT group whole; a `__start_`/`__stop_`
  reference keeps its sections only from a kept section.
- IFUNC/IRELATIVE: an x86-64 PIC image's word naming its own IFUNC with a
  non-zero addend is the `.iplt` stub plus addend, as in lld (GNU ld refuses
  it).
- `.eh_frame` is rebuilt with `.eh_frame_hdr` (under a replacing script only
  with `--eh-frame-hdr`) and always ends in one zero terminator. GNU mode
  defaults to `--ld-generated-unwind-info` (PLT FDEs); LLD mode emits none,
  and `-z retpolineplt` PLTs have no CFI. A PIE or shared library refuses an
  absolute `.eh_frame` pointer to anything that moves, and a shared library a
  PC-relative one to a preemptible symbol ("recompile with -fPIC"); GNU ld
  writes text relocations instead. An absolute personality or LSDA pointer to
  an import gets a canonical PLT entry or copy in an executable. x86-64
  `.eh_frame` pointers may be 64, PC64, PC32, PLT32, 32, 32S, 16 or PC16; GNU
  mode also accepts GOTPCREL personalities. Field ranges are checked exactly
  ([-32768, 32767] signed, [0, 65535] unsigned).
- Overlapping load addresses of loaded sections are an error, and headers in
  the first segment must fit ("not enough room for program headers"), as in
  GNU ld.
- A non-allocated section's reference to a discarded section is 0 (1 in
  `.debug_ranges`), except a reference into a discarded COMDAT copy of a debug
  section (gcc -g3's `.debug_macro` groups), which names the kept copy's
  same-named member as GNU ld does. An allocated reference to a global in a
  `/DISCARD/`ed section is an error ("defined in discarded section"), reported
  only under `--noinhibit-exec`. `.L` locals reach `.symtab` as in GNU ld:
  all but SHF_MERGE ones by default, none under `-X`, all under
  `--discard-none`.
- glibc builds and its test suite gives GNU ld's results. Matching GNU ld:
  `.preinit_array` (refused in a DSO); implicit linker scripts' assignments;
  any power-of-two `-z max-page-size`; a command-line shared library's strong
  unversioned undefined references extract archive members; a
  default-visibility IFUNC in a shared library is exported as an IFUNC;
  every note in `.note.gnu.property` counts; `-F` is `--filter`; `-z defs`
  allows weak undefined references; `-z mark-plt`; `-z start-stop-gc`; a
  shared library's own `.interp` gets PT_INTERP.
- An executable's function pointer in writable data to an import stays a
  symbolic dynamic relocation on every target (except GNU mode's RISC-V
  position-dependent executable pointing at a library IFUNC, which takes a
  canonical PLT entry as GNU ld does); canonical PLT entries are only for
  address-taking code.
- Both personalities refuse an implicit canonical PLT address for a protected
  function and a copy relocation against a protected variable, on every
  target, even where GNU ld only warns. LLD mode keeps
  `--ignore-function-address-equality` and `--ignore-data-address-equality`.
- An executable's non-call PC-relative reference to a shared library's
  function (`lea f(%rip)`) gives it a canonical PLT entry, as lld does (GNU ld
  refuses it in a PIE). A direct reference to an `STT_NOTYPE` library symbol is
  refused as by lld (m68k and SH-4 keep GNU ld's behaviour).
- Every GNU ld 2.42 `-z` keyword is accepted. `-z noreloc-overflow` turns a PIC
  image's R_X86_64_32 to its own data into R_X86_64_RELATIVE (refused against
  an interposable symbol or with `-z pack-relative-relocs`).
  `--sort-section=name|alignment` follows ld.
- An undefined entry symbol is a warning: an executable then starts at
  `.text`, a shared library has no entry.
- `.sframe` (SFrame v2; x86-64, AArch64, s390x) is merged as GNU ld merges it,
  with `PT_GNU_SFRAME` and PLT FDEs. `-r` merges tables in input order as GNU
  ld does (ld.lld and script links concatenate). An edit changing an object's
  table relinks in full.
- SHF_LINK_ORDER sections follow the sections they point at and keep the flag;
  `-r` keeps one per target section. One is dropped with its `/DISCARD/`ed
  target or a losing COMDAT copy, as in GNU ld.
- SHF_EXCLUDE sections are dropped. GNU mode rejects live dangling references
  to them; LLD shared links import a visible excluded definition.
  `.gnu.warning.SYM` is reported, not copied. `.ctors`/`.dtors` fold into the
  init/fini arrays.
- `__start_SECNAME`/`__stop_SECNAME` are GC-aware and protected by default;
  `-z start-stop-visibility=` changes that. mold's `--start-stop` also defines
  them for non-identifier names (`__start_my_sec` for `.my.sec`). Synthesized
  sections get none. Under `-z start-stop-gc` marker references retain
  nothing (bald omits GNU ld's repeated-reference retention), but an explicit
  `-u` of a marker does.
- `-u` roots a symbol; `--require-defined` fails if nothing defines it;
  `--undefined-glob=<pattern>` is `-u` over a glob.
- `--no-define-common` (and `INHIBIT_COMMON_ALLOCATION`) turns a shared
  library's commons into imports; refused outside `-shared`.
- `--no-gnu-unique` writes `STB_GNU_UNIQUE` definitions as globals.
- `--remap-inputs=<glob>=<file>` and `--remap-inputs-file=` rewrite input
  paths (lld glob syntax).
- `--just-symbols`/`-R` imports another image's symbols as absolute strong
  definitions, as GNU ld does; an object's own strong definition is always
  kept. Run as ld.lld, they only fill undefined names.
- Non-regular outputs (`/dev/null`, FIFOs, `/dev/stdout`) are streamed through
  a temporary file. An output that is a symbolic link to a file is replaced; a
  dangling link is written through (GNU mode); looping links are an error.
- An input that is the existing output file is refused ("input file 'a.o' is
  the same as output file") under GNU-style drivers; run as ld.lld, lld-link
  or ld64.lld it is read before being replaced. `-l` results and hard links
  are not checked.

### Relocations and TLS (x86-64)

- GOTPCREL relaxation (`mov`→`lea`, `call *`→direct) with GOT fallback; a
  target out of `lea`'s ±2 GiB keeps the GOT load. An absolute symbol keeps
  its GOT slot in PIC output; outside PIC its `mov` becomes `mov $imm32`.
  `--no-relax` turns GOT-load relaxation off (TLS relaxations stay). gcc's
  large-model TLS GD/LD sequences relax to IE/LE as in GNU ld.
- Large code model: GOTPC64, GOTOFF64, GOT64, PLTOFF64, and GNU ld's
  GOTPCREL64 and GOTPLT64 (which lld and mold refuse). In shared libraries the
  target must bind locally; preemptible targets are refused, as by lld.
- GOT32 and SIZE32/SIZE64. A size the loader binds becomes a dynamic
  SIZE32/SIZE64 record. SIZE32 is range-checked as signed, as in lld. A
  `--defsym` alias has size zero.
- GNU mode refuses `R_X86_64_8`/`16` in PIC output, even against a constant;
  LLD mode permits an in-range absolute constant.
- GNU mode links a few references GNU ld 2.44 refuses, writing LLD's value:
  references to a global absolute symbol from a PIE, a position-dependent
  executable's 32-bit absolute word naming a shared library's symbol, and
  under `-z nodynamic-undefined-weak` a read-only PC-relative reference to an
  undefined weak symbol from PIC output.
- TLS: LE/IE, GD/LD relaxed to LE, TLSDESC (`-mtls-dialect=gnu2`) relaxed to
  LE/IE. Executable IE access to its own thread-local becomes LE. Local-exec
  TLS against a shared library's thread-local is refused on every target, as
  by lld; run as ld.lld, `--noinhibit-exec` only warns.
- Shared libraries use real dynamic TLS and are dlopen-safe; IE in a library
  uses TPOFF64 with DF_STATIC_TLS.
- APX (`R_X86_64_CODE_4_*`, `CODE_5_*`, `CODE_6_*`): REX2 `mov` forms relax
  like legacy ones; EVEX forms keep their GOT slots, and an EVEX TLS
  descriptor in an executable is refused, as in mold.
- A TLS reference resolved to a non-TLS definition, or the reverse, fails the
  link on every target, as in GNU ld ("TLS reference in a.o mismatches
  non-TLS definition"); lld accepts it. Merging TLS and non-TLS input sections
  into one output section is also refused.
- Text relocations: GNU-style links default to `-z notext`, LLD-style links
  to `-z text` (except SH-4). Under `-z text` a dynamic relocation against a
  read-only section in PIC output fails naming the site and suggesting
  `-z notext`. `-z notext` sets `DT_TEXTREL`; the last of the two wins;
  `--warn-textrel` reports one that got through. An absolute `.eh_frame`
  pointer to anything that moves is refused even under `-z notext`. Under
  `-z notext` a read-only pointer word naming an import stays a symbolic text
  relocation (LLD mode everywhere; GNU mode in PIC output off x86-64).

### Dynamic linking and symbols

- Dynamic and PIE executables: PT_INTERP, lazy PLT, GLOB_DAT/COPY (glibc
  alias sets honored), RELATIVE, `.dynsym`, `--hash-style=sysv|gnu|both`,
  DT_NEEDED, DT_FLAGS_1, `-rpath` (DT_RUNPATH), `-E`/`--export-dynamic`. In
  GNU mode, an output without `-rpath` takes `LD_RUN_PATH`. `--export-dynamic`
  does nothing in a non-PIE executable without shared libraries.
- Deliberate difference: `ld -pie` with no `-dynamic-linker` and no shared
  libraries gets no PT_INTERP, giving a static-PIE-shaped image the kernel
  loads directly. GNU ld 2.44 names `/lib/ld64.so.1`, which does not exist on
  Linux. With shared-library inputs bald names the target's glibc loader.
- `__bss_start`, `_edata`, `edata`, `_end`, `end`, `_etext` and `etext` are
  defined wherever something names them and exported as GNU ld and LLD do.
- An executable exports a definition a linked shared library defines or
  references, subject to the version script. An executable's hidden
  definition a kept library references is an error (`hidden symbol `cb' in
  main.o is referenced by DSO`); in LLD mode the message is LLD's
  `non-exported symbol` one.
- DT_NEEDED of linked libraries: in GNU mode, when shared libraries'
  undefined references are checked, bald loads the libraries they need,
  searching as GNU ld does: `-rpath-link`, `-rpath`, `LD_RUN_PATH`,
  `LD_LIBRARY_PATH` (native targets only), the library's DT_RUNPATH/DT_RPATH
  (`$ORIGIN`, `$LIB`), `/etc/ld.so.conf`, then scripts' `SEARCH_DIR`s; not
  `-L`. Such a library binds none of the link's own references unless
  `--copy-dt-needed-entries` brought it in. A missing one gets GNU ld's
  warning (`libl.so, needed by liba.so, not found (try using -rpath or
  -rpath-link)`). In LLD mode, none are loaded.
- Past 65,279 output sections, extended section numbering (`.symtab_shndx`)
  is used.
- Shared libraries: DT_SONAME, transitive DT_NEEDED, weak imports bound to 0,
  interposable exports. `-Bsymbolic`/`-Bsymbolic-functions` bind directly;
  `-Bsymbolic-non-weak[-functions]` leave weak definitions interposable;
  `-Bno-symbolic` cancels (last wins). The `-functions` forms bind only
  STT_FUNC, as in lld: an IFUNC stays interposable (GNU ld binds it).
- Dynamic lists: `--dynamic-list`, `--dynamic-list-data`,
  `--dynamic-list-cpp-new`, `--dynamic-list-cpp-typeinfo`,
  `--export-dynamic-symbol[-list]`, with `extern "C++"` entries. A library
  binds unlisted exports directly, including IFUNCs and thread-locals (GNU ld
  leaves those interposable), as lld does.
- Symbol versioning: verneed imports, `.symver` definitions (`@@` and `@`),
  `--version-script`, script `VERSION { ... }`, `--default-symver`. An
  object's `foo@@V` defines `foo` for archive extraction too. GNU dynamic
  outputs emit each version node as an `ABS` symbol (LLD 23 omits them). In
  GNU shared libraries, the script reaches a `.symver` name only through the
  node it names. The plain `foo` that `.symver foo,foo@VER` leaves beside
  `foo@VER` (glibc's `compat_symbol`) folds into it. `-r` folds nothing.
  `extern "C++"` patterns match libiberty's demangling. A `.symver` in a
  shared library must name a declared version, and an unprovided `name@VER`
  reference is an error even when weak.
- `.symtab` writes hidden, internal and version-script-localized definitions
  as `STB_LOCAL` (keeping visibility, as lld does), and lists undefined
  globals without a version suffix, as lld and mold do.
  `--retain-symbols-file` keeps only the imports it names.
- A copy relocation's slot holds the largest object the library defines at
  that address, as GNU ld sizes it. A COPY of a library's `SHN_ABS` symbol is
  diagnosed.
- An executable's writable pointer to a library object is a symbolic dynamic
  relocation, not a copy; code reaching an object directly still copies it,
  and a protected one is refused.
- A script-assigned symbol is exported like an object's definition; one whose
  value moves with the image is section-relative in `.dynsym`, a fixed value
  is `SHN_ABS`. `--defsym name=value` is exported as `SHN_ABS`. Assignment
  types follow ld.bfd in GNU mode and ld.lld in LLD mode.
- A `--defsym` alias may name a linker-made symbol (`__start_foo`, `_end`,
  `__ehdr_start`, ...) and expressions may read them (`--defsym
  top=_end+0x1000`). Aliases have size 0 and an alias of a weak definition is
  GLOBAL. Under `--gc-sections` a `__start_`/`__stop_` alias target keeps its
  sections (GNU ld and lld refuse the link).
- `-z relro`, `-z now` (PT_GNU_RELRO, also in static executables),
  `--build-id` (`sha1`/`tree`, `md5`, `uuid`, `fast` (8 bytes, as lld),
  `0x...`, `sha256`), `-z defs`/`--no-undefined`, `-init`/`-fini`,
  `-z max-page-size`.
- Under `--gc-sections` a name only collected code referenced is no import,
  and an `--as-needed` library nothing live uses is not needed (lld; GNU ld
  keeps the library).
- In GNU mode a kept shared library's strong reference makes an
  `--as-needed` library after it defining the name needed; in LLD mode only
  the link's own references do. Weak references alone never do.
- Undefined weak references stay in `.dynsym` and writable words naming them
  are symbolic relocations, except in i386, x86-64, RISC-V and LoongArch
  position-dependent executables (and GNU-mode x86 PIEs for data-only
  references), where they are 0. `-z nodynamic-undefined-weak` resolves them
  to zero; `-z dynamic-undefined-weak` requests loader binding. In LLD mode, a
  PIE with no DSO inputs resolves them to zero, as LLD 23 does.
- Undefined references: error by default; warning under
  `--warn-unresolved-symbols`; written anyway under `--noinhibit-exec`.
  gold's `--weak-unresolved-symbols` makes them weak.
  `--unresolved-symbols=ignore-all|ignore-in-shared-libs` and
  `--(no-)allow-shlib-undefined`: last given wins. `--fatal-warnings` fails
  with no output. `--no-allow-shlib-undefined` is the executable default. A
  versioned reference (`lfun@V2`) needs a definition of that version. In LLD
  mode only libraries whose DT_NEEDED entries are all on the line are checked.
  `--error-limit=N` caps error lists.
- Loader flags: `-z nodelete`, `nodlopen`, `interpose`, `initfirst`,
  `global`, `nodefaultlib`, `nodump`, `loadfltr`, `origin`, `stack-size=N`,
  `nognustack`; `--audit`, `--depaudit`, `--filter`, `--auxiliary`. An
  unrecognized `-z` keyword is reported.
- `-z execstack-if-needed` (mold): executable stack only if an input requests
  it.
- `.note.gnu.property` merging (CET IBT/SHSTK AND-merged; x86 ISA "needed"
  OR-merged, "used" kept only when every input has it; AArch64 BTI, PAC and
  GCS under [AArch64 ELF](#aarch64-elf)) with PT_GNU_PROPERTY. IBT outputs get
  landing pads in the PLT (mold's layout) and IFUNC stubs. `-z ibt`/`-z shstk`
  force the bits, `-z force-ibt` forces IBT with warnings, `-z ibtplt`
  requests the pads, `-z x86-64-baseline|v2|v3|v4` add ISA bits,
  `-z cet-report=warning|error` names inputs lacking them. `-z rewrite-endbr`
  (x86-64, AArch64) NOPs `endbr64`/`bti c` in functions only called directly.
- GNU mode: `-z memory-seal` / `-z nomemory-seal` (last wins).
- `-z retpolineplt` (x86-64, i386) writes lld's retpoline PLT and retpoline
  IFUNC stubs; it outranks the IBT PLT, and `-z force-ibt`, `-z ibt` and
  `-z mark-plt` are refused with it.
- `-z pack-relative-relocs` sizes `.relr.dyn` as lld does (it never shrinks
  during layout; spare words are padding).
- `--use-android-relr-tags`; `--android-memtag-mode=<sync|async|none>`,
  `--android-memtag-heap`, `--android-memtag-stack`. In LLD mode, LLD 23's
  `-z memtag-mode=`, `-z memtag-heap`, `-z memtag-stack` and
  `--android-memtag-note` work as in LLD (LLD 23 itself crashes writing a
  dynamic executable's tags). GNU mode ignores `-z memtag-*`.

### Debug information

- GNU links merge `.ctf` inputs natively (no libctf), including `-r`. Reads
  CTFv1/v2 and GNU CTFv3 in either byte order (wire versions 1, 3, 4; zlib
  compressed; GNU archives), emits uncompressed GNU CTFv3. Upgraded-v1 wire
  version 2, nested parents and incompatible data models are refused. Default
  limits: 256 MiB expanded metadata, 1,000,000 types, 8,000,000 references,
  128 MiB strings, 65,536 dictionaries (counts are before deduplication).
- Non-alloc sections (`.debug_*`, `.comment`) are emitted. SHF_COMPRESSED and
  `.zdebug` inputs are decompressed. `-S`/`-s` strip every section BFD calls
  debugging under `ld`, `.debug*` only under `ld.lld`. gold's
  `--strip-debug-gdb` keeps the sections gdb 7.4 reads;
  `--strip-debug-non-line` is refused.
- `--compress-debug-sections` and `--compress-sections=<glob>=<zlib|zstd|none>`
  (last matching rule wins) apply to `-r` too and under `--incremental`; a
  section stays compressed only if smaller. Dead code's addresses in
  `.debug_ranges` and DWARF 4 `.debug_loc` become 1, elsewhere 0;
  `-z dead-reloc-in-nonalloc=GLOB=VALUE` overrides.
- `--debug-names` merges compiler-provided DWARF 5 `.debug_names` (it does not
  generate one from plain DWARF). DWARF64, type-unit indexes and `-r` are
  refused.
- `--gdb-index` builds `.gdb_index` matching `gdb-add-index` (DWARF 3–5).
- `--separate-debug-file[=FILE]` writes DWARF to its own file linked by
  `.gnu_debuglink`, like `objcopy --only-keep-debug` plus `--strip-debug`.
- Both debug rewriters support ELF32 and ELF64 in either byte order.

### Identical code folding and ordering

- `--icf=all|safe` folds executable sections by content, relocations and
  unwind info; `all` also folds read-only data, and both fold `.data.rel.ro`,
  as lld does. Address significance follows lld (`SHT_LLVM_ADDRSIG`; a table
  whose `sh_link` is wrong, e.g. after `ld -r` or objcopy, counts as none).
  `--print-icf-sections`, `--keep-unique`. `.symtab` omits symbols in folded
  sections, as mold does (`--emit-relocs` keeps them).
- `--symbol-ordering-file` matches lld's order; `--warn-symbol-ordering`. It
  cannot be combined with `--call-graph-ordering-file`.
- `--call-graph-profile-sort` (default on) uses C³ (`=hfsort`) or
  Cache-Directed Sort (`=cdsort`), giving lld's order.
  `--call-graph-ordering-file` supplies edges; `--print-symbol-order` writes
  the result.
- gold's `--section-ordering-file` (input section names, globs allowed).
- `--reverse-sections`, `--shuffle-sections[=SEED]` and lld's
  `--shuffle-sections=GLOB=SEED`. Seed 0 is fixed, not random, and the
  permutation is bald's own.

### Linker scripts

`-T`/`--script` supports the language GNU ld's default scripts use
(`ld --verbose`); programs linked with them run on x86-64, i386, AArch64 and
RISC-V.

- `SECTIONS`: load address, input selection and ordering, `.` arithmetic,
  `ALIGN`, assignments, `KEEP`, `EXCLUDE_FILE`, `*(COMMON)`, `(NOLOAD)`,
  `ONLY_IF_RO`/`ONLY_IF_RW`, `/DISCARD/`, `SPECIAL`. `INSERT AFTER/BEFORE`
  adds to the default layout as in GNU ld; an anchor defined only by the group
  being moved is an error.
- A file named without wildcards (`foo.o(.text)`) is loaded if absent from
  the command line. `archive:member`, `archive:` and `:member` work as in GNU
  ld; a thin archive member is known by archive directory plus stored name.
- Sorting: `SORT_BY_NAME`, `SORT_BY_ALIGNMENT`, `SORT_BY_INIT_PRIORITY`,
  `SORT_NONE`, `REVERSE` and two-level nestings.
- Numbers as GNU ld reads them, including radix suffixes (`abch` is 0xabc;
  quote such a word to use it as a symbol) and `K`/`M`. An octal literal with
  8 or 9 is an error.
- `ASCIZ`, `LINKER_VERSION` (with `--enable-linker-version`),
  `BYTE`/`SHORT`/`LONG`/`QUAD`, `=fill`, `DATA_SEGMENT_*`.
- `MEMORY`, `> region`, `AT> region`, `AT(...)`, `ALIGN_WITH_INPUT`,
  `LOADADDR`, `ORIGIN`/`LENGTH`, `REGION_ALIAS`, with ld's load-address
  inheritance rules. A region declared twice is a warning (lld refuses).
  Region expressions depending on script symbols are unsupported in `TYPE`.
- `PHDRS` (`FILEHDR`, `PHDRS`, `FLAGS`, `:name`, `:NONE`): sections are laid
  out in each LOAD by load address, as GNU ld does. An allocated section in no
  LOAD gets ld's "allocated section not in segment" warning.
- A script splitting RELRO into several runs gets one PT_GNU_RELRO (lld 23
  writes one per run); only the first run is protected unless only read-only
  data separates them.
- `OVERLAY` with `__load_start_*`/`__load_stop_*`; each member gets its own
  thunks and erratum stubs.
- lld's `OVERWRITE_SECTIONS`.
- `INPUT_SECTION_FLAGS`, `INCLUDE`, `ENTRY`, `INPUT`/`GROUP`, `STARTUP`,
  `SEARCH_DIR`, `OUTPUT`, `EXTERN`, `PROVIDE[_HIDDEN]`, `ASSERT`, `VERSION`,
  `LD_FEATURE("SANE_EXPR")`, `NOCROSSREFS`, `FORCE_GROUP_ALLOCATION`
  (and `--force-group-allocation`), `LOG2CEIL`, `NEXT`, `BLOCK`.
- Expressions follow GNU ld's section model (inside a section a number is an
  offset into it); comparisons are unsigned, `/` and `%` signed; 32-bit
  outputs truncate values to 32 bits.
- Orphans are placed by ld's `place_orphan` rules. A loadable section with no
  region once `MEMORY` exists is an error, as are non-adjacent TLS sections.
- LOAD segments break where ld's do; in LLD mode where lld's do.
- A section at an expression address (`.data 0x3001 :`) starts exactly there.
- `-r` links walk the script too.
- Linker-made sections (`.plt`, `.got`, `.dynamic`, `.note.gnu.build-id`,
  `.eh_frame_hdr`, ...) can be claimed by patterns, as in ld. Empty output
  sections are dropped and their symbols move to a neighbour as ld moves them.
  Under a `-z now` script's `.got` the GOT's own slots precede `.got.plt` (ld
  puts `.got.plt` first).
- Mergeable inputs a script places merge per output section and class, with
  tail merging (in LLD mode only at `-O2`). Without a script, strings are not
  tail-merged: on a 62 MB debug C++ link that saved 0.6% of `.debug_str` and
  nearly doubled lld's link time.
- ELF `-m` emulations constrain machine, class and byte order.
  `OUTPUT_FORMAT` class conversions (including x32) and `OUTPUT_FORMAT` for
  another machine are not supported. The final explicit `-EB`/`-EL` applies to
  script constraints, as in LLD. `TARGET(binary)` applies only to the script's
  later `INPUT`/`GROUP` entries (GNU ld also applies it to the command line).
- An implicit script (given as an input) adds `INPUT`/`GROUP`, `ENTRY`,
  `EXTERN`, `SEARCH_DIR`, `INCLUDE` and top-level assignments. A `SECTIONS`
  there draws GNU ld's "did you forget -T?" warning and extends the built-in
  layout; in LLD mode it replaces the layout as `-T` does.
- `ADDR`, `LOADADDR`, `SIZEOF`, `ALIGNOF` of a missing section are an error
  only where evaluated. The x86 sections GNU ld always makes (`.got`,
  `.got.plt`, `.igot.plt`, `.iplt`, `.rela.dyn`) always exist for them.
- In LLD mode, input sections in a `CLASS(name)` spill to later references
  when a MEMORY region fills.

### Layout control

- `-N`/`--omagic` and `-n`/`--nmagic` produce a single LOAD segment. GNU-style
  links load the headers (so `__ehdr_start` works for static glibc); in LLD
  mode a static image's LOAD starts at the code.
- In LLD mode, `--no-rosegment` merges read-only data into the code segment.
  In GNU mode `-z noseparate-code` does that.
- `-z nosectionheader`, `--spare-program-headers=N`, `--unique[=PATTERN]`,
  `--section-align=SECTION=ALIGN`.
- `--section-order=ORDER` (mold): `TEXT`/`DATA`/`RODATA`/`BSS` groups and
  names, `=ADDR`, `%ALIGN`, `!SYMBOL`, `EHDR PHDR` (required for dynamic
  output). Unplaced allocated sections are errors. Refused with a `SECTIONS`
  script, `--section-start` or `-N`/`-n`.
- `--physical-image-base=ADDR` numbers `p_paddr` from ADDR and defines
  `__phys_start_X`/`__phys_stop_X`.
- `--filler=HEX` fills file gaps (mold 2.42 accepts it but zeroes them).
- `-z keep-text-section-prefix` keeps `.text.hot`, `.text.unknown`,
  `.text.unlikely`, `.text.startup`, `.text.exit` and `.text.split` separate.
- `-z separate-loadable-segments` is the default on x86, in LLD mode and for
  `--execute-only`. Elsewhere the GNU-style default is `-z noseparate-code`,
  as in GNU ld (two LOADs on AArch64 and RISC-V).
- `-Trodata-segment=ADDR`, `-Tldata-segment=ADDR` (`.lrodata`/`.ldata` in
  their own segments; `.lbss` stays after `.bss`).
- x86-64 medium/large-model data stays out of the small-model window, as in
  lld. In LLD mode `.ltext` precedes small-model sections and
  `-z lrodata-after-bss` is available. Without it, a non-PIE whose `.lrodata`
  passes 2 GiB pushes text out of 32-bit range (GNU ld puts `.lrodata` after
  `.bss`).
- `-z common-page-size=N`; `--sort-common[=ascending|descending]` (default
  descending).
- `--execute-only` (AArch64 only).
- `-Map`/`-M` link maps. `--oformat binary|ihex|srec` (or `OUTPUT_FORMAT`)
  writes raw images laid out as GNU ld does; with unwind tables they differ
  only by the 4-byte `.eh_frame` terminator.
- `--section-start` and `-T<section>` follow GNU ld: a section the default
  script names restarts the layout at the address; an orphan gets its own
  LOAD. PT_LOADs are in ascending address order. Two LOADs sharing a page are
  refused (GNU ld merges them into one RWX segment).
- ld.lld's LTO options (`--thinlto-jobs`, `--thinlto-cache-dir`,
  `--lto-partitions`, `--lto-whole-program-visibility`, `--opt-remarks-*`,
  ...) become LLVMgold options, and bitcode with no `-plugin` loads LLVMgold
  itself (see [LTO](#lto)). `--lto-CGO`, `--lto-newpm-passes`,
  `--lto-aa-pipeline`, the vtable checks, `--thinlto-single-module` and
  `--load-pass-plugin` have no plugin counterpart and are refused.
  `--lto=full|thin` needs an LLVM 20+ gold plugin. `--lto-partitions` is
  capped at 1024 (LLD runs out of memory beyond).

### Output content (mold options)

- `--zero-to-bss` stores all-zero writable data as NOBITS (not TLS,
  `.data.rel.ro`, mergeable or C-identifier sections, unlike mold).
- `--discard-section=NAME` / `--no-discard-section=NAME`.
- `--relocatable-merge-sections` makes `-r` merge sections by final-link rules
  and sorts `.init_array.<N>`.
- `-z rodynamic` makes `.dynamic` read-only without `DT_DEBUG`.
- `--no-apply-dynamic-relocs` leaves zero at RELA dynamic-relocation places;
  refused on REL targets (i386, 32-bit ARM) and SH-4. `--apply-dynamic-relocs`
  is the default except on riscv64 and sparc64, and refused on sparc64.
- `--zero-to-bss` and `--no-apply-dynamic-relocs` disable incremental patches.
- `--package-metadata=JSON` writes a validated `.note.package`.
- `--retain-symbols-file` keeps only listed symbols in `.symtab`.

### Diagnostics and reports

| Option | Output |
| --- | --- |
| `--print-memory-usage` | `MEMORY` region table (GNU ld columns) |
| `--check-sections` | Overlapping allocated sections (`OVERLAY` members exempt) |
| `-y`/`--trace-symbol`, `--cref` | Symbol definitions and references |
| `--print-gc-sections` | Removed sections |
| `--why-live=<glob>` | Reference chain keeping a symbol alive |
| `--why-extract` | Reference and symbol that pulled each archive member |
| `--print-archive-stats` | Archive members against extractions |
| `--print-symbol-counts` | gold's per-input symbol counts |
| `--print-dependencies` | mold format dependencies |
| `--time-trace`, `--time-trace-granularity` | Chrome trace of link phases |
| `--stats`, `--perf` | Per-phase timers |
| `--orphan-handling=warn\|error\|discard` | Sections a script does not name |
| `--dependency-file` | Make rule listing every opened input |
| `--verbose` | Every path tried and file opened |
| `-t`/`--trace` | Each input as GNU ld names it; `-t -t` adds extracted members |
| `--warn-common` | Common symbols merged or overridden |
| `--warn-backrefs`, `--warn-backrefs-exclude=<glob>` | lld's "backward reference detected" |

- Executable stacks and RWX LOAD segments warn by default (`--no-warn-*`,
  `--error-*`). On sparc64, whose PLT is RWX, only `--error-rwx-segments`
  reports.
- `-w` silences warnings. Diagnostics demangle by default (`--no-demangle`).
  `--color-diagnostics=always|never|auto`.
- Maps open with GNU ld's "Archive member included to satisfy reference"
  section, which tools parse.

### Command-line compatibility

- Every option in GNU ld's, gold's and lld's `--help` is implemented,
  accepted as a no-op, or refused by name with a reason (MRI scripts,
  `--split-by-reloc`, options for architectures bald does not target).
- `--version` prints `GNU ld (bald-<version>; GNU Binutils compatible) 2.44`
  or `bald LLD 23.1.1 compatible (bald-<version>) (compatible with GNU
  linkers)`, recognised by Linux's `ld-version.sh`, GCC configure, Meson,
  libtool and CMake. `-v` and `-V` continue linking.
- As in GNU ld, a multi-letter option with one dash is the long option
  (`-eh-frame-hdr`), except names starting with `l` and ld's two-dash-only
  options. One-dash spellings ld.lld and ld read differently
  (`-export-dynamic-symbol=x`, `-undefined-version`, `-library=b`, ...) are
  refused. GNU mode accepts unambiguous abbreviations; LLD mode needs full
  names.
- An unknown `-z` keyword warns. Of `-shared`, `-pie` and `-no-pie` the last
  wins, as in GNU ld (lld refuses `-shared -pie`).
- `--copy-dt-needed-entries` is positional, as in GNU ld.
- Glob patterns match bytes in the C locale (GNU ld uses `LC_CTYPE`).
- mold spellings `--nopie`, `--no-build-id`, `--dc`, `--dp` work.
  `--warn-once`, `--warn-constructors`, `-nodefaultlibs`, `-z nocombreloc`,
  `--warn-ifunc-textrel`, `--no-mmap-output-file`,
  `--accept-unknown-input-arch`, `--disable-multiple-abs-defs`,
  `--warn-multiple-gp`, `--warn-alternate-em` are no-ops;
  `--warn-section-align` and `--traditional-format` warn that they are
  ignored. `-Ur` binds `__start_`/`__stop_` to the object's own sections.

### Process and wrapper options

- **Threads.** Worker counts are chosen from input sizes and stay within a
  cgroup CPU quota. `--threads=N` (1–4096), `--no-threads` and
  `BALD_THREADS` override them.
- **CPU placement.** With automatic worker counts on Linux, bald narrows its
  own affinity: to performance cores on hybrid Intel parts (except very large
  links), and on SMT hosts for links of 512 MiB or more to one CPU per core on
  16 to 32 cores. Explicit thread options leave affinity alone. GCC LTO
  compilers run on the original CPU set.
- **`--fork`/`--no-fork`.** Forking is the default: the parent returns when
  the output is complete. If the child dies, the parent cleans up and restores
  the previous output.
- **Output writes.** On Unix outputs are written as `.<name>.bald-<pid>` and
  swapped in atomically, so the path never names a torn file, even after
  SIGKILL; an existing executable's storage is reused when nothing has it
  open. A link killed with its parent leaves its working file behind. Outputs
  are not synced to disk. Windows writes outputs in place.
- **`--quick-exit`** (default) skips exit handlers; `--no-quick-exit` runs
  them (profilers, coverage, leak checkers).
- **`--detach`/`--no-detach`** are accepted.
- **`--reproduce=FILE`** writes a tar of every file read plus `response.txt`;
  `bald @response.txt` in the unpacked directory reproduces the link. Written
  for failed links too. ELF response files start with `--chroot .`, as in
  ld.lld 23.
- **`--repro`** (mold) writes `<output>.repro.tar`; `--reproduce` wins.
- **`--chroot DIR`** (mold; not chroot(2)) resolves every absolute path the
  link opens or writes under `DIR`; relative paths stay relative. Disables
  the incremental cache.
- **`-run`/`--run`** (mold) is refused; select bald through the compiler (see
  the [README](../README.md#using-it-from-a-compiler)).

### Parse cache and incremental relinking

- **Cache.** `<output>.bald-cache` stores parse-derived tables and relink
  state. `BALD_CACHE=0` disables it; `BALD_CACHE=/path` moves it. Concurrent
  links of one output are not supported.
- **Proof.** A relink reuses the cache only when it can prove what a full link
  would see: command line and auxiliary files by content, working directory,
  umask, every opened input and failed library probe, the existing output and
  the linker executable. Otherwise it links in full. Known gap: an in-place
  edit of the output that restores its mtime within ctime granularity goes
  unnoticed.
- **Null links and patches.** When nothing changed, nothing is written.
  Otherwise the output may be patched in place; a patch matches a full link in
  behaviour, not necessarily bytes. `-r` outputs and hard-linked outputs are
  not patched.
- **Incremental layout** leaves room in the output so more edits can be
  patched. It is on by default, except for links that look like release
  builds (`-r`, `-s`/`--strip-all`, ICF, `-O1` and above, an LLVM LTO level
  of 1 and above: `-plugin-opt=O<n>`, `--lto-O<n>`, or a GCC driver whose
  last `-O` in `COLLECT_GCC_OPTIONS` is `-O`, `-O1` and above, `-Os`, `-Oz`
  or `-Ofast`, not `-O0` or `-Og`) and links that
  place sections themselves (`-T` scripts, `--section-start`,
  `-Ttext`/`-Tdata`/`-Tbss`). rustc passes `-O1` for optimized builds;
  `--gc-sections` does not count, since rustc passes it to every build.
  `--incremental` and `--no-incremental` override the default. Without any
  of these (clang gives a C or C++ link no `-O`), the section-name tables of
  the first eight objects named on the command line decide, startup objects
  such as `crt1.o` skipped: DWARF (`.debug_info`) or CodeView (`.debug$S`)
  in one keeps the layout; none in any drops it; with no object to read
  (only archives, say) it stays. So a release build with debug information
  whose link carries no release flag, such as clang's RelWithDebInfo, keeps
  the layout: pass `--no-incremental` for the smallest, reproducible output.
- **Duplicate definitions.** Where input order picks between weak definitions
  a patch cannot prove identical, the link is full. A changed object's COMDAT
  copy is assumed equal to the one already in the output (one-definition
  rule).
- **LTO.** A plugin LTO link is reused only when nothing changed and is never
  patched. An `--incremental` link without a ThinLTO cache keeps one at
  `<output>.bald-cache.thinlto` (pruned after a week, at most a tenth of free
  space or 8 GiB); `--thinlto-cache-dir`/`--thinlto-cache-policy` take
  precedence. With GCC 15+, the link instead gets GCC's `-flto-incremental`
  cache at `<output>.bald-cache.gcc-lto` unless `COLLECT_GCC_OPTIONS` names
  one. The reuse proof also covers the plugin, its libLLVM, the compiler
  toolchain bald found and the relevant environment variables; a plugin newly
  placed earlier in the compiler's search goes unnoticed. Multiple plugins,
  `--save-temps`, `--time-trace`, `--chroot`, non-codegen plugin options and
  custom plugins always link in full.
- Reporting options (`--reproduce`, `--why-extract`, `--print-*`, `-y`,
  `--trace`, `--why-live`, `--cref`, `--verbose`; Mach-O `-t`, `-why_load`)
  always link in full.
- A forked link writes its cache after returning; a link of the same output
  started meanwhile waits briefly for it.

### LTO

`-flto` inputs are linked through the compiler's linker plugin
(`ld-plugin.h`: GCC's `liblto_plugin`, LLVM's `LLVMgold`). In GNU mode
several `-plugin` entries may be given, each `--plugin-opt` belonging to the
preceding one, and GCC and LLVM IR may coexist. In LLD mode the driver's
`-plugin` and collect2's `lto-wrapper`, `-fresolution=` and `-pass-through=`
options are ignored.

With no `-plugin`, bald finds the compiler's plugin itself only when an input
is IR with no machine code; fat objects otherwise link from their machine
code, as in GNU ld. `--fat-lto-objects` selects their embedded bitcode
instead; `--no-fat-lto-objects` selects machine code. Slim IR without a
plugin is an error.

LLVM reads bitcode only from its own release or older, so bald checks the
found plugin's LLVM against the newest bitcode in the link and, if it is
older, takes LLVMgold.so from the nearest installed LLVM at least as new
(`clang`/`clang-<major>` on `PATH`, `/usr/lib/llvm-<major>`,
`/usr/lib64/llvm<major>`, Homebrew `llvm`/`llvm@<major>`). With none, the link
fails naming the release to install (Debian/Ubuntu:
`llvm-<major>-linker-tools`). `-plugin` always wins; `--verbose` reports the
choice.

`--lto=full` and `--lto=thin` select the unified pipeline for
`-funified-lto` bitcode (LLVM 20+). `--lto-basic-block-sections=labels` and
`--lto-basic-block-address-map` emit `.llvm_bb_addr_map`; requesting both
needs LLVM 19+.

- IR and native definitions compete as in GNU ld and lld: strong beats common
  beats weak; two strong definitions are a duplicate unless
  `--allow-multiple-definition`. A `--defsym` or script assignment preempts an
  IR definition (GCC may still inline its body).
- The plugin's objects take the place of the first claimed IR file, as in GNU
  ld (lld appends them), so `.init_array` follows GNU ld's order. References
  code generation adds (`memset`) are resolved after every input and bind to a
  shared library defining the name rather than extracting an earlier archive
  member.
- GNU mode keeps a shared library needed by strong IR references even if
  optimization removes them; LLD mode decides from the generated objects.
- An IR definition a shared library references stays exported. An
  `--exclude-libs` archive's IR definitions are never exported.
- IR archive members are extracted like native ones, before the plugin runs,
  from their symbol tables; unneeded members are never compiled. Bitcode
  without a readable symbol table (pre-LLVM 5) is offered to the plugin whole.
- Libraries the plugin adds (`-lgcc_s`, `-lc`) are linked `--as-needed`.
- `LDPL_ERROR` fails the link and `LDPL_FATAL` ends it, as in GNU ld.
- `--wrap` with LLVMgold matches lld (calls bound inside the merged module are
  wrapped too). GCC's plugin has no such interface, so only undefined
  references are wrapped, as in GNU ld.
- `--thinlto-emit-index-files`, `--thinlto-emit-imports-files`,
  `--thinlto-index-only[=FILE]` and `--thinlto-prefix-replace=old;new[;native]`
  work as in ld.lld.
- Same-named archive members get distinct module names (`lib.a(x.o)#2`).
- `--lto-emit-asm` writes LLD's `.lto.s` names. Off Linux/glibc it uses an
  isolated worker that has not been performance-qualified.
- A link of only bitcode is ELF under an ELF `-m` emulation or as `ld.lld`.
- Bitcode for another target than the link's is refused before compiling.

**GCC compiler processes.** Bald substitutes a per-link proxy for
`lto-wrapper` and, for executables and PIEs on Linux, adjusts the compiler
processes (bald's own environment is unchanged):

- At 16 MiB or more of IR, compilers run with
  `GLIBC_TUNABLES=glibc.malloc.hugetlb=1:glibc.malloc.mmap_threshold=67108864`
  (1.7-5% faster on four application links; may raise peak RSS). A
  `GLIBC_TUNABLES` already setting either tunable is left alone
  (`glibc.malloc.hugetlb=0` opts out).
- On hosts with more than 48 CPUs, a link of at least 128 IR inputs and
  128 MiB compiled with `-flto=auto` and no partitioning options gets
  `-flto=48`, bounding memory-heavy LTRANS jobs. Explicit `-flto=N` opts out.
- Under that limit, with `MAKE` unset, `/usr/bin/make` and `/usr/bin/taskset`
  present and several L3 caches, the costliest partition runs on a CPU with
  an L3 cache to itself and the rest elsewhere. Setting `MAKE` opts out.

### 32-bit x86

`-m elf_i386` is a full ELFCLASS32 target: static and dynamic executables,
PIE, shared libraries, PIC and absolute PLTs, `.rel.dyn`/`.rel.plt`, `-r`,
`--emit-relocs`, `-z pack-relative-relocs` and linker scripts. Tests run
against the host's 32-bit glibc.

- TLS: LE, IE, GD, LD; executables relax GD/LD to LE and an import's GD to IE
  as GNU ld does; shared libraries keep them. TLS descriptors
  (`-mtls-dialect=gnu2`) are kept in shared libraries and relaxed in
  executables. `R_386_TLS_LE`/`LE_32` are refused in a shared library, as by
  lld. `R_386_TLS_LDO_32` against another module's thread-local is refused.
- `R_386_SIZE32` works as on x86-64 (lld has no i386 SIZE32).
- `R_386_GOT32`/`GOT32X` without a base register is refused in PIC output, as
  by GNU ld (LLD 23 links it).
- An `R_386_32` word naming an import is a symbolic dynamic relocation in PIC
  output and in an executable's writable data (an i386 PIC PLT entry needs
  %ebx, so its address is useless elsewhere); only an executable's read-only
  reference gets a canonical PLT entry or copy. GNU mode's `-z nocopyreloc`
  uses symbolic records instead.
- A PIC image's pointer to its own IFUNC is `R_386_IRELATIVE` (with an addend,
  the stub's address, as lld), and such an IFUNC is exported as
  `STT_GNU_IFUNC`; `R_386_GOTOFF` or PC-relative references to it are refused.
- Non-PIC code's `R_386_PC32` to a shared library's function in a PIE is a
  dynamic `R_386_PC32` text relocation (needs `-z notext`); `PC16`/`PC8`/
  `GOTOFF` there are refused ("recompile with -fPIE").
- PIC output refuses `R_386_16`/`R_386_8` against anything that moves.
  `R_386_32` in read-only sections of PIC output needs `-z notext`.

### Linux kernel

x86-64 `defconfig` (6.12.103) links with bald: `vmlinux.o`, `vmlinux`, the
vDSOs, the boot decompressor, `setup.elf` and `bzImage`. objtool, kallsyms,
`sorttable` and `relocs` accept the output, and it boots under QEMU with
KASLR.

### `--emit-relocs`/`-q`

Keeps input relocations, rewritten against output sections and symbols,
through `--gc-sections`, string merging and PLT-routed calls. Refused with
`-s`/`--strip-all` (outside `-r`), as by lld.

## Mach-O

- arm64 and x86-64 executables, dylibs and relocatable objects. Stubs/GOT,
  non-lazy binds, compact unwind, ad-hoc code signatures. Universal inputs
  select the target slice. `MH_DYLIB_STUB` libraries are accepted.
- `-init_offsets` converts constructor pointers into 32-bit header-relative
  records in `__TEXT,__init_offsets`; relocation addends into the table are
  errors, as in LLD.
- Dynamic executables enter `_main`; `-static` enters `start`; `-e` overrides.
- `-segprot` applies to any segment except `__LINKEDIT`.
- With `-arch`, an object for another architecture is skipped with a warning;
  `-arch_errors_fatal` makes it an error.
- Absolute exports carry the raw `N_ABS` value in the export trie, as Apple's
  ld does (LLD subtracts the image base, changing what dyld resolves).
- `-r` objects follow ld64 -r (sorted `LC_DYSYMTAB`, weak_def_can_be_hidden
  preserved, losing weak copies dropped, `-x` renames locals).
- The deployment target comes from `-platform_version` or the older
  `-<platform>_version_min` options; `-sdk_version` is ignored beside
  `-platform_version`.
- `-ld_classic` and `-ld_new` are ignored.
- `-no_weak_imports` and `-no_inits` refuse with ld64's messages.
  `-image_base`/`-seg1addr` moves a dylib or bundle with classic fixups (a
  warning for PIE or chained fixups; refused for `-no_pie`/`-static`
  executables). Commons align to their size up to
  `-max_default_common_align`, and do not extract archive members.
  `-commons ignore_dylibs|use_dylibs|error`. `-lazy-l`, `-lazy_library` and
  `-lazy_framework` link as plain dependencies with a warning.
  `-random_uuid`, `-bitcode_bundle`, `-keep_dwarf_unwind`,
  `-no_keep_dwarf_unwind`, `-warn_compact_unwind`, `-no_eh_labels`,
  `-merge_zero_fill_sections`, `-dirty_data_list`, `-order_file_statistics`,
  `-exported_symbols_order`, `-allow_dead_duplicates` and
  `-sectobjectsymbols` are ignored with a warning, as ld64.lld does.
  `-weak_reference_mismatches` takes only `non-weak`.
- A dylib re-exports the dylib symbols `-reexported_symbols_list` or an export
  list names; an executable re-exports nothing, as in ld64. `-alias` accepts
  dylib symbols. Such images relink in full.
- `-warn_duplicate_libraries`, `-warn_unused_dylibs` (`-no_warn_*`).
- `-demangle` applies to undefined and duplicate symbols.
- Text stubs (`.tbd`) are read in TAPI versions 1 to 5; arm64 links accept
  arm64e targets. Allowable clients are enforced; `-client_name` sets the
  client, otherwise it is inferred from the output name, as in LLD 23.
- Non-object archive members are skipped (`-all_load`/`-force_load` warn).
- Dylib versions default to 0.0.0 and need `-dylib`; exported and unexported
  symbol lists cannot be combined.
- A public library a linked dylib re-exports is linked directly with its own
  load command, as ld64 does; `-no_implicit_dylibs` binds to the re-exporter.
- `-upward_library`, `-upward-l`, `-upward_framework` write
  LC_LOAD_UPWARD_DYLIB in dylibs (ld64.lld ignores them).
- `--icf=all` folds function atoms (may merge functions whose addresses are
  compared); `--icf=safe` uses clang's `__llvm_addrsig` tables, as ld64.lld.
- Deduplication of identical functions runs only at `-O1` and above or with
  `-deduplicate`, not by default as in ld64: a folded image cannot take
  in-place relink patches, so a default fold would send every rustc relink to
  a full link. The cost is a somewhat larger `__text`.
- Weak definitions coalesce at load time as with ld64: a dylib's references to
  its own exported weak definitions are weak-bound, and `MH_BINDS_TO_WEAK` is
  set. A strong export beats a weak one regardless of link order. Not done: an
  executable's own references to a symbol a dylib exports weak are not
  weak-bound.
- `-flat_namespace` binds every import by flat lookup; a stub's slot is bound
  at load time rather than lazily.
- arm64 branches in images of 128 MiB or more go through thunks (with no
  symbols, unlike ld64); such images always relink in full.
- `-objc_stubs_small` uses 12-byte arm64 selector stubs (x86-64 warns); the
  last of it and `-objc_stubs_fast` wins. Compact stubs relink in full.
- `-dead_strip` keeps an `S_ATTR_LIVE_SUPPORT` atom only when it refers to
  something live.
- LTO: see [LLVM LTO (Mach-O and PE)](#llvm-lto-mach-o-and-pe).

## PE/COFF

x86-64 and ARM64 PE32+ executables and DLLs, and 32-bit x86 (i386) PE32
ones, from COFF objects, import libraries and static archives.

### 32-bit x86

- i386 is chosen by `-m i386pe`, `/machine:x86`, or the first i386 object.
- C names carry the leading underscore. GNU-style links default the entry to
  `_mainCRTStartup`/`_DllMainCRTStartup@12`; lld-link-style links decorate
  `/entry`. `--kill-at`, `--add-stdcall-alias` and
  `--enable/--disable-stdcall-fixup` are supported. Image bases follow ld
  (0x400000, 0x10000000, auto base from 0x61500000); large-address-aware is
  off unless asked for.
- MinGW C++ programs and DLLs run under Wine as GNU ld's do.
- lld-link mode: `/safeseh` (default) builds the SafeSEH table and refuses
  objects without `@feat.00` bit 0; `/noseh` sets NO_SEH. Delayed imports,
  PDBs, resources and LTO work. `/incremental` is ignored for i386.

### Linking

- Sections merge into `.text`/`.rdata`/`.data`; `.reloc` base relocations for
  ASLR. In lld-link and ld.lld MinGW modes output sections are keyed by name
  and characteristics, as lld does; GNU-style links group by name.
- Extended COFF relocation tables (65,535+ relocations) are supported.
- **Imports.** Import libraries (short-import and `.idata$*` form) build the
  import directory. `__imp_` references resolve to IAT slots and bare imports
  to jump thunks. A thunk is made only when a kept section names the import
  bare. Without `/OPT:REF` lld-link also makes thunks for `dllimport`-only
  imports; bald deliberately does not (nothing can reach them), so `.text`
  addresses differ from lld-link's.
- **Local imports.** In lld-link-style links an undefined `__imp_X`, where the
  link defines X, becomes a pointer in `.rdata` with lld-link's LNK4217
  warning (`/IGNORE:4217` silences it). GNU-style links leave it undefined.
- **MinGW (GNU-style) links** follow GNU ld, so MinGW gcc can drive bald as
  its `ld`:
  - A DLL exports every global symbol when the code exports none
    (`--exclude-all-symbols` turns it off); the built-in exclusions are lld's
    MinGW lists, which differ from GNU ld's in a few names.
    `--no-default-excludes` drops them. A `--version-script` local keeps a
    symbol out of the automatic exports.
  - `--enable-auto-image-base`; 64-bit DLL default base 0x180000000.
  - `-lNAME` searches `libNAME.dll.a`, `NAME.dll.a`, `libNAME.a`, `NAME.lib`,
    `libNAME.lib`, then `<prefix>NAME.dll`, `libNAME.dll`, `NAME.dll`
    (`-Bstatic`: `libNAME.a`; `-l:FILE`).
  - x86 images take GNU ld's header defaults (OS 4.0, subsystem 5.2 on x86-64
    and 4.0 on i386, 2 MiB stack); lld-link-style, `ld.lld` MinGW and ARM64
    links keep LLD's (6.0, 1 MiB).
  - A `.def` file's `STACKSIZE`/`HEAPSIZE` apply only where `--stack`/`--heap`
    did not; its `VERSION` is ignored. `-e` may name an address.
    Native-subsystem images get a PE checksum.
  - `-r`/`-i`/`-Ur` are refused.
  - `--section-start`/`-Ttext`/`-Tdata`/`-Tbss` place sections at absolute
    addresses (refused in LLD mode). `-b binary` embeds bytes in `.data`
    (refused in LLD mode).
- Relocation ranges: AMD64 and ARM64 ADDR32 and ADDR32NB fields, and AMD64
  REL32 displacements, are range-checked in every personality (LLD silently
  drops high bits). A REL32 call to an unresolved weak function at zero is
  allowed (GCC's `if (f) f();`). i386 REL32 wraps modulo 2^32.
- In a PE emulation (`-m i386pep`/`i386pe`, `-m arm64pe`, or a
  `*-mingw32-ld` program name; `thumb2pe`, `arm64ecpe`, `arm64xpe` refused)
  long options also take one dash (`-heap 0x200000`). DllCharacteristics
  switches (`--[disable-]dynamicbase`, `--[disable-]high-entropy-va`,
  `--[disable-]nxcompat`, `--[disable-]tsaware`, `--[disable-]no-seh`,
  `--[disable-]no-isolation`, `--[disable-]no-bind`,
  `--[disable-]wdmdriver`, `--[disable-]forceinteg`) and
  `--enable/--disable-reloc-section` imply one another as in GNU ld.
- Timestamps default to zero for reproducible links in every personality.
  `--insert-timestamp` uses `SOURCE_DATE_EPOCH` or the clock;
  `/TIMESTAMP:value` and `/Brepro` are supported.
- `--pdb=` with no name writes `<output base>.pdb` in the working directory,
  as GNU ld does. `--base-file FILE`, `--compat-implib`,
  `--exclude-modules-for-implib=a.o,b.o`, `--enable/--disable-long-section-names`
  (default: long names only when debug sections survive),
  `--warn-duplicate-exports` work as in GNU ld. `--base_file` is rejected as
  GNU ld rejects it. `--use-nul-prefixed-import-tables` is ignored. The
  non-default `--[no-]leading-underscore` is refused.
- ld.lld's MinGW driver options work in GNU-style links: `--guard-cf`,
  `--[no-]guard-longjmp`, `--delayload=DLL`, `--dependent-load-flag=`,
  `--functionpadmin[=N]`, `--Xlink=OPTION`.
- **Direct linking to a DLL** (MinGW links only; lld-link mode refuses `.dll`
  inputs). A `.dll` links as the import library GNU ld makes of it: every
  named export, DATA when it lies in `.data`, `.rdata` or `.bss`.
  Ordinal-only exports cannot be imported. A DLL's imports come after every
  other input, as in ld.
- **Auto-import.** `--enable-auto-import` emits MinGW v2 runtime
  pseudo-relocations; programs need the MinGW CRT's
  `_pei386_runtime_relocator`. With `--disable-runtime-pseudo-reloc`, x86-64
  GNU links can use singleton IATs for zero-addend absolute pointers.
  `--enable-runtime-pseudo-reloc-v1` is refused. ARM64 split instruction
  relocations cannot be auto-imported (use `__declspec(dllimport)` or
  `.refptr`).
- **`-lldmingw`** is taken as lld-link takes it (auto-import, export-all,
  MinGW entry points, decorated-to-undecorated fixups with a warning,
  `-wrap:`), with lld-link's MinGW options (`-auto-import[:no]`,
  `-runtime-pseudo-reloc[:no]`, `-stdcall-fixup[:no]`, `-kill-at`,
  `-output-def:`, `-export-all-symbols`, `-exclude-all-symbols`,
  `-lld-allow-duplicate-weak`, `-wrap:`). Every lld-link option then also
  takes a dash, so a line from `ld.lld -###` links unchanged.
- **Librarian mode.** `lld-link /lib` is refused; use `llvm-lib`.
- **COMDAT** selection `ANY`, `NODUPLICATES`, `SAME_SIZE`, `EXACT_MATCH`,
  `LARGEST`; associative `.pdata`/`.xdata` follow the leader. A size mismatch
  is an error in every personality (GNU ld only warns).
- **GC.** `--gc-sections` (`/OPT:REF`) drops unreachable COMDATs (GNU mode
  also ordinary sections). lld-link-style links require every undefined
  symbol in an object's table to resolve, even if only dropped sections use
  it; GNU-style links check only what they keep.
- **ICF.** `/OPT:ICF` (`--icf=all`) and `--icf=safe` (`/OPT:SAFEICF`, using
  `.llvm_addrsig`).
- lld-link-style links default to `/OPT:REF` unless `/DEBUG`, and to
  `/OPT:ICF` with REF; GNU-style links default to neither; `/INCREMENTAL`
  keeps both off. `/OPT:LBR`/`NOLBR` and `/OPT:[NO]LLDTAILMERGE` do nothing.
- **Archives** are extracted lazily in every PE driver, as in lld-link: the
  first archive provider wins regardless of position (`rt.o -lf1 o2.o -lf2`
  takes `foo` from `f1`; GNU MinGW ld takes it from `f2`), an intentional
  exception. `.drectve` `/INCLUDE:`, `/DEFAULTLIB:` and `/NODEFAULTLIB:` are
  honoured. `/ALTERNATENAME:from=to` follows lld-link 23 (one pass, so a
  chain `a=b`, `b=c` may leave `a` undefined); GNU-style links follow chains.
  `/FAILIFMISMATCH:key=value` is enforced.
- `.drectve` takes lld-link's image settings (`/SUBSYSTEM`, `/STACK`,
  `/ENTRY`, `/RELEASE`); `/HEAP`, `/GUARD` and `/OPT` there are refused.
  GNU-style links ignore these.
- `/MERGE:source=destination` also handles import, export, exception, TLS and
  constructor sections; merges involving `.rsrc` or `.reloc` are rejected.
- `.pdata` is sorted for SEH and C++ unwinding. The TLS directory's
  Characteristics carry the largest `.tls` alignment, as lld-link's do.
- Images match lld-link in instruction graphs and directories but are not
  byte-identical, because section layout differs.

### DLLs and exports

- `-shared` builds a DLL: `.drectve` `/EXPORT:` directives produce `.edata`.
- `--export-all-symbols` exports external definitions (absolute ones as
  DATA), filtered by `--exclude-symbols`, `--exclude-libs` (`ALL` excludes
  every archive) and `.drectve` `-exclude-symbols:` (rustc emits these). On
  i386 exclusions name the C spelling. Explicit exports override filters. LTO
  definitions from an excluded archive are exported, as GNU ld does. On an
  executable it gives the image its own export table.
- `--output-def` and `--out-implib` write a definition file and a
  short-import library laid out like `llvm-lib`'s. Sparse ordinals, `NONAME`
  (refused without an ordinal under lld-link), `DATA`, `PRIVATE` and
  forwarders (`/EXPORT:public=DLL.symbol`) work; unnumbered exports are
  numbered as lld-link or GNU ld does. An explicit export of a symbol in a
  non-code section is `DATA` in the import library even without the keyword,
  on purpose: lld-link and GNU ld import it as code, so a client without
  `dllimport` silently reads a jump thunk's bytes. A PE32+ absolute export
  target that does not fit a 32-bit RVA is an error (GNU ld and LLD truncate).
- Under lld-link, import member names and name types follow lld-link 23,
  except that bald does not copy lld-link 23's members that import a name the
  DLL's export table does not list (i386 renames of decorated symbols such as
  `baz=_std@4`, and decorated names for undecorated targets): lld-link's bind
  to nothing and the program fails to load, bald's import the listed name.
- A name exported more than once resolves as in lld-link 23 (the first
  specification wins, LNK4197; an ordinal requested twice is an error).
  GNU-style links merge as GNU ld does.
- Module-definition `EXPORTS` are read as a token stream. `DATA`, `NONAME`,
  `PRIVATE`, `CONSTANT` are upper-case-only under lld-link, either case in
  GNU-style links. Ordinals follow lld-link 23 or GNU ld's `strtoul` (`@0x10`
  is 16). `DESCRIPTION` is ignored in GNU-style links and an error under
  lld-link. A comma in an export is an error under lld-link.
- `EXPORTAS` works as in lld-link 23; GNU-style links accept it but GNU ld
  2.42 cannot read the resulting IMPORT_NAME_EXPORTAS members.
- A `.def` file's `foo == bar`: under lld-link it renames only the import
  library's name, as lld-link 23 does; GNU-style links follow GNU ld (the
  table lists `bar`), but sort the name table as the loader requires.
- `.def` `SECTIONS`/`SEGMENTS` apply `READ`, `WRITE`, `EXECUTE`, `SHARED`.
- GNU-style links take a `.def` file's `IMPORTS` as GNU ld does;
  lld-link-style links refuse it.

### Options

- MSVC/LLD spellings with Windows response-file quoting and UTF-16 response
  files. Windows quoting applies when bald runs as `lld-link` or `link`, when
  the command line names `/out:`, or when the first response file names it;
  `--rsp-quoting` overrides. POSIX quoting keeps an escaped LF (GNU ld
  removes it). `/MACHINE`, `/LIBPATH`, `/DEFAULTLIB`, `/INCLUDE`,
  `/ALTERNATENAME`.
- GNU ld's PE options take one dash or two; ELF links refuse them. GNU ELF
  `--out-implib` writes a symbol-only ELF import library (`--cmse-implib` for
  ARM Secure Gateway).
- `--subsystem <name|number>[:major[.minor]]` takes GNU ld's names (`native`,
  `windows`, `console`, `posix`, `wince`, `xbox`) or a number. Without `-e`,
  GNU-style links use GNU ld's entry for the subsystem (never a wide startup).
- GNU `--build-id[=style]` writes a CodeView debug record naming no PDB, as
  lld-link's `/BUILD-ID` does, in a `.buildid` section.
- GNU `-u` pulls archive members. `--wrap sym` also renames references inside
  bitcode, as lld does. `--defsym name=value` (32-bit) and
  `--defsym name=other`; other expressions are refused.
- `/STUB:file`, `/vfsoverlay:FILE` (LLVM's YAML overlay; LLVM not needed),
  `/SECTIONLAYOUT:file`, `/FIXED`, `/DYNAMICBASE:NO` (ARM64 requires ASLR),
  `/NXCOMPAT:NO`, `/ALIGN`, `/FILEALIGN`, `/CETCOMPAT`.
- lld-link-style links search the working directory, `/LIBPATH`s, then
  `%LIB%` on every host; `/print-search-paths`. GNU-style links read no
  `%LIB%`.
- `/DELAYLOAD` (x64, ARM64, i386) with `__delayLoadHelper2`.
- `/GUARD:CF` and `/GUARD:EHCONT` (x64, ARM64); `NOEHCONT`, `NOLONGJMP`, `NO`.
- `/LLDMAP` (and GNU `-Map`) writes lld's map; `/MAP` writes link.exe's
  format (`/MAPINFO:EXPORTS`). Addresses are bald's: it keeps `.idata`,
  `.edata` and `.bss` in sections of their own.
- Call-graph profile ordering (C³); `/CALL-GRAPH-PROFILE-SORT:NO`,
  `/CALL-GRAPH-ORDERING-FILE:`, `/PRINT-SYMBOL-ORDER:`.
- `.res` inputs and manifests are merged with `cvtres.exe`/`mt.exe` on
  Windows or `llvm-cvtres`/`llvm-mt` elsewhere. GNU-style links merge
  precompiled resource objects (`/FORCE:MULTIPLERES` keeps the first
  duplicate); lld-link-style links take one resource object only.
- `/MANIFEST`, `/MANIFESTFILE`, `/MANIFEST:EMBED[,ID=n]`, `/MANIFEST:NO`,
  `/MANIFESTUAC`, `/MANIFESTDEPENDENCY`.
- Accepted and ignored, as by lld-link: `/DELAY:UNLOAD`, `/DELAY:NOBIND`,
  `/VERBOSE`, `/ERRORREPORT:`, `/TLBID:`, `/TLBOUT:`, `/IDLOUT:`,
  `/IGNOREIDL`, `/LTCG[:...]`, `/LTCGOUT:`, `/ILK:`, `/MAXILKSIZE:`,
  `/ASSEMBLYDEBUG[:...]`, `/THROWINGNEW`, `/EDITANDCONTINUE`, `/FASTFAIL`,
  `/KERNEL`, `/PDBCOMPRESS`, `/EMITPOGOPHASEINFO`, `/NOCOFFGRPINFO`,
  `/NOEXP`, `/NOVCFEATURE`, `/GUARDSYM:`.

### DWARF and the COFF symbol table

GNU-style links keep DWARF `.debug_*` sections as GNU ld does and end the
image with a COFF symbol table, so `nm`, `addr2line` and gdb work as with GNU
ld. `-S` drops the DWARF, `-s` the symbol table too, `-x` drops locals,
`--retain-symbols-file` filters. GNU ld's table also lists section and file
symbols; bald's does not. GNU `-N` makes `.text` writable.

lld-link-style links apply `/DEBUG` values in order: `FULL`, `GHASH`,
`NOGHASH` (`FASTLINK` means `FULL`) write a PDB; `DWARF` keeps DWARF and
writes the symbol table; `SYMTAB`; `NODWARF`/`NOSYMTAB`; `NONE`. Long names
of runtime-mapped sections are truncated to 8 bytes, as link.exe does.

GNU-style PE scripts accept `OUTPUT_FORMAT(pei-*)`/`OUTPUT_ARCH`, `SECTIONS`
(selection, renaming, sorting, alignment, symbols, data), `INSERT` and full
replacement scripts including GNU ld's default `i386pep` script. Not
supported with scripts: `MEMORY`/`PHDRS`, separate load addresses and ICF.
Scripted images always relink in full.

GNU-style links define GNU ld's PE symbols (`__data_start__`, `__bss_end__`,
`__IAT_start__`, `___crt_x?_start__`, `___tls_start__`,
`__rt_psrelocs_start`, `__dll__`, `__major_os_version__`, ...); `__end__`
stays undefined, as in GNU ld.

### PDB

`--pdb` writes a deterministic PDB: per-object modules, merged CodeView types,
symbols, source checksums and line tables, publics, section contributions
(with lld-link's `DataCrc`) and lld-link's `* Linker *` module. Type-server
PDBs (`/Zi`) and precompiled types (`/Yc`/`/Yu`; include the PCH object) are
supported; a missing type-server PDB gives LNK4099 and drops that object's
debug info. `/PDBPAGESIZE`, `/PDBALTPATH`, `/PDBSOURCEPATH`, `/TIMESTAMP`,
`/NATVIS` and `/PDBSTREAM:name=file` are supported. CDB symbol lookup,
breakpoints, locals and stacks work; application-level debugger parity is
not yet validated (see [Windows validation](../scripts/windows-perf.md)).

### Incremental relinking

lld-link-style links default to `/INCREMENTAL` with `/DEBUG` unless
`/OPT:REF` or `/OPT:ICF` is given, as link.exe does; GNU-style (MinGW) links
follow the [ELF default](#parse-cache-and-incremental-relinking).
`/INCREMENTAL` or `--incremental` enables reuse; `/INCREMENTAL:NO` or
`--no-incremental` keeps full links. `BALD_CACHE=0` disables reuse but keeps
the incremental layout.

- Null links also prove PDB and import-library outputs, compiler PDB
  dependencies, the working directory and `LIB`.
- Compatible AMD64 and ARM64 object edits patch contributions and the PDB in
  place; a rebuilt static library patches changed members when its index is
  unchanged. Functions and unwind data may grow within their slot.
- When the in-place patch cannot apply, a **re-placing patch** lays changed
  objects out again in tail reserves (moved functions leave a jump behind),
  handling added code, new imports and type changes. Its output matches a
  full link in behaviour, not bytes. Incremental links keep what `/OPT:REF`
  would drop.
- Full links are required for: changed symbol or section identities, new
  unwind records or base relocations that cannot be placed, a library that
  may select different members, ICF, input-path renames, external resource
  converters, and other data an unchanged object uses moving.

### ARM64 and validation

ARM64 uses the same pipeline with ADRP/ADD/LDR, BRANCH26/19/14,
ADDR64/ADDR32NB, import thunks and 8-byte RUNTIME_FUNCTIONs. Out-of-range
branches go through thunks placed after the calling section, as lld-link
does. An ADRP or ADR to an absolute address out of reach (an undefined weak
at zero) becomes a MOVZ of the address where lld-link truncates; an address
that is negative or above 0xffff is refused. ARM64 output has not been run on
a native Windows loader.

x86-64 output runs under Wine (MinGW-w64 C and C++ programs, TLS, DLLs).

## LLVM LTO (Mach-O and PE)

- Clang bitcode links on PE x64/ARM64 and Mach-O, including lazy archives,
  mixed native objects and CodeView debug info. MSVC `/GL` objects are not
  LLVM bitcode.
- GCC `-flto` MinGW objects need GCC's plugin, which bald drives only for
  ELF; PE links report slim ones as unsupported IR. Fat objects link from
  machine code, or with lld-link's `/fat-lto-objects` from their bitcode.
- PE and Mach-O links use the libLTO of the SDK `cargo build` used (PE falls
  back to a libLTO beside tools on `PATH`). Newer bitcode takes libLTO from
  the nearest installed LLVM at least as new, as for ELF (see [LTO](#lto)).
  `--lto-library PATH` selects one (and selects PE). A GNU-style bitcode-only
  PE link needs `-m i386pep` (or `i386pe`, `arm64pe`).
- ThinLTO honors `--threads=N` (PE: `/opt:lldltojobs=N|all`). Caches:
  `--lto-cache-dir PATH`, `/lldltocache:PATH` and `/lldltocachepolicy:` (PE),
  `-cache_path_lto PATH` (Mach-O). Incremental links without a cache keep one
  at `<cache>.thinlto`. MinGW links take ld.lld's spellings
  (`--thinlto-cache-dir=`, `--thinlto-cache-policy=`, `--thinlto-jobs=`,
  `--lto-CGO<n>`, `-plugin-opt=O<n>`, `mcpu=`, `jobs=`, `-<llvm option>`).
- Mixed full-LTO/ThinLTO inputs use separate pipelines; module flags need not
  match. Mach-O repeats LTO if code generation pulls more archive members.
- Mach-O `-object_path_lto PATH`, `-mcpu CPU`, `-save-temps` (needs the
  helper).
- Options: `-mllvm OPTION` (`/mllvm:` on PE), `--lto-O0`..`--lto-O3`
  (`-lto-O<n>` on Mach-O; `/OPT:LLDLTO=N`, `/OPT:LLDLTOCGO=N`,
  `/OPT:LLDLTOPARTITIONS=N` on PE). ELF uses `--plugin-opt` instead.
- PE `/thinlto-index-only[:FILE]`, `/thinlto-emit-imports-files`,
  `/thinlto-prefix-replace:`, `/thinlto-object-suffix-replace:`,
  `/lto-obj-path:`.
- PE `/lto-sample-profile:`, `/lto-cs-profile-file:`,
  `/lto-cs-profile-generate`.
- PE `/lldsavetemps[:STAGE]` (`resolution`, `preopt`, `promote`,
  `internalize`, `import`, `opt`, `precodegen`, `prelink`, `combinedindex`).
- PE `/dwodir:DIR` for split DWARF.
- Mach-O takes ld64.lld's LTO options (`--thinlto-index-only[=FILE]`,
  `--thinlto-emit-imports-files`, `--thinlto-prefix-replace`,
  `--thinlto-object-suffix-replace`, `--thinlto-jobs`, `--lto-partitions`,
  `--lto-debug-pass-manager`, `--lto-CGO<level>`, `--thinlto-cache-policy`,
  `-prune_interval_lto`, `-prune_after_lto`, `-max_relative_cache_size_lto`).
  Refused: `--lto-emit-asm`, `--lto-obj-path`, `--thinlto-cache-dir`,
  `--lto-whole-program-visibility` and the PGO and remarks options.
- Mach-O `--lto-emit-llvm` and lld-link's `/lldemit:llvm|asm|obj` write LTO
  output instead of an image (bald writes the last task's bitcode). MinGW
  links take `--lto-emit-asm` and `--lto-emit-llvm`.
- **LTO helper.** `cargo build` embeds a helper matching the SDK (see the
  [README](../README.md#installing)). For another LLVM, build one with
  `cargo run --locked -p bald-lto-build -- --llvm-config /path/to/llvm-config`
  (or the installed `bald-lto-build`). At run time the helper is looked for
  beside libLTO, in its `bin`, beside bald and on `PATH`, then in a release
  catalog at `lib/bald/lto-helpers/helpers.json` (SHA-256 verified), then the
  embedded helper; `--lto-adapter PATH` or `BALD_LTO_ADAPTER` overrides. If
  none matches and the LLVM's development files and `clang++` are installed,
  bald builds one once into its cache. A helper that fails to load with
  libLTO is skipped (`--verbose` reports why); a helper with an older request
  ABI is passed over (rebuild it with `bald-lto-build`). On PE a missing
  helper is an error. On Mach-O without one (always for Xcode's libLTO, which
  ships no headers) bald uses libLTO's C API as Apple's linker does; ThinLTO
  and full-LTO inputs sharing a name then compile together as full LTO.
- The helper runs in process. ThinLTO caches fingerprint the helper, the
  loaded LLVM runtime, backend arguments and codegen settings.
- Concurrent sessions sharing an LLVM runtime must use the same
  process-global backend arguments; conflicts are errors. Entry into LLVM is
  serialized; loaded LLVM libraries stay resident.

## AArch64 ELF

Static, `-fpic` and PIE executables; dynamic linking; shared objects; TLS
(LE, IE, GD via TLSDESC or `-mtls-dialect=trad`, LD), relaxed to LE/IE in
executables as in GNU ld; IFUNC; range-extension veneers for calls beyond
±128 MB in islands through `.text`, so `.text` size is unbounded. An island
after a script's last input section goes before the section's trailing
commands, as GNU ld places stubs (32-bit ARM too).

- **Less common relocations**, as GNU ld carries them out: `GOT_LD_PREL19`,
  `TLSIE_LD_GOTTPREL_PREL19`, `TLSIE_MOVW_GOTTPREL_G1`/`_G0_NC`, signed and
  PC-relative MOVW, and local-dynamic `TLSLD_*` (small and tiny). Narrow
  absolute fields against globals in PIC output are refused as GNU ld (GNU
  mode) or lld (LLD mode) refuses them. `TLSLD_MOVW_G1`/`_G0_NC` and
  `TLSLD_LD_PREL19` are refused (GNU as and ld have no such form).
- **GOT relaxation** (as lld and mold): `adrp`/`ldr` GOT loads of a defined,
  non-preemptible, non-IFUNC, non-absolute symbol become `adrp`/`add`; a
  target beyond ±4 GiB keeps its slot. `--no-relax` keeps every GOT load (GNU
  ld never relaxes them).
- **Initial-exec TLS relaxation** in executables uses MOVZ/MOVK and avoids
  GNU ld's and LLD's stale upper bits from an unmatched MOVK.
- **Undefined weak symbols.** A `b`/`bl` to one with no PLT entry (static
  links) becomes a NOP, as in GNU ld (lld branches to the next instruction).
  `adrp`, `adr`, literal `ldr` and relative words to one resolve to the place
  itself plus addend, so they are always in range; a PIE whose loader may
  bind it refuses them ("recompile with -fPIC"). An undefined weak
  thread-local sits at TP offset 0.
- **`--fix-cortex-a53-843419`** works as in lld, with GNU ld's `full`
  (default), `=adr` and `=adrp` forms. Stub room is reserved for every site,
  so `=adr` does not shrink the image as ld's does. Sections without mapping
  symbols are not scanned.
- **`--fix-cortex-a53-835769`** works as in GNU ld (lld lacks it).
- Both are off by default, `--no-fix-*` turns them off, and `-r` ignores them.
- **Branch protection.** `GNU_PROPERTY_AARCH64_FEATURE_1_AND` (BTI, PAC, GCS)
  is AND-merged from notes or `.ARM.attributes`' `aeabi_feature_and_bits`, as
  mold does. BTI outputs get `bti c` in PLT0, every 24-byte PLT entry, IFUNC
  stubs and pads before veneer targets lacking one, and
  `DT_AARCH64_BTI_PLT`. `-z pac-plt` adds `autia1716` and `DT_AARCH64_PAC_PLT`
  (under `ld.lld` it also marks PAC). `-z force-bti`,
  `-z bti-report[=none|warning|error]`, `-z gcs=always|never|implicit`,
  `-z gcs-report=`, `-z gcs-report-dynamic=` follow GNU ld. Outputs get
  merged build attributes as GNU ld 2.46 writes them. Malformed PAuth
  contract records are errors.

## RISC-V ELF

**riscv64**: static and PIE executables (medlow, medany), dynamic linking,
shared objects; HI20/LO12, PCREL_HI20/LO12, GOT_HI20, CALL_PLT, BRANCH/JAL
and compressed forms, ADD/SUB/SET; TLS LE, IE, GD; IFUNC.

- In position-dependent images, GNU ld's rewrites for targets beyond
  `auipc`'s reach (`lui` for an undefined weak's 0, `jalr ra, 0(zero)` for a
  call to one).
- Code padding is zeros.
- An unrepresentable SET_ULEB128/SUB_ULEB128 difference is refused.
  ADD/SUB/SET fields naming an import are refused ("unresolvable", as GNU
  ld), as is one naming a shared library's preemptible IFUNC (LLD 23 writes a
  meaningless value), and a pointer word naming such an IFUNC with a non-zero
  addend. R_RISCV_SET32 writes the low 32 bits (no LLD 23 signed check). In
  PIC output R_RISCV_32 refuses an undefined weak and HI20 any global (GNU
  mode), or any loader-bound symbol (LLD mode). GNU mode applies
  `R_RISCV_TLS_DTPREL32`/`64` in allocated sections (lld refuses them).
- **Relaxation**: `auipc+jalr` to `jal`, `tp`-relative and
  `gp`-relative (only when `__global_pointer$` is defined) rewrites;
  `--no-relax` and `--no-relax-gp` disable them. It is planned once on the
  unrelaxed layout, as in mold, so targets brought into range only by other
  relaxations stay unrelaxed and `.text` can be slightly longer than
  ld.lld's fixed point. Script-pinned, absolute and linker-defined targets
  are not relaxed.
- IE and GD sequences are kept as emitted, as GNU ld does. TLS descriptors
  stay in shared libraries and relax to IE or LE in executables.
- RELA dynamic relocation places are left zero, as GNU ld and mold do;
  `--apply-dynamic-relocs` writes link-time values.
- Static images carry module ID 1 in a GD `tls_index` instead of `DTPMOD`.
- Incremental patches work with relaxed code; a function grows in its slot
  only without relaxable relocations. riscv32 is not patched.

**riscv32** (`-m elf32lriscv`, `elf32lriscv_ilp32f`, `elf32lriscv_ilp32`)
supports everything riscv64 does, with mold's RV32 differences:

- `R_RISCV_32` is the pointer relocation; `R_RISCV_64` in allocated sections
  is refused.
- 4-byte GOT slots, 32-bit TLS relocations, `Elf32_Rela`, 4-byte RELR words.
- Inputs must agree on float ABI and RVE, may not claim RV64ILP32, and an
  arch attribute must be `rv32…`.
- Non-PIE base 0x10000, 4 KiB pages.
- Not done on either: GNU ld's relaxation to `c.jal`, `c.j` and `c.lui`. Only
  size is at stake (on riscv64 sqlite bald's `.text` is still 1.6 KB smaller).

## 32-bit ARM ELF

EABI5 little-endian (`-m armelf_linux_eabi` or `armelf`, or inferred):
static, dynamic, PIE and non-PIE executables, shared libraries and `-r` from
mixed ARM and Thumb-2 code. REL addends are decoded from and written back
into instruction fields.

- **Options**: `--thumb-entry=SYM`; `--fix-v4bx`, `--fix-v4bx-interworking`;
  `--long-plt`; `--use-blx`; `--[no-]fix-arm1176` (GNU ld's default);
  `--[no-]fix-cortex-a8` (GNU ld's default for ARMv7-A; BE8 code is scanned
  too); `--[no-]merge-exidx-entries`; `--target1-rel`/`--target1-abs`;
  `--target2=rel|abs|got-rel`; `--pic-veneer`. Refused: `--be8`, `--be32`
  here (see [Big-endian forms](#big-endian-forms-of-the-little-endian-targets)).
- **Relocations** (mold's set plus `THM_ALU_ABS_G0_NC`–`G3_NC` and
  `ABS16`/`ABS8`); others are refused by name. Refused in PIC output:
  absolute MOVW/MOVT, address bytes and narrow data words against movable
  symbols, and `TLS_LE32` in shared libraries. `TLS_LDO32` against another
  module's thread-local is refused. `R_ARM_TLS_DESCSEQ`-style relaxation hints
  and pre-EABI relocations are refused.
- **Static base / RWPI.** The origin for `SBREL32`, MOVW/MOVT BREL and SB
  groups is the word-aligned start of the symbol's load segment.
- **Interworking.** Calls become BL or BLX to match the target state; out of
  range or state-changing branches go through 16-byte thunks in islands.
  M-profile cores get lld's Thumb-only thunks. Output sections with thunks are
  8-aligned. Calls to undefined weak symbols become NOPs. A conditional Thumb
  B.W to an import uses the PLT entry's Thumb stub (must be within ±1 MiB).
- **PLT/GOT.** GNU ld's 20-byte PLT0 and 16-byte entries; COPY relocations,
  canonical PLT entries, IFUNC (`R_ARM_IRELATIVE` in `.rel.dyn`).
- **TLS**: variant 1; LE, IE, GD/LD, descriptors kept in shared libraries and
  relaxed in executables.
- **Unwinding.** `.ARM.exidx` is sorted, gets `EXIDX_CANTUNWIND` for
  undescribed code and a terminator, and is merged per
  `--[no-]merge-exidx-entries`; script-placed tables are completed the same
  way. `PT_ARM_EXIDX`, `__exidx_start`/`__exidx_end`.
- **Attributes.** Inputs must be EABI5. `.ARM.attributes` are merged as GNU ld
  does (LLD copies the first input's, which can understate the architecture);
  architectures or profiles GNU ld cannot combine are refused, as is mixing
  VFP and core-register argument passing.
- **Layout.** Non-PIE base 0x10000; 64 KiB segment alignment (mold's). Code
  padding is zeros.
- **Erratum veneers** (off by default): `--vfp11-denorm-fix=scalar|vector`,
  `--fix-stm32l4xx-629360[=default|all]`. A long `vldmdb` veneer loads its
  highest registers first (GNU ld's loads the wrong words). A stub out of
  branch range is an error.
- **ARMv8-M Security Extensions.** Entry functions get GNU ld's Secure Gateway
  veneers in `.gnu.sgstubs`. `--cmse-implib --out-implib=FILE` and
  `--in-implib=FILE` work as in GNU ld.
- **Mapping symbols** are kept, and added for stubs, PLT, IFUNC stubs and
  thunks (not under `-s` or `--discard-all`).

## LoongArch ELF

**loongarch64** (LP64D/LP64F/LP64S, `elf64loongarch`, or inferred): static,
dynamic, PIE and static-PIE executables, shared libraries, `-r`,
`--emit-relocs`, `--gc-sections`, `--icf`.

- **Relocations**: mold's set plus the extreme code model's
  `TLS_DESC64_PC_LO20`/`HI12`. Refused by name: pre-2.40 `R_LARCH_SOP_*`,
  absolute TLS descriptor forms, 24-bit ADD/SUB. An ADD/SUB field naming a
  shared library's symbol is refused ("unresolvable"; GNU ld 2.44 and LLD 23
  write a meaningless value).
- Deliberate choice: `R_LARCH_GOT_PCADD_HI20`, `TLS_GD_PCADD_HI20` and
  `TLS_LD_PCADD_HI20` add the addend to the slot address, as LLD 23 does,
  though the psABI omits it. `TLS_IE_PCADD_HI20` must have a zero addend
  (LLD 23 adds it, pointing past the slot).
- Absolute forms and `R_LARCH_32` against a movable symbol are refused in PIC
  output. A `pcalau12i` high part out of ±2 GiB, or an ABS_HI20 beyond 32
  bits, fails the link unless the extreme-model companion follows (GNU ld and
  lld truncate).
- Missing `__init_array_*`/`__fini_array_*`/`__preinit_array_*` sections give
  the image base, as in lld.
- **Dynamic linking**: 32-byte PLT0, 16-byte entries, COPY and canonical PLT
  entries, IFUNC with IRELATIVE in `.rela.dyn` (glibc rejects it in JMPREL).
- **TLS**: LD code is GD code. Descriptors always relax in executables, even
  with `--no-relax`. LE in a shared object is refused.
- **Relaxation** (mold's), planned once as on RISC-V. `R_LARCH_ALIGN`
  padding is always trimmed; `--no-relax` disables the rest. With
  `--emit-relocs` only padding is trimmed.
- Inputs must share a float ABI.
- **Layout**: non-PIE base 0x120000000; 64 KiB max page size (mold's; GNU ld
  uses 16 KiB).
- No range-extension thunks (as in mold): compilers emit CALL36.

**loongarch32** (`-m elf32loongarch`, text at 0x10000) shares the above at
word width, as in mold; `R_LARCH_64` in allocated sections is refused and
`pcalau12i` pairs are not relaxed.

## SuperH SH-4 ELF

Little-endian `sh4-linux-gnu` (`-m shlelf_linux` or `shlelf`, or inferred):
static, dynamic, PIE and non-PIE executables, shared libraries and `-r`,
following mold's `arch-sh4.cc`.

- Relocations are RELA in form only: addends live in the word and `r_addend`
  is zero, so `--no-apply-dynamic-relocs` is refused.
- **Relocations**: `R_SH_DIR32`, `REL32`, `PLT32`, `GOT32`, `GOTOFF`,
  `GOTPC`, `TLS_GD_32`, `TLS_LD_32`, `TLS_LDO_32`, `TLS_IE_32`, `TLS_LE_32`,
  `NONE`. Others (`R_SH_IND12W`, `R_SH_GOTPLT32`) are refused, as is
  `TLS_LE_32` in shared libraries. Nothing is relaxed.
- **Import addresses.** Non-PIE executables use canonical PLT entries and
  copies. In a PIE, import addresses are symbolic text relocations, which
  the toolchain's own `Scrt1.o` needs, so SH-4 defaults to `-z notext` in
  both personalities; an explicit `-z text` refuses them.
- **TLS**: LE, IE, GD/LD. No descriptors; executables keep GD/LD.
- **Not supported**: IFUNC, FDPIC objects, absolute `.eh_frame` pointers in
  PIC output.
- Processor variants merge like GNU ld's `sh_merge_bfd_arch`.
- **Layout.** Non-PIE base 0x400000; 64 KiB alignment.
- C++ is untested (no SH `g++` available).

## ppc64le ELF

ELFv2 (`-m elf64lppc`, or inferred): static, dynamic and PIE executables,
shared libraries and `-r`. A little-endian ELFv1 object is refused.

- **TOC.** `.TOC.` is `.got` + 0x8000; input `.toc` follows `.got`.
- **Calls.** Same-module `bl` enters the local entry point. Calls leaving the
  module use an r2-saving stub and the following `nop` becomes
  `ld r2, 24(r1)`; such a call without a `nop` is refused. Calls to undefined
  weak functions branch to themselves.
- **PLT.** `.glink` holds the code, `.plt` the slots. `DT_PPC64_OPT` is 0
  except for the multi-TOC bit with Power10 PLT calls. Imports get no
  canonical PLT entry; address references take symbolic `R_PPC64_ADDR64`.
  Data a non-PIC access names directly is copy-relocated.
- **TLS**: variant 1. Shared libraries keep GD/LD. Executables relax GD, LD
  and IE keyed on `R_PPC64_TLSGD`/`TLSLD`/`TLS` markers, including Power10
  forms; sections whose calls lack markers are left as compiled.
- **IFUNC** addresses are position-independent stubs (GNU ld uses IRELATIVE
  per pointer).
- **Power10** (`R_PPC64_REL24_NOTOC`): PC-relative stubs; `--power10-stubs=no`
  / `--no-power10-stubs` use link-register capture so NOTOC calls run on
  Power9. Mixed with TOC code via thunks, as in mold.
- **Range thunks** for `bl` beyond ±32 MiB. Thunks beyond 32-bit TOC reach
  build the 64-bit offset inline (GNU ld and lld use `.branch_lt`); a `pla`
  beyond ±8 GiB is refused.
- **Relocations**: 16-bit TOC/GOT/TP/DTP halves, `REL24`/`REL14`, `REL16*`,
  `ADDR16*`, `ADDR32`/`ADDR64`, `REL32`/`REL64`, inline-PLT markers, Power10
  `*34` forms. Others are refused by name, as are LE forms in shared
  libraries, TP- and DTP-relative forms against a shared library's variable,
  and absolute forms against a shared library's function. Fields are
  range-checked as lld checks them; `_HIGH*` forms are unchecked. LLD mode
  refuses a `DTPREL64` word naming another module's thread-local (LLD 23
  writes a stand-in value).
- **Options.** GNU ld's tuning options (`--[no-]tls-get-addr-optimize`,
  `--[no-]toc-optimize`, `--[no-]plt-align`, `--no-multi-toc`,
  `--emit-stub-syms`, ...) are accepted and do nothing; `--plt-static-chain`,
  `--plt-thread-safe`, `--tls-get-addr-regsave` and
  `--no-save-restore-funcs` are refused.
- **`-Os` save/restore routines** (`_savegpr0_N`, ...) are provided on demand.
- Base 0x10000000, 64 KiB max page size.
- **Not done:** GNU ld's `.toc` optimizations, lld's `pld`→`pla` relaxation,
  the `__tls_get_addr_opt` fast path, and multiple TOCs beyond the 64 KiB
  small-model reach.

## ppc64 ELF (big-endian, ELFv2)

Big-endian ELFCLASS64 with e_flags ABI 2, used by musl. ELFv1 `.opd` objects
and explicit ABI mismatches are rejected; `-m elf64ppc` accepts both
big-endian ABIs. Everything follows the ppc64le rules, including their
limitations; static, dynamic, PIE, static PIE, shared, `-r` and LLVM LTO are
supported. Tests with a real musl sysroot need `BALD_PPC64BE_MUSL_ROOT`, which
`scripts/build-ppc64be-musl.sh` builds.

## ppc64 ELF (big-endian, ELFv1)

Big-endian ELFCLASS64 with e_flags ABI 1 or 0 (`-m elf64ppc`, or inferred):
static, dynamic and PIE executables, shared libraries and `-r` from glibc C
and C++. Shares ppc64le's relocation, TLS and thunk rules, plus ELFv1
specifics following mold's `arch-ppc64v1.cc` and GNU ld.

- **Function descriptors.** A function symbol's value is its `.opd`
  descriptor (function pointers, GOT slots, symbol tables, `e_entry`,
  DT_INIT/DT_FINI); `bl` targets the code address. Bald keeps the compiler's
  `.opd`, split per descriptor, so GC and ICF need no special cases.
  `DT_PPC64_OPD`/`DT_PPC64_OPDSZ` are not written.
- **Calls and PLT.** Cross-module calls use r2-saving stubs (`ld r2,
  40(r1)`); `.plt` holds one descriptor per import. No `DT_PPC64_OPT`.
- **IFUNC.** Addresses are `.igot` descriptor slots filled via
  `R_PPC64_JMP_IREL`. An IFUNC a library exports and calls is bound locally
  (GNU ld leaves it preemptible).
- Executables relax GD/LD/IE as GNU ld does. No local entry points or
  Power10: PC-relative forms and `REL24_NOTOC` are refused.
- **Not done:** pre-binutils-2.20 dot-symbol (`.foo`) calls; GNU ld's
  `.toc`/`.opd` optimizations.

### Cross-target relocation policies

- GNU mode accepts full negative bitfield magnitudes for s390x 8/16/32-bit,
  SPARC 8/16/UA16/32/UA32 and m68k 8/16-bit absolute fields (an n-bit field
  accepts `-2^n .. 2^n-1`); LLD mode keeps its narrower ranges and rejects
  loader-bound weak and preemptible absolute symbols there.
- PowerPC32 GNU `TPREL32` words can be loader-filled; LLD mode diagnoses
  imported DTP offsets instead of writing a stand-in value. m68k and SH-4
  local-dynamic offsets to another module's TLS are diagnosed.
- A non-PIE SPARC executable uses a canonical PLT for an imported IFUNC even
  from writable data, so an addend applies to the function, not its resolver.

## s390x ELF (big-endian)

z/Architecture 64-bit (`-m elf64_s390`, or inferred): static, static-PIE,
dynamic, PIE and non-PIE executables, shared libraries and `-r`, following
mold's `arch-s390x.cc`.

- **Byte order (all big-endian targets).** Big-endian inputs are transcoded
  on input and every synthesized structure is written big-endian; mixed byte
  orders are refused naming the input. `-EB` is accepted for big-endian
  targets and `-EL` for little-endian; the opposite is refused.
- **Relocations**: every `R_390_*` mold applies, with `GOTPLT*` (as GOT),
  `TLS_IE32/64` (not in PIC) and `TLS_LE32/64` (not in shared libraries).
  Narrow absolute fields against movable targets are refused in PIC output,
  as are PC-relative references to preemptible symbols from shared
  libraries. `lgrl` via GOTENT of a local symbol becomes `larl`.
  `R_390_GOTPLTENT` (which mold lacks) loads the address slot (GNU ld uses
  the `.got.plt` slot). In a fixed-position executable `larl f` or
  `larl f@PLT` publishes a canonical PLT entry, as GNU ld does.
- **Undefined weak addresses.** GNU-mode LARL rewrites keep the addend (LAY,
  LGFI or LLILF); GNU ld writes zero regardless of addend.
- **PLT/GOT.** mold's 48-byte PLT0 and 16-byte entries. `.got` has three
  reserved words with `_DYNAMIC` first.
- **TLS**: variant 2. Executables relax GD and LD as lld does; shared
  libraries keep them.
- **Layout.** Non-PIE base 0x1000000; 4 KiB alignment; code padding `nopr`.
- Changed inputs are not patched in place; relinks are null or full.

## m68k ELF (big-endian, 32-bit)

`m68k-linux-gnu` (`-m m68kelf`, or inferred): static, dynamic, PIE and
non-PIE executables, shared libraries and `-r`, following mold's
`arch-m68k.cc`.

- **Relocations**: `R_68K_32/16/8`, `PC32/16/8`, `GOT32/16/8` (as GNU ld:
  against `_GLOBAL_OFFSET_TABLE_` the GOT address, else the slot),
  `GOT32O/16O/8O`, `PLT32/16/8`, `PLT32O/16O/8O` (mold refuses these), TLS
  (`TLS_LE*` not in shared libraries). Narrow fields are range-checked as GNU
  ld does. Narrow absolute fields against movable targets are refused in PIC
  output, as are PC-relative references to preemptible symbols from shared
  libraries. No relaxation.
- **GOT/PLT.** `%a5` holds the GOT. mold's 18-byte PLT0 and 14-byte entries
  (GNU ld uses 20-byte ones, so `objdump` mislabels PLT entries).
- **TLS**: LE, IE, GD/LD; static executables keep GD with module 1. No
  descriptors.
- **Not supported**: IFUNC, absolute `.eh_frame` pointers in PIC output,
  `R_68K_GNU_VTINHERIT`/`VTENTRY`.
- Two different CPU variants in `e_flags` are refused.
- **Layout.** Non-PIE base 0x80000000; 8 KiB alignment.
- C++ is untested (no m68k `g++`).

## 32-bit PowerPC ELF (big-endian)

`powerpc-linux-gnu` secure-PLT ABI (`-m elf32ppclinux` or `elf32ppc`, or
inferred): static, dynamic, PIE and non-PIE executables, shared libraries and
`-r`, following mold's `arch-ppc32.cc`. `--secure-plt` is accepted;
`--bss-plt` is refused.

- **Relocations**: every `R_PPC_*` mold applies plus `ADDR24`, `ADDR14*`,
  `ADDR30`, `LOCAL24PC`, `PLTREL32`, inline-PLT forms (`-mlongcall`,
  `-fno-plt`) and TLS markers; `TPREL16*` not in shared libraries. `ADDR16`
  is range-checked as GNU ld checks it. Narrow absolute fields against
  movable targets are refused in PIC output, as are PC-relative references
  to preemptible symbols from shared libraries.
- **`.got2`** (`-fPIC`) and r30-relative inline PLT slots are handled as GNU
  ld does.
- **PLT/GOT.** mold's secure PLT (64-byte header, 36-byte self-locating
  entries); calls reach PLT entries directly. IFUNC stubs are 36 bytes with
  `R_PPC_IRELATIVE` in `.rela.dyn`. `_SDA_BASE_` is `.sdata` + 0x8000.
- **Range thunks** beyond ±32 MiB.
- **TLS**: No sequences are rewritten (as mold); static `tls_index` names
  module 1.
- `.gnu.attributes` merge as in GNU ld; conflicts are refused.
- **Layout.** Non-PIE base 0x10000000; 64 KiB alignment.
- **Not supported** (nor in mold): BSS PLT (`-mbss-plt`), small data
  (`R_PPC_SDAREL16`, `-msdata`), `SECTOFF*`, `GOT_DTPREL16*`, `R_PPC_EMB_*`.
  C++ and static PIE are untested.

## SPARC V9 ELF (sparc64, big-endian)

`sparc64-linux-gnu` (`-m elf64_sparc`, or inferred): static, dynamic, PIE and
non-PIE executables, shared libraries and `-r`, following mold's
`arch-sparc64.cc`.

- **Relocations**: every `R_SPARC_*` mold applies, including `OLO10`,
  `GOTDATA_*`, `SIZE32`/`SIZE64` and TLS. Narrow absolute fields against
  movable targets are refused in PIC output, as are PC-relative references
  to preemptible symbols from shared libraries. Differences from mold:
  `WDISP16` uses bits 21:20 and 13:0 (GNU ld and the ISA; mold is wrong),
  narrow absolute fields accept signed or unsigned values, and
  `GOTDATA_OP` loads relax only where `%hix`/`%lox` reach (mold truncates).
  Every GOTDATA_OP target therefore gets a GOT slot, as GNU ld allocates one.
  `SIZE32`/`SIZE64` give the definition's size, a shared library's included
  (GNU ld 2.42 writes the address).
- **PLT.** `.plt` is writable code; beyond 32764 entries mold's large form.
  Canonical PLT entries and COPY for non-PIE imports.
- **Dynamic relocations** leave places zero (glibc adds the contents to the
  addend): `--no-apply-dynamic-relocs` is the default and
  `--apply-dynamic-relocs` is refused.
- **IFUNC.** 16-byte canonical `.iplt` stubs.
- **TLS**: variant 2; executables relax GD and LD with mold's rewrites.
- **Layout.** Non-PIE base 0x100000; 8 KiB alignment (GNU ld uses 1 MiB:
  `-z max-page-size=0x100000`). Header flags take the strictest memory model;
  mixing UltraSPARC and HAL is refused. `-relax` means `--relax`.
- `STT_SPARC_REGISTER` entries keep their register number and get
  `DT_SPARC_REGISTER`.
- **Not done**: static PIE (no sparc64 `rcrt1.o`). Unaligned `R_SPARC_64` in
  PIC gets `R_SPARC_64` or `R_SPARC_RELATIVE` (mold), not `R_SPARC_UA64` (GNU
  ld).

## Big-endian forms of the little-endian targets

aarch64_be, armeb, big-endian RV64/RV32 and sh4eb support everything their
little-endian sections list (IFUNC excepted on SH-4). Emulations:
`aarch64linuxb`/`aarch64elfb`, `armelfb_linux_eabi`/`armelfb`,
`elf64briscv`/`elf32briscv` (plus `_lp64`/`_ilp32` spellings),
`shelf_linux`/`shelf`. `-EB` accepted, `-EL` refused.

- AArch64 and RISC-V instructions stay little-endian; only data relocations
  write big-endian. SH-4 code is big-endian.
- **BE8.** Big-endian ARM objects are BE32. Final links produce BE8, as mold
  does, and require `--be8`; BE32 images (`--be32` or neither) are refused.
  `-r` output stays BE32 without the flag.
- Dynamic outputs are linked and compared but not run (no big-endian glibc
  in the test environment); big-endian RISC-V has no qemu.

## WebAssembly

Bald links wasm32/wasm64 through `bald --wasm`, `bald -m wasm32`,
`bald -m wasm64`, or the standalone `bald-wasm` binary: static C/C++ and Rust
links, full LTO and ThinLTO, shared memory, per-thread TLS, relocatable
output, shared libraries and PIE main executables.
`scripts/package-wasm-toolchain.py` builds a relocatable installation
including the SDK's LTO runtime. Incremental links (the default unless `-O2`
or above, `--lto-O1` and above or `--strip-all` is given) and links with a named `BALD_CACHE` keep
a cache beside the output: unchanged relinks write nothing and same-size body edits are
patched in place. See [the WebAssembly backend
documentation](../crates/bald-wasm/README.md).

Bald follows wasm-ld 23; older releases are not a target. Notable behaviour:

- PIC output imports `env.__stack_pointer` only when code uses it.
- A shared library's default entry is `__wasm_call_ctors`.
- `__wasm_apply_data_relocs` exists only when it applies a relocation.
- `--cooperative-threading` (Clang 23's `wasm32-wasip3`) works, also in
  wasm64 (where wasm-ld 23's output is invalid).
- `-r --shared` and `-r --unresolved-symbols=import-dynamic` write
  relocatable output with `dylink.0`.
- The stack comes first in memory unless `--no-stack-first`.
- `--export` naming no definition is an error unless undefined symbols are
  allowed. `--export-all` exports what wasm-ld defines; a PIC `__tls_base` is
  set at startup where wasm-ld 23 miscomputes it (see the [parity
  notes](../crates/bald-wasm/PARITY.md)).
- Exports follow wasm-ld's order: memory, early linker symbols, inputs in
  first-seen order, then optional and writer-generated symbols.

### Compatibility option spellings

Bald accepts the GNU, gold, mold and LLVM option vocabulary in either ELF
personality, including mold's `-nopie`/`--nopie`, gold's `--no-threads` and
`--demangle[=STYLE]` (`none`, `auto`, `gnu-v3`, `java`, `gnat`, `dlang`,
`rust`). `--plugin-opt` values without LTO inputs are accepted unapplied, as
in mold. GNU numeric options use pre-C23 `strtoul` (GNU `0b` is not
promised); LLVM integer options accept `0b` and `0o` but not leading spaces
or `+`.

GNU PE links also accept `/EXPORT:` and `-EXPORT:` directives (LLVM grammar);
lowercase `-export` uses GNU's DEF grammar.

AArch64 ELF PAuth supports authenticated data, GOT and TLS descriptor
relocations, IFUNCs and signed relative-relocation compression. See
[AArch64 pointer authentication](aarch64-pauth.md).
