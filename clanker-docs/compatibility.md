# Format and option compatibility

Supported behavior and limitations per format and target. See
[usage](../README.md) for invocation.

Formats: ELF (x86-64 and the targets below), Mach-O (arm64, x86-64), PE/COFF
(x86-64, ARM64) and WebAssembly. Mach-O and PE/COFF cross-link natively on
Linux given target objects and SDK libraries.

## Shared CLI controls

- The universal model is format detection from inputs, with an explicit
  driver selectable by executable name or `--flavor`. Output switches such
  as `--dll`, `-dylib`, and `-bundle` apply to their own formats.
- In the native CLI, `--print-output-format` with ELF or PE/COFF inputs reports
  their output target. Without inputs it reports the configured default.
  GNU driver names use the configured target for this probe.
- `--threads=N`, `--threads N`, and `--no-threads` work across drivers.
  The last worker limit overrides `BALD_THREADS`. In GNU mode, bare
  `--threads` clears an earlier command-line limit.
- Use `--stats` for stderr, `--time-trace[=FILE]` for timing JSON, and
  `--dependency-file=FILE` for Make dependencies. An omitted or empty
  time-trace path uses `<output>.time-trace.json`. With a streamed image,
  choose named destinations for the reports.
- `--cache=0|PATH` controls the relink cache. ThinLTO object caching uses
  the [selected driver's option](../crates/bald-wasm/LTO.md#advanced-overrides).

## ELF

The sections below apply to every ELF target; each architecture's own section
adds what differs on it.

### GNU ld and LLD behaviour

ELF links follow LLD 23 unless GNU ld's behaviour is requested with
`--flavor ld.bfd` or by running Bald as `ld.bfd` (see the
[README](../README.md)). This document lists differences from the
reference linkers and known limitations.

### Core linking

- In GNU mode, where GNU ld's single archive pass would leave a symbol
  undefined, bald extracts lld's choice instead (`--warn-backrefs` reports
  these), so circular dependencies link without `--start-group`.
- `-b binary` symbols are `NOTYPE` in both ELF drivers (LLD 23 uses
  `OBJECT`).
- `.gnu.linkonce.*` deduplicates by name and against a single-member COMDAT
  group signed with its key (lld does this only for `get_pc_thunk`; bald does
  it for all).
- Split-stack prologues are never rewritten: GNU mode links such objects as
  they are (supply the runtime) and LLD-mode final links reject them.
- IFUNC/IRELATIVE: an x86-64 PIC image's word naming its own IFUNC with a
  non-zero addend is the `.iplt` stub plus addend, as in lld (GNU ld refuses
  it).
- A PIE or shared library refuses an absolute `.eh_frame` pointer to anything
  that moves, and a shared library a PC-relative one to a preemptible symbol
  ("recompile with -fPIC"), even under `-z notext`; GNU ld writes text
  relocations instead.
- An executable's function pointer in writable data to an import stays a
  symbolic dynamic relocation on every target (except GNU mode's RISC-V
  position-dependent executable pointing at a library IFUNC, which takes a
  canonical PLT entry as GNU ld does); canonical PLT entries are only for
  address-taking code.
- Both ELF drivers refuse an implicit canonical PLT address for a protected
  function and a copy relocation against a protected variable, on every
  target, even where GNU ld only warns. LLD mode keeps
  `--ignore-function-address-equality` and `--ignore-data-address-equality`.
- An executable's non-call PC-relative reference to a shared library's
  function (`lea f(%rip)`) gives it a canonical PLT entry, as lld does (GNU ld
  refuses it in a PIE). A direct reference to an `STT_NOTYPE` library symbol is
  refused as by lld (m68k and SH-4 keep GNU ld's behaviour).
- `--emit-relocs` is refused with `-s`/`--strip-all` (outside `-r`), as by lld.
- Under `-z start-stop-gc` marker references retain nothing (bald omits GNU
  ld's repeated-reference retention), but an explicit `-u` of a marker does.

### Relocations and TLS (x86-64)

- GOTPCREL relaxation also rewrites a plain `R_X86_64_GOTPCREL` `mov` to `lea`,
  and an indirect `call` through it to a direct one, in executable sections of
  both ELF drivers, as GNU ld and Wild do (LLD relaxes only GOTPCRELX). No GOT
  slot or dynamic relocation is left for such a reference. rustc emits the plain
  form for calls into other crates: Zed's debug build keeps 1.44M fewer GOT
  slots and relative relocations than LLD's.
- Large code model: GNU ld's GOTPCREL64 and GOTPLT64 are accepted in both
  ELF drivers (LLD 23 and mold refuse them).
- GOT32 and SIZE32/SIZE64: SIZE32 is range-checked as signed, as in lld (GNU
  ld: unsigned), and a size the loader binds becomes a dynamic SIZE32/SIZE64
  record, as in lld (GNU ld copies the value).
- GNU mode links a few references GNU ld 2.44 refuses, writing LLD's value:
  references to a global absolute symbol from a PIE, a position-dependent
  executable's 32-bit absolute word naming a shared library's symbol, and
  under `-z nodynamic-undefined-weak` a read-only PC-relative reference to an
  undefined weak symbol from PIC output.
- Local-exec TLS against a shared library's thread-local is refused on every
  target, as by lld; run as ld.lld, `--noinhibit-exec` only warns.
- IE in a library uses TPOFF64 with DF_STATIC_TLS in both ELF drivers, as
  lld does (GNU ld 2.44 sets no DF_STATIC_TLS on AArch64).
- APX (`R_X86_64_CODE_4_*`, `CODE_5_*`, `CODE_6_*`): REX2 `mov` forms relax
  like legacy ones; EVEX forms keep their GOT slots, and an EVEX TLS
  descriptor in an executable is refused, as in mold.
- A TLS reference resolved to a non-TLS definition, or the reverse, fails the
  link on every target, as in GNU ld ("TLS reference in a.o mismatches
  non-TLS definition"); lld accepts it. Merging TLS and non-TLS input sections
  into one output section is also refused.
- Text relocations: under `-z notext` a read-only pointer word naming an
  import, including a library's protected symbol, stays a symbolic text
  relocation as in lld (LLD mode everywhere; GNU mode in PIC output off
  x86-64). GNU ld copies the object or gives the function a canonical PLT
  entry.

### Dynamic linking and symbols

- Deliberate difference: `ld -pie` with no `-dynamic-linker` and no shared
  libraries gets no PT_INTERP, giving a static-PIE-shaped image the kernel
  loads directly. GNU ld 2.44 names `/lib/ld64.so.1`, which does not exist on
  Linux. With shared-library inputs bald names the target's glibc loader.
- `-Bsymbolic-functions` and `-Bsymbolic-non-weak-functions` bind only
  STT_FUNC, as in lld: an IFUNC stays interposable (GNU ld binds it).
- Under a dynamic list a library binds unlisted exports directly, including
  IFUNCs and thread-locals (GNU ld leaves those interposable), as lld does.
- `.symtab` writes hidden, internal and version-script-localized definitions
  as `STB_LOCAL` (keeping visibility, as lld does), and lists undefined
  globals without a version suffix, as lld and mold do.
  `--retain-symbols-file` keeps only the imports it names.
- An executable's writable pointer to a library object is a symbolic dynamic
  relocation, not a copy; code reaching an object directly still copies it.
- Under `--gc-sections` a `--defsym` alias of a `__start_`/`__stop_` symbol
  keeps its sections (GNU ld and lld refuse the link).
- Under `--gc-sections` a name only collected code referenced is no import,
  and an `--as-needed` library nothing live uses is not needed (lld; GNU ld
  keeps the library).
- Undefined weak references stay in `.dynsym` and writable words naming them
  are symbolic relocations, except in i386, x86-64, RISC-V and LoongArch
  position-dependent executables (and GNU-mode x86 PIEs for data-only
  references), where they are 0. `-z nodynamic-undefined-weak` resolves them
  to zero; `-z dynamic-undefined-weak` requests loader binding. In LLD mode, a
  PIE with no DSO inputs resolves them to zero, as LLD 23 does.
- IBT outputs get landing pads in the PLT with mold's layout.
- `-z retpolineplt` (x86-64, i386) writes lld's retpoline PLT and retpoline
  IFUNC stubs; it outranks the IBT PLT, and `-z force-ibt`, `-z ibt` and
  `-z mark-plt` are refused with it.
- `-z pack-relative-relocs` sizes `.relr.dyn` as lld does (it never shrinks
  during layout; spare words are padding).
- LLD 23's `-z memtag-*` options work in LLD mode (LLD 23 itself crashes
  writing a dynamic executable's tags); GNU mode ignores them.

### Debug information

- `.ctf` merging reads CTFv1/v2 and GNU CTFv3 in either byte order and emits
  uncompressed GNU CTFv3. Upgraded-v1 wire version 2, nested parents and
  incompatible data models are refused. Default limits: 256 MiB expanded
  metadata, 1,000,000 types, 8,000,000 references, 128 MiB strings, 65,536
  dictionaries (counts are before deduplication).
- `--strip-debug-non-line` is refused.
- `--debug-names` merges compiler-provided DWARF 5 `.debug_names` (it does not
  generate one from plain DWARF). DWARF64, type-unit indexes and `-r` are
  refused.

### Identical code folding and ordering

- `.symtab` omits symbols in sections ICF folded, as mold does
  (`--emit-relocs` keeps them).
- `--shuffle-sections` seed 0 is fixed, not random, and the permutation is
  bald's own.

### Linker scripts

- A `MEMORY` region declared twice is a warning (lld refuses). Region
  expressions depending on script symbols are unsupported in `TYPE`.
- A script splitting RELRO into several runs gets one PT_GNU_RELRO (lld 23
  writes one per run); only the first run is protected unless only read-only
  data separates them.
- Under a `-z now` script's `.got` the GOT's own slots precede `.got.plt` (ld
  puts `.got.plt` first).
- Without a script, strings are not tail-merged, in both modes.
- `OUTPUT_FORMAT` class conversions (including x32) and `OUTPUT_FORMAT` for
  another machine are not supported. `TARGET(binary)` applies only to the
  script's later `INPUT`/`GROUP` entries (GNU ld also applies it to the
  command line).

### Layout control

- `--filler=HEX` fills file gaps (mold 2.42 accepts it but zeroes them).
- x86-64 medium/large-model data stays out of the small-model window in both
  ELF drivers, as in lld, so a GNU-mode non-PIE whose `.lrodata` passes
  2 GiB pushes text out of 32-bit range (GNU ld puts `.lrodata` after
  `.bss`).
- `--oformat binary|ihex|srec` images are laid out as GNU ld does; with unwind
  tables they differ only by the 4-byte `.eh_frame` terminator.
  These formats require ELF inputs. In Bald's native CLI, `--oformat` and
  ELF `-m` emulations are errors on Mach-O or PE/COFF links.
- With `--section-start` or `-T<section>`, two LOADs sharing a page are
  refused (GNU ld merges them into one RWX segment).

### mold output options

- `--zero-to-bss` stores all-zero writable data as NOBITS (not TLS,
  `.data.rel.ro`, mergeable or C-identifier sections, unlike mold).
- `--no-apply-dynamic-relocs` leaves zero at RELA dynamic-relocation places;
  refused on REL targets (i386, 32-bit ARM) and SH-4. `--apply-dynamic-relocs`
  is the default except on riscv64 and sparc64, and refused on sparc64.

### Diagnostics

- Executable stacks and RWX LOAD segments warn by default (`--no-warn-*`,
  `--error-*`). On sparc64, whose PLT is RWX, only `--error-rwx-segments`
  reports.
- Maps open with GNU ld's "Archive member included to satisfy reference"
  section, which tools parse.

### Command-line compatibility

- Every option in GNU ld's, gold's and lld's `--help` is implemented,
  accepted as a no-op, or refused by name with a reason (MRI scripts,
  `--split-by-reloc`, options for architectures bald does not target).
- `bald`, `bald-elf` and `ld.lld` report Bald's version and LLD compatibility
  for build-tool probes. The `ld` and `ld.bfd` names retain the GNU ld probe
  banner. The Mach-O, MSVC and WebAssembly LLD drivers report LLD compatibility
  without the GNU linker marker. `-v` and `-V` continue linking.
- One-dash spellings ld.lld and ld read differently
  (`-export-dynamic-symbol=x`, `-undefined-version`, `-library=b`, ...) are
  refused.
- GNU treats `-shared`, `-pie`, and `-no-pie` as ordered mode selectors.
  The LLVM driver rejects a shared link with PIE enabled and allows
  `-no-pie` with a shared link.
- Glob patterns match bytes in the C locale (GNU ld uses `LC_CTYPE`).
- The automatic ELF driver accepts GNU, gold, mold and LLVM options,
  including gold's `--demangle[=STYLE]` (`none`, `auto`, `gnu-v3`, `java`,
  `gnat`, `dlang`, `rust`). `--plugin-opt` values without
  LTO inputs are accepted unapplied, as in mold. GNU numeric options use
  pre-C23 `strtoul` (GNU `0b` is not promised); LLVM integer options accept
  `0b` and `0o` but not leading spaces or `+`.
- mold spellings `-nopie`/`--nopie`, `--no-build-id`, `--dc`, `--dp` work.
  `--warn-once`, `--warn-constructors`, `-nodefaultlibs`, `-z nocombreloc`,
  `--warn-ifunc-textrel`, `--no-mmap-output-file`,
  `--accept-unknown-input-arch`, `--disable-multiple-abs-defs`,
  `--warn-multiple-gp`, `--warn-alternate-em` are no-ops;
  `--warn-section-align` and `--traditional-format` warn that they are
  ignored. `-Ur` binds `__start_`/`__stop_` to the object's own sections.
- mold's `-run`/`--run` is refused; select bald through the compiler (see
  the [README](../README.md#using-bald-from-a-compiler)).

### Incremental layout

The layout used for patch relinks and the cache used for replaying unchanged
output are separate controls. Use `--cache=0` when you need a link to run
without reusing saved state. With caching enabled, an unchanged ELF, Mach-O,
or Wasm link can reuse the previous output even with `--no-incremental`.

An output `out` keeps its cache in `out.bald-cache.d/` beside it, unless
`--cache=PATH` or `BALD_CACHE` names another file. For Cargo outputs in
`build/<package>/<unit-hash>/out/`, the cache directory lives one level above
`out/` so it survives Cargo recreating that directory.

On Linux, a forked ELF link driven by rustc can protect the output with a
read lease before releasing Cargo. Cargo can hard-link the executable while
Bald copies it in the background. If a writer requests access, Bald releases
the lease and discards the unverified copy. Where a lease is unavailable,
Bald can take a filesystem snapshot before release. Alternatively, a
20-byte content-hash build ID lets Bald verify a background copy. With a
Clang driver, `-C link-arg=-Wl,--build-id=sha1` requests that ID.
See [measuring Cargo relinks](cargo-relink-benchmark.md) for a comparison
on a particular filesystem or project.

A link that is incremental
only by default (no `--incremental`, `BALD_INCREMENTAL` or named cache) and
reads at most 256 MiB prepares no cache on its output's first link: a build
from scratch links most outputs once, and preparing a cache costs CPU. The
output's next link prepares it, so the first relink after a clean build links
in full and later ones patch. Nor does such a link prepare one when the
output's last link left it moved or changed (a build that links to a temporary
name and renames it, or strips it in place), as nothing could patch it;
rustc's links, whose output is restored from a copy kept beside the cache,
still do. Pass `--incremental` to prepare a cache at every link. Links share
the digests of the inputs they read through `$XDG_CACHE_HOME/bald/digests` (or
`~/.cache/bald/digests`), which may be deleted at any time.

Unlike GNU ld and lld, a link leaves room in its output for relinks to
patch, unless given `--no-incremental` or any of `-O1` and above, an LTO
level of 1 and above, `-s`, ICF, `-r`, `-T` or a section address, or run by
a GCC driver given `-O1` and above. With none of these, it does so only if
its objects have debug information. So a clang release build with debug
information is incremental: pass `--no-incremental`, or set
`BALD_INCREMENTAL=0` where the command line is out of reach
(`BALD_INCREMENTAL=1` is `--incremental`). An incremental LTO
link keeps a ThinLTO or GCC LTO cache beside its output.

Gold's `--incremental-full` and other `--incremental-*` modes are rejected;
they do not map to Bald's relink cache. Use `--incremental` to enable Bald's
incremental linking.

### LTO

`-flto` inputs are linked through the compiler's linker plugin
(`ld-plugin.h`: GCC's `liblto_plugin`, LLVM's `LLVMgold`). In GNU mode
several `-plugin` entries may be given, each `--plugin-opt` belonging to the
preceding one, and GCC and LLVM IR may coexist. In LLD mode the driver's
`-plugin` and collect2's `lto-wrapper`, `-fresolution=` and `-pass-through=`
options are ignored.

LLVM reads bitcode only from its own release or older, so bald checks the
found plugin's LLVM against the newest bitcode in the link and, if it is
older, takes LLVMgold.so from the nearest installed LLVM at least as new
(`clang`/`clang-<major>` on `PATH`, `/usr/lib/llvm-<major>`,
`/usr/lib64/llvm<major>`, Homebrew `llvm`/`llvm@<major>`). With none, the link
fails naming the release to install (Debian/Ubuntu:
`llvm-<major>-linker-tools`).

Set `BALD_LLVM_PLUGIN` to the absolute UTF-8 path of `LLVMgold.so` to replace
that search. A missing or unloadable plugin stops the link. If its ELF
dependencies name a libLLVM release, Bald checks that release against the
link's minimum. Otherwise it lets the plugin read the bitcode.
In GNU mode an explicit `-plugin` takes precedence. Use `--verbose` to see
which plugin Bald selected.

- The plugin's objects take the place of the first claimed IR file, as in GNU
  ld (lld appends them), so `.init_array` follows GNU ld's order. References
  code generation adds (`memset`) are resolved after every input and bind to a
  shared library defining the name rather than extracting an earlier archive
  member.
- GNU mode keeps a shared library needed by strong IR references even if
  optimization removes them; LLD mode decides from the generated objects.
- ld.lld's LTO options become LLVMgold options. `--lto-CGO`,
  `--lto-newpm-passes`, `--lto-aa-pipeline`, the vtable checks,
  `--thinlto-single-module` and `--load-pass-plugin` have no plugin
  counterpart and are refused. `--lto=full|thin` needs an LLVM 20+ gold
  plugin. `--lto-partitions` is capped at 1024.

### 32-bit x86

- TLS: `R_386_TLS_LE`/`LE_32` are refused in a shared library, as by lld, and
  an executable's local-exec reference to a shared library's thread-local is
  refused in both modes (LLD 23 accepts it). `R_386_TLS_LDO_32` against
  another module's thread-local is refused.
- `R_386_SIZE32` works as on x86-64 (lld has no i386 SIZE32).
- `R_386_GOT32`/`GOT32X` without a base register is refused in PIC output, as
  by GNU ld (LLD 23 links it).
- An `R_386_32` word naming an import is a symbolic dynamic relocation in PIC
  output and in an executable's writable data (an i386 PIC PLT entry needs
  %ebx, so its address is useless elsewhere); only an executable's read-only
  reference gets a canonical PLT entry or copy. GNU mode's `-z nocopyreloc`
  uses symbolic records instead.
- A PIC image's pointer to its own IFUNC is `R_386_IRELATIVE` (with an addend,
  the stub's address, as lld); `R_386_GOTOFF` or PC-relative references to it
  are refused in both modes (lld uses the `.iplt` stub).
- Non-PIC code's `R_386_PC32` to a shared library's function in a PIE is a
  dynamic `R_386_PC32` text relocation (needs `-z notext`); `PC16`/`PC8`/
  `GOTOFF` there are refused ("recompile with -fPIE").
- PIC output refuses `R_386_16`/`R_386_8` against anything that moves.
  `R_386_32` in read-only sections of PIC output needs `-z notext`.

## Mach-O

- `-segprot` applies to any segment except `__LINKEDIT`.
- Absolute exports carry the raw `N_ABS` value in the export trie, as Apple's
  ld does (LLD subtracts the image base, changing what dyld resolves).
- `-r` objects follow ld64 -r (sorted `LC_DYSYMTAB`, weak_def_can_be_hidden
  preserved, losing weak copies dropped, `-x` renames locals).
- `-ld_classic` and `-ld_new` are ignored.
- `-no_weak_imports` and `-no_inits` refuse with ld64's messages.
  `-image_base`/`-seg1addr` moves a dylib or bundle with classic fixups (a
  warning for PIE or chained fixups; refused for `-no_pie`/`-static`
  executables). `-lazy-l`, `-lazy_library` and `-lazy_framework` link as
  plain dependencies with a warning. `-random_uuid`, `-bitcode_bundle`,
  `-keep_dwarf_unwind`, `-no_keep_dwarf_unwind`, `-warn_compact_unwind`,
  `-no_eh_labels`, `-merge_zero_fill_sections`, `-dirty_data_list`,
  `-order_file_statistics`, `-exported_symbols_order`,
  `-allow_dead_duplicates` and `-sectobjectsymbols` are ignored with a
  warning, as ld64.lld does. `-weak_reference_mismatches` takes only
  `non-weak`.
- Exported and unexported symbol lists cannot be combined.
- `-upward_library`, `-upward-l`, `-upward_framework` write
  LC_LOAD_UPWARD_DYLIB in dylibs (ld64.lld ignores them).
- Deduplication of identical functions runs only at `-O1` and above or with
  `-deduplicate`, not by default as in ld64.
- Not done: an executable's own references to a symbol a dylib exports weak
  are not weak-bound (ld64 weak-binds them).
- Under `-flat_namespace` a stub's slot is bound at load time rather than
  lazily.
- arm64 branches in images of 128 MiB or more go through thunks (with no
  symbols, unlike ld64).
- LTO: see [LLVM LTO (Mach-O and PE)](#llvm-lto-mach-o-and-pe).

## PE/COFF

### Linking

- The COFF driver defaults to incremental layout with `/DEBUG` unless
  explicit `/OPT:REF` or `/OPT:ICF` disables the default. `/INCREMENTAL[:NO]`
  and Bald's `--incremental` and `--no-incremental` set the same layout
  control. The last explicit setting wins. Explicit `/OPT:REF` disables
  incremental layout and warns if the command also requests it.

- **Imports.** Without `/OPT:REF` lld-link also makes jump thunks for
  `dllimport`-only imports; bald deliberately does not (nothing can reach
  them), so `.text` addresses differ from lld-link's.
- **MinGW (GNU-style) links:**
  - A DLL exports every global symbol when the code exports none
    (`--exclude-all-symbols` turns it off); the built-in exclusions are lld's
    MinGW lists, which differ from GNU ld's in a few names.
    `--no-default-excludes` drops them. A `--version-script` local keeps a
    symbol out of the automatic exports.
  - A `.def` file's `VERSION` is ignored.
  - `-r`/`-i`/`-Ur` are refused.
- Relocation ranges: AMD64 and ARM64 ADDR32 and ADDR32NB fields, and AMD64
  REL32 displacements, are range-checked in every PE driver (LLD silently
  drops high bits). A REL32 call to an unresolved weak function at zero is
  allowed (GCC's `if (f) f();`). i386 REL32 wraps modulo 2^32.
- PE emulations `thumb2pe`, `arm64ecpe` and `arm64xpe` are refused.
- Timestamps default to zero in every PE driver.
- `--use-nul-prefixed-import-tables` is ignored. The non-default
  `--[no-]leading-underscore` is refused.
- ld.lld's MinGW driver options work in GNU-style links: `--guard-cf`,
  `--[no-]guard-longjmp`, `--delayload=DLL`, `--dependent-load-flag=`,
  `--functionpadmin[=N]`, `--Xlink=OPTION`.
- **Direct linking to a DLL:** ordinal-only exports cannot be imported.
- **Auto-import.** `--enable-runtime-pseudo-reloc-v1` is refused. ARM64 split
  instruction relocations cannot be auto-imported (use
  `__declspec(dllimport)` or `.refptr`).
- **Librarian mode.** `lld-link /lib` is refused; use `llvm-lib`.
- **COMDAT** size mismatches are an error in every PE driver (GNU ld only
  warns).
- `/OPT:LBR`/`NOLBR` and `/OPT:[NO]LLDTAILMERGE` do nothing.
- **Archives** are extracted lazily in every PE driver, as in lld-link: the
  first archive provider wins regardless of position (`rt.o -lf1 o2.o -lf2`
  takes `foo` from `f1`; GNU MinGW ld takes it from `f2`), an intentional
  exception.
- `.drectve` takes lld-link's image settings (`/SUBSYSTEM`, `/STACK`,
  `/ENTRY`, `/RELEASE`); `/HEAP`, `/GUARD` and `/OPT` there are refused.
  GNU-style links ignore these.
- `/MERGE:source=destination` also handles import, export, exception, TLS and
  constructor sections; merges involving `.rsrc` or `.reloc` are rejected.
- Images match lld-link in instruction graphs and directories but are not
  byte-identical, because section layout differs.

### DLLs and exports

- An explicit export of a symbol in a non-code section is `DATA` in the
  import library even without the keyword, on purpose: lld-link and GNU ld
  import it as code, so a client without `dllimport` silently reads a jump
  thunk's bytes. A PE32+ absolute export target that does not fit a 32-bit
  RVA is an error (GNU ld and LLD truncate).
- Under lld-link, import member names and name types follow lld-link 23,
  except that bald does not copy lld-link 23's members that import a name the
  DLL's export table does not list (i386 renames of decorated symbols such as
  `baz=_std@4`, and decorated names for undecorated targets): lld-link's bind
  to nothing and the program fails to load, bald's import the listed name.
- `EXPORTAS` works as in lld-link 23; GNU-style links accept it but GNU ld
  2.42 cannot read the resulting IMPORT_NAME_EXPORTAS members.
- A `.def` file's `foo == bar`: under lld-link it renames only the import
  library's name, as lld-link 23 does; GNU-style links follow GNU ld (the
  table lists `bar`), but sort the name table as the loader requires.

### Options

- POSIX response-file quoting keeps an escaped LF (GNU ld removes it).
- GNU PE links also accept `/EXPORT:` and `-EXPORT:` directives (LLVM
  grammar); lowercase `-export` uses GNU's DEF grammar.
- GNU `--defsym` takes only `name=value` (32-bit) and `name=other`; other
  expressions are refused.
- `/LLDMAP` (and GNU `-Map`) writes lld's map; `/MAP` writes link.exe's
  format (`/MAPINFO:EXPORTS`). Addresses are bald's: it keeps `.idata`,
  `.edata` and `.bss` in sections of their own.
- lld-link-style links take one resource object only.
- Accepted and ignored, as by lld-link: `/DELAY:UNLOAD`, `/DELAY:NOBIND`,
  `/VERBOSE`, `/ERRORREPORT:`, `/TLBID:`, `/TLBOUT:`, `/IDLOUT:`,
  `/IGNOREIDL`, `/LTCG[:...]`, `/LTCGOUT:`, `/ILK:`, `/MAXILKSIZE:`,
  `/ASSEMBLYDEBUG[:...]`, `/THROWINGNEW`, `/EDITANDCONTINUE`, `/FASTFAIL`,
  `/KERNEL`, `/PDBCOMPRESS`, `/EMITPOGOPHASEINFO`, `/NOCOFFGRPINFO`,
  `/NOEXP`, `/NOVCFEATURE`, `/GUARDSYM:`.

### DWARF and the COFF symbol table

GNU-style COFF symbol tables omit the section and file symbols GNU ld lists.

GNU-style PE scripts do not support `MEMORY`/`PHDRS`, separate load addresses
or ICF.

### PDB

A missing type-server PDB gives LNK4099 and drops that object's debug info.
Application-level debugger parity is not yet validated (see [Windows
validation](../scripts/windows-perf.md)).

### ARM64

On ARM64 an ADRP or ADR to an absolute address out of reach (an undefined
weak at zero) becomes a MOVZ of the address where lld-link truncates; an
address that is negative or above 0xffff is refused. ARM64 output has not
been run on a native Windows loader.

## LLVM LTO (Mach-O and PE)

- MSVC `/GL` objects are not LLVM bitcode and are not supported.
- GCC `-flto` MinGW objects need GCC's plugin, which bald drives only for
  ELF; PE links report slim ones as unsupported IR. Fat objects link from
  machine code, or with lld-link's `/fat-lto-objects` from their bitcode.
- Newer bitcode takes libLTO from the nearest installed LLVM at least as new,
  as for ELF (see [LTO](#lto)). A GNU-style bitcode-only PE link needs
  `-m i386pep` (or `i386pe`, `arm64pe`).
- Mach-O refuses `--lto-emit-asm`, `--lto-obj-path`, `--thinlto-cache-dir`,
  `--lto-whole-program-visibility` and the PGO and remarks options.
- Mach-O `--lto-emit-llvm` and lld-link's `/lldemit:llvm|asm|obj` write the
  last task's bitcode only.

## AArch64 ELF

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
- **Branch protection.** `GNU_PROPERTY_AARCH64_FEATURE_1_AND` is also merged
  from `.ARM.attributes`' `aeabi_feature_and_bits`, as mold does.
- **PAuth.** LLD 23 rejects mixed signed and unsigned references to one
  symbol (bald keeps separate slots), lacks relocation 598 and authenticated
  IFUNCs, uses a base-relative record for fixed absolute targets, signs
  unsigned weak addends, truncates identities above 32 bits, and compares
  notes and attributes unnormalized.

## RISC-V ELF

**riscv64**:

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
- **Relaxation** is planned once on the unrelaxed layout, as in mold, so
  targets brought into range only by other relaxations stay unrelaxed and
  `.text` can be slightly longer than ld.lld's fixed point. Script-pinned,
  absolute and linker-defined targets are not relaxed.
- TLS descriptors relax to IE or LE in executables (GNU ld 2.44 keeps them).
- RELA dynamic relocation places are left zero, as GNU ld and mold do;
  `--apply-dynamic-relocs` writes link-time values.
- Static images carry module ID 1 in a GD `tls_index` instead of `DTPMOD`.

**riscv32** (`-m elf32lriscv`, `elf32lriscv_ilp32f`, `elf32lriscv_ilp32`)
supports everything riscv64 does, with mold's RV32 differences:

- `R_RISCV_32` is the pointer relocation; `R_RISCV_64` in allocated sections
  is refused.
- Not done on either: GNU ld's relaxation to `c.jal`, `c.j` and `c.lui`, which
  only affects size.

## 32-bit ARM ELF

EABI5 little-endian only (`-m armelf_linux_eabi` or `armelf`).

- `--be8` and `--be32` are refused here (see [Big-endian
  forms](#big-endian-forms-of-the-little-endian-targets)).
- **Relocations** (mold's set plus `THM_ALU_ABS_G0_NC`–`G3_NC` and
  `ABS16`/`ABS8`); others are refused by name. Refused in PIC output:
  absolute MOVW/MOVT, address bytes and narrow data words against movable
  symbols, and `TLS_LE32` in shared libraries. `TLS_LDO32` against another
  module's thread-local is refused. `R_ARM_TLS_DESCSEQ`-style relaxation hints
  and pre-EABI relocations are refused.
- **Static base / RWPI.** The origin for `SBREL32`, MOVW/MOVT BREL and SB
  groups is the word-aligned start of the symbol's load segment.
- A conditional Thumb B.W to an import uses the PLT entry's Thumb stub and
  must be within ±1 MiB.
- **TLS**: an executable's GD/LD `tls_index` for its own TLS gets a dynamic
  `R_ARM_TLS_DTPMOD32` where GNU ld and lld write module 1 (the loader writes
  the same 1).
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

## LoongArch ELF

**loongarch64** (LP64D/LP64F/LP64S, `-m elf64loongarch`):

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
- **TLS**: LD code is GD code. Descriptors always relax in executables, even
  with `--no-relax`. LE in a shared object is refused.
- **Relaxation** (mold's), planned once as on RISC-V. `R_LARCH_ALIGN`
  padding is always trimmed; `--no-relax` disables the rest. With
  `--emit-relocs` only padding is trimmed.
- **Layout**: non-PIE base 0x120000000; 64 KiB max page size (mold's; GNU ld
  uses 16 KiB).
- No range-extension thunks (as in mold): compilers emit CALL36.

**loongarch32** (`-m elf32loongarch`, text at 0x10000) shares the above at
word width, as in mold; `R_LARCH_64` in allocated sections is refused and
`pcalau12i` pairs are not relaxed.

## SuperH SH-4 ELF

`sh4-linux-gnu` (`-m shlelf_linux` or `shlelf`), following mold's
`arch-sh4.cc`.

- Relocations are RELA in form only: addends live in the word and `r_addend`
  is zero, so `--no-apply-dynamic-relocs` is refused.
- **Relocations**: `R_SH_DIR32`, `REL32`, `PLT32`, `GOT32`, `GOTOFF`,
  `GOTPC`, `TLS_GD_32`, `TLS_LD_32`, `TLS_LDO_32`, `TLS_IE_32`, `TLS_LE_32`,
  `NONE`. Others (`R_SH_IND12W`, `R_SH_GOTPLT32`) are refused, as is
  `TLS_LE_32` in shared libraries. Nothing is relaxed.
- **Import addresses.** Non-PIE executables use canonical PLT entries and
  copies. In a PIE, import addresses are symbolic text relocations, which
  the toolchain's own `Scrt1.o` needs, so SH-4 defaults to `-z notext` in
  both ELF drivers; an explicit `-z text` refuses them.
- **TLS**: No descriptors; executables keep GD/LD sequences (GNU ld relaxes
  them).
- **Not supported**: IFUNC, FDPIC objects, absolute `.eh_frame` pointers in
  PIC output.
- C++ is untested (no SH `g++` available).

## ppc64le ELF

ELFv2 (`-m elf64lppc`). A little-endian ELFv1 object is refused.

- **PLT.** Imports get no canonical PLT entry: address references take
  symbolic `R_PPC64_ADDR64` (a text relocation under `-z notext`) where GNU ld
  copies or makes a canonical PLT entry. Data a non-PIC access names directly
  is copy-relocated (GNU ld leaves a dynamic REL64).
- **TLS**: executables relax GD, LD and IE only where `R_PPC64_TLSGD`/`TLSLD`/
  `TLS` markers say so; sections whose calls lack markers are left as
  compiled.
- **IFUNC** addresses are position-independent stubs (GNU ld uses IRELATIVE
  per pointer).
- **Range thunks** for `bl` beyond ±32 MiB. Thunks beyond 32-bit TOC reach
  build the 64-bit offset inline (GNU ld and lld use `.branch_lt`); a `pla`
  beyond ±8 GiB is refused.
- **Relocations** outside the ELFv2 set are refused by name. LE forms in
  shared libraries are refused as by lld, and TP- and DTP-relative forms
  against a shared library's variable are refused (GNU ld writes dynamic
  TPREL16 text relocations for both), as are absolute forms against a shared
  library's function. Fields are range-checked as lld checks them; `_HIGH*`
  forms are unchecked. LLD mode refuses a `DTPREL64` word naming another
  module's thread-local (LLD 23 writes a stand-in value).
- **Options.** GNU ld's tuning options (`--[no-]tls-get-addr-optimize`,
  `--[no-]toc-optimize`, `--[no-]plt-align`, `--no-multi-toc`,
  `--emit-stub-syms`, ...) are accepted and do nothing; `--plt-static-chain`,
  `--plt-thread-safe`, `--tls-get-addr-regsave` and
  `--no-save-restore-funcs` are refused.
- **Not done:** GNU ld's `.toc` optimizations, lld's `pld`→`pla` relaxation,
  the `__tls_get_addr_opt` fast path, and multiple TOCs beyond the 64 KiB
  small-model reach.

## ppc64 ELF (big-endian, ELFv2)

Big-endian ELFCLASS64 with e_flags ABI 2, used by musl. ELFv1 `.opd` objects
and explicit ABI mismatches are rejected; `-m elf64ppc` accepts both
big-endian ABIs. Everything follows the ppc64le rules, including their
limitations.

## ppc64 ELF (big-endian, ELFv1)

Big-endian ELFCLASS64 with e_flags ABI 1 or 0 (`-m elf64ppc`). Select GNU
compatibility with `--flavor ld.bfd` or an `ld.bfd` alias. Shares
ppc64le's relocation, TLS and thunk rules, plus ELFv1 specifics following
mold's `arch-ppc64v1.cc` and GNU ld.

- **Function descriptors.** `DT_PPC64_OPD`/`DT_PPC64_OPDSZ` are not
  written.
- **IFUNC.** Addresses are `.igot` descriptor slots filled via
  `R_PPC64_JMP_IREL`. An IFUNC a library exports and calls is bound locally
  (GNU ld leaves it preemptible).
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

`-m elf64_s390`, following mold's `arch-s390x.cc`.

- **Relocations**: every `R_390_*` mold applies, with `GOTPLT*` (as GOT),
  `TLS_IE32/64` (LLD mode also allows PIC) and `TLS_LE32/64` (executables).
  Narrow absolute fields against movable targets are refused in PIC output,
  as are PC-relative references to preemptible symbols from shared
  libraries. Bald range-checks narrow absolute values at link time.
  `lgrl` via GOTENT of a local symbol becomes `larl`.
  `R_390_GOTPLTENT` (which mold lacks) loads the address slot (GNU ld uses
  the `.got.plt` slot). In a fixed-position executable `larl f` or
  `larl f@PLT` publishes a canonical PLT entry, as GNU ld does. An explicit
  `larl f@PLT` for a protected import uses an ordinary PLT entry.
- **Undefined weak addresses.** GNU-mode LARL rewrites keep the addend (LAY,
  LGFI or LLILF); GNU ld writes zero regardless of addend.
- **PLT/GOT.** mold's 48-byte PLT0 and 16-byte entries. `.got` has three
  reserved words with `_DYNAMIC` first; a PIE's `.got[0]` gets a RELATIVE
  record as in GNU ld (lld leaves it link-time).
- **TLS**: variant 2. Executables relax GD and LD as lld does; shared
  libraries keep them.

## m68k ELF (big-endian, 32-bit)

`m68k-linux-gnu` (`-m m68kelf`), following mold's `arch-m68k.cc`.

- **Relocations**: `R_68K_32/16/8`, `PC32/16/8`, `GOT32/16/8` (as GNU ld:
  against `_GLOBAL_OFFSET_TABLE_` the GOT address, else the slot),
  `GOT32O/16O/8O`, `PLT32/16/8`, `PLT32O/16O/8O` (mold refuses these), TLS
  (`TLS_LE*` not in shared libraries). Narrow fields are range-checked as GNU
  ld does. Narrow absolute fields against movable targets are refused in PIC
  output, as are PC-relative references to preemptible symbols from shared
  libraries. No relaxation.
- **GOT/PLT.** `%a5` holds the GOT. mold's 18-byte PLT0 and 14-byte entries
  (GNU ld uses 20-byte ones, so `objdump` mislabels PLT entries).
- **TLS**: no descriptors. Executables keep GD/LD sequences (GNU ld relaxes
  them); static executables keep GD with module 1.
- **Not supported**: IFUNC, absolute `.eh_frame` pointers in PIC output,
  `R_68K_GNU_VTINHERIT`/`VTENTRY`.
- Two different CPU variants in `e_flags` are refused.
- C++ is untested (no m68k `g++`).

## 32-bit PowerPC ELF (big-endian)

`powerpc-linux-gnu` secure-PLT ABI only (`-m elf32ppclinux` or `elf32ppc`),
following mold's `arch-ppc32.cc`. `--secure-plt` is accepted; `--bss-plt` is
refused.

- **Relocations**: every `R_PPC_*` mold applies plus `ADDR24`, `ADDR14*`,
  `ADDR30`, `LOCAL24PC`, `PLTREL32`, inline-PLT forms (`-mlongcall`,
  `-fno-plt`) and TLS markers; `TPREL16*` not in shared libraries. `ADDR16`
  is range-checked as GNU ld checks it. Narrow absolute fields against
  movable targets are refused in PIC output, as are PC-relative references
  to preemptible symbols from shared libraries.
- **PLT/GOT.** mold's secure PLT (64-byte header, 36-byte self-locating
  entries). IFUNC stubs are 36 bytes with `R_PPC_IRELATIVE` in `.rela.dyn`;
  a PIC word naming an IFUNC points at its stub (GNU ld puts the IRELATIVE on
  the word).
- **TLS**: No sequences are rewritten (as mold; GNU ld relaxes GD/LD in
  executables); static `tls_index` names module 1.
- **Not supported** (nor in mold): BSS PLT (`-mbss-plt`), small data
  (`R_PPC_SDAREL16`, `-msdata`), `SECTOFF*`, `GOT_DTPREL16*`, `R_PPC_EMB_*`.
  C++ and static PIE are untested.

## SPARC V9 ELF (sparc64, big-endian)

`sparc64-linux-gnu` (`-m elf64_sparc`), following mold's `arch-sparc64.cc`.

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
- **IFUNC.** A PIC word naming an IFUNC points at its 16-byte canonical
  `.iplt` stub (GNU ld puts the IRELATIVE on the word).
- **TLS**: variant 2; executables relax GD and LD with mold's rewrites.
- **Layout.** 8 KiB alignment (GNU ld uses 1 MiB: `-z max-page-size=0x100000`).
  Mixing UltraSPARC and HAL is refused.
- **Not done**: static PIE (no sparc64 `rcrt1.o`). Unaligned `R_SPARC_64` in
  PIC gets `R_SPARC_64` or `R_SPARC_RELATIVE` (mold), not `R_SPARC_UA64` (GNU
  ld).

## Big-endian forms of the little-endian targets

aarch64_be, armeb, big-endian RV64/RV32 and sh4eb support everything their
little-endian sections list (IFUNC excepted on SH-4). Emulations:
`aarch64linuxb`/`aarch64elfb`, `armelfb_linux_eabi`/`armelfb`,
`elf64briscv`/`elf32briscv` (plus `_lp64`/`_ilp32` spellings),
`shelf_linux`/`shelf`.

- **BE8.** Big-endian ARM objects are BE32. Final links produce BE8, as mold
  does, and require `--be8`; BE32 images (`--be32` or neither) are refused.
  `-r` output stays BE32 without the flag.

## WebAssembly

Bald detects the WebAssembly object format automatically. Use `-m wasm64`
for final wasm64 links, as with `wasm-ld`. The standalone `bald-wasm` command
and `bald -m wasm32` also select WebAssembly explicitly. See [the WebAssembly
backend documentation](../crates/bald-wasm/README.md).

Bald follows wasm-ld 23; older releases are not a target. Notable behaviour:

- PIC output imports `env.__stack_pointer` only when code uses it.
- A shared library's default entry is `__wasm_call_ctors`.
- `__wasm_apply_data_relocs` exists only when it applies a relocation.
- `--cooperative-threading` (Clang 23's `wasm32-wasip3`) works, also in
  wasm64 (where wasm-ld 23's output is invalid).
- `-r --shared` and `-r --unresolved-symbols=import-dynamic` write
  relocatable output with `dylink.0`.
- The stack comes first in memory unless `--no-stack-first`.
- A link is incremental unless `-O2` and above, `--lto-O1` and above or
  `--strip-all` is given, or `--no-incremental`, and otherwise only if its
  objects have debug information (clang passes wasm-ld no `-O`); an
  incremental link keeps a cache beside its output.
- `--export` naming no definition is an error unless undefined symbols are
  allowed. `--export-all` exports what wasm-ld defines; a PIC `__tls_base` is
  set at startup where wasm-ld 23 miscomputes it (see the [parity
  notes](../crates/bald-wasm/PARITY.md)).
- Exports follow wasm-ld's order: memory, early linker symbols, inputs in
  first-seen order, then optional and writer-generated symbols.
