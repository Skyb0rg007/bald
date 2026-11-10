# Audit 34: PERUN2 (random multi-module PE programs under wine)

Round 17 strict criteria. No bug met the criteria, so this ledger has no
entries.

| ID | Title | Category | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| — | none found | — | — | — | — |

## Method

A random program generator replaced round 10's hand-written PERUN cases.
Each seed builds an EXE and one to three DLLs, with one to three translation
units per module, and every value it observes is printed as its own
`key=value` line. The outputs and exit codes of bald and of the reference
linker were compared line by line. A difference was re-run twice, and a
result that changed between runs was classed as flaky.

Toolchains and linkers:

* MinGW, x86-64 and i686, with GCC 13 (MinGW-w64 11, win32 threads, emutls)
  and clang 18. C objects from GCC and clang were mixed within a module.
  GCC links reused GCC's own `collect2` line and swapped only the linker;
  clang links used `-fuse-ld=`.
  * GNU personality (`ld`, `-m i386pep`/`i386pe`) against MinGW GNU ld
    2.41.90.20240122. The caveat from earlier ledgers applies: this is not
    2.44. One rule was checked against the binutils 2.44 `ld/pe-dll.c`
    source.
  * ld.lld personality against LLD 23.1.1 `ld.lld`.
* Freestanding `clang --target={x86_64,i686}-pc-windows-msvc`, using a
  minimal CRT (`.CRT$XI*`/`.CRT$XC*` walkers, a TLS directory, a delay-load
  helper), compared as bald `lld-link` against LLD 23.1.1 `lld-link`.
  Import libraries for `msvcrt.dll` and `kernel32.dll` came from
  `llvm-dlltool`.

Every image ran under wine 9.0 (x86-64, and i386 through WoW64), with a
private `WINEPREFIX` and the default `TMPDIR`.

1,172 MinGW seeds were each linked by both families, giving 2,344
bald/reference pairs: 296 i686 GCC, 304 i686 clang, 284 x86-64 GCC and
288 x86-64 clang seeds, 510 of them C++. 1,692 lld-link seeds (833 x64,
859 x86) were also run.

Features generated at random:

* **Exports.** By name through `dllexport`, `.def` and `/export:`; by
  ordinal; `NONAME`; `DATA`; auto-export and `--export-all-symbols`. Also
  `.def` and `/export:` aliases (`alias = internal`), forwarders by name
  and by `DLL.#ordinal` (lld-link only, since GNU `.def` has no such form),
  and an EXE that exports to a `LoadLibrary`'d plugin DLL. The plugin
  auto-imports the EXE's data, and has its own TLS, a TLS callback and a
  constructor.
* **Imports.** `dllimport` and plain calls through thunks, with
  function-pointer identity checked against the DLL's own `&f`, and static
  pointer initializers. Imported data was auto-imported through `.refptr`
  and through pseudo-relocations in data, including tables of up to 700
  pseudo-relocated pointers. Hand-written 32-bit absolute and PC-relative
  fields and 64-bit fields with addends were checked against the DLL's
  runtime address. GCC `-mcmodel=small` was used with REL32 code
  references. Import libraries came from the linker under test or from
  dlltool/llvm-dlltool.
* **Delay-load.** dlltool `-y` libraries (GNU family), `--delayload=` (ld.lld
  family) and `/delayload:` (lld-link).
* **TLS.** `__thread`, `__declspec(thread)`, emutls, C++ `thread_local` with
  constructors, and aligned TLS, in the EXE, the DLLs and the plugin. TLS
  callbacks in `.CRT$XL?` with process and thread attach/detach counts.
  Values were read from the main thread, from a second thread, and after
  that thread was joined.
* **Initialisation and teardown.** Constructors and destructors with random
  priorities, C++ `init_priority` globals, `atexit`, and `.CRT$XC?` and
  `.CRT$XI?` entries. Each module logged its own order, and the DLL
  detach-time prints were compared.
* **Exceptions.** C++ exceptions and RTTI across DLLs: typed catches,
  `dynamic_cast`, `typeid` equality, rethrow, `exception_ptr`, unwinding
  through a DLL frame from an EXE callback, and RAII counts. MSVC-mode SEH
  (`__try`/`__except`/`__finally`, `RaiseException`, access violations),
  including exceptions raised in a DLL and caught in the EXE.
* **Symbols.** Weak definitions overridden by strong ones, undefined weaks,
  `/alternatename`, `--wrap`/`/wrap:` (with `__real_` and a static pointer
  to the wrapped name), C++ inline functions, templates, inline variables,
  `selectany`, and `-fcommon` commons.
* **Data.** Tables of up to 100k words, tables of up to 2,500 function
  pointers and data pointers, alignments of 16 to 4096 in `.data`, `.rdata`
  and `.bss`, and strings with shared suffixes.
* **Link options.** `--gc-sections`, `--icf=all`, LTO and mixed
  LTO/native (clang, ld.lld and lld-link), `-s`, `-static-libgcc`,
  `-static-libstdc++`, `-static`, `--large-address-aware`,
  `--high-entropy-va`, `--file-alignment`, `--section-alignment`,
  `--sort-common`, `--exclude-libs`, `--enable-stdcall-fixup`, and static
  archives. For lld-link: `/opt:ref|noref`, `/opt:icf|noicf|icf=5`,
  `/opt:lldtailmerge`, `/debug`, `/debug:dwarf`, `/merge:.rdata=.text`,
  `/merge:.bss=.data`, `/order:@file`, `/align`, `/filealign`, `/release`,
  `/functionpadmin`, `/safeseh:no` and `/guard:cf`.
* **Base relocation.** DLLs were pinned with `--disable-dynamicbase` /
  `/dynamicbase:no`, or given a shared preferred base so that one of them
  had to move. EXEs were based at 0x7ffd0000, which wine must relocate.

## Areas compared and found clean

No bald image behaved differently from its reference's image, whether in a
value, the order of a log, an exit code or a crash. This held for every
feature and option above, for both architectures and all three
personalities. Every difference that appeared came from one of the reference
or toolchain behaviours below, or from the generator itself.

## Not filed

* **Data exported through `.def` without `DATA` (ld.lld personality).**
  bald's import library has no thunk, so a client auto-imports the value.
  LLD 23 and GNU ld bind the bare name to a jump thunk, and the client
  reads the thunk's bytes. This is documented as deliberate
  (`docs/compatibility.md`, `--out-implib`).
* **Direct DLL linking (GNU personality).** bald marks an export as DATA
  when the address its *ordinal-table* entry selects lies in a
  non-executable section. GNU ld 2.41.90, and the 2.44 source
  (`pe_implied_import_dll`), read the address-table entry at the export's
  *name* index, and recognise only sections named `.data`, `.rdata` and
  `.bss`. A DLL whose name order differs from its address order (explicit
  `.def` ordinals) therefore gets code thunks for data under GNU ld, and
  GNU-linked programs read garbage or crash (seeds 8083, 9004–9101). The
  bald images are correct. The prose in `docs/compatibility.md` ("the
  address-table entry at its name index") does not match the code in
  `crates/bald-pe-dll-import/src/lib.rs`, which says "ordinal-table index".
  This is a documentation inconsistency, not a strict-criteria bug.
* **8- and 16-bit auto-imported fields** (`.byte sym+n`, `.word sym+n`). GNU
  ld fails with "8-bit reloc in dll", LLD 23 with "unsupported relocation
  type" and bald with "unsupported runtime pseudo-relocation". clang's
  assembler cannot emit them at all. All three refuse alike.
* **GNU ld 2.41.90 limitations reproduced by every linker or seen only in
  GNU ld:**
  * A lone GCC weak definition is not bound from another object
    ("undefined reference"). bald and LLD accept it.
  * gas encodes a same-file reference to a weak symbol with the default
    definition's offset as its addend. Once the weak is overridden, LLD
    and bald read past the strong definition. A weak-only read in the
    defining object reads garbage under GNU ld and bald alike.
  * clang native TLS in DLLs crashes in GNU ld images (known since round
    10). The GNU family therefore used `-femulated-tls` objects for clang.
  * An undefined weak reached PC-relatively from above 4 GiB truncates
    under all linkers.
* **dlltool `-y` delay libraries.**
  * `DATA` entries shift the delay INT and IAT indexes.
  * On i686, a `dllimport`-only reference leaves the IAT slot naming a
    discarded thunk, and the program calls 0.
  * On i686, with the EXE relocated, the program jumps to an unrelocated
    address.

  GNU ld and bald fail identically in each case. With LLD 23 and bald in
  ld.lld mode, the helper writes to a read-only IAT and crashes, again in
  both.
* **Duplicates with clang and `-static-libstdc++`.** clang C++ objects with
  `-static-libstdc++` give duplicate `type_info::operator==` (or COMDAT
  size) errors in every linker.
* A dlltool delay library built from a `.def` alias (`alias = internal`)
  fails delay-load resolution (exception 0xc06d007f) under GNU ld and bald
  alike (seed 20346).
* **Flaky wine runs.** Three runs (two bald, one LLD) crashed once at
  process exit at the same wine-internal address (`0x6ffffb4d2600`,
  reading 0x8), and did not reproduce in 12 reruns each.
