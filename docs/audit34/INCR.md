# Audit 34 — INCR (incremental and fast relinks: ELF, Mach-O, PE, Wasm)

No new distinct bugs were confirmed in this area. No regression tests were
added.

## Oracles and coverage

Each relink was compared with a cold link of the same edited inputs, made
with `BALD_CACHE=0` and the same flags. Outputs were run where possible:

* ELF x86-64 and AArch64 ran natively or under qemu.
* PE x64 ran under wine, with GNU and MSVC-style import libraries. One run
  used `/base:0x7ffe0000`, which makes the loader relocate the image, so a
  missing base relocation would show.
* Wasm ran under node.
* Mach-O arm64 and x86-64 were loaded by a small loader. It maps the segments
  at a slide, applies the rebase opcodes and calls the exported entries. It
  also checks the patched image's code-signature page hashes and its bind
  tables against the cold link.

In-place patches were also compared byte for byte with the cold link.
Re-placing patches were compared by behaviour: return values,
function-pointer identity across objects (data pointers compared with code
addresses) and import tables.

* Random multi-object C programs went through sequences of 2–6 edits:
  constant tweaks, body growth, symbols added and removed, data initializer
  and size changes, moving symbols between objects, and reverting to an
  earlier state. The flags varied: `-O0`/`-O2`, `-fPIC`, `-ffunction-sections`,
  `--gc-sections`/`-dead_strip`, `-no-pie`/`-pie`/`-static`, and `/opt:noref`
  and `/debug` for PE. About 1,100 seeds and several thousand relinks ran.
  About 900 took a patch path; the rest took a null link, a replan or a full
  link.
* Specific scenarios:
  * archive members newly pulled, including members with constructors;
  * thin archives (ELF and PE) and a library newly found earlier in the
    search path;
  * `.so` files shadowing `.a` files, and `LD_RUN_PATH` changes;
  * changes to version scripts, `INCLUDE`d scripts and response files;
  * changes to the files behind `-sectcreate`, `-exported_symbols_list`,
    `-order_file` and `/def`;
  * initializer order (`.init_array`, `__mod_init_func`);
  * weak and strong resolution order, for ELF codegen-unit churn
    (`*.rcgu.o`) and Mach-O;
  * COMMON symbols, IFUNC, `--wrap`, `-rdynamic`/`dlsym`, `--emit-relocs`
    and `--icf`;
  * linker-defined symbols (`_end`, `__start_`/`__stop_` and Wasm
    `__heap_base`);
  * C++ exceptions through re-placed functions, PE SEH (`.pdata`), PE TLS and
    PE dllexport/import-library side outputs;
  * pinned functions too small for a thunk;
  * flag flips over 40 GNU and ld.lld options (all byte-identical to a cold
    link).
* Robustness:
  * every cache sidecar truncated, bit-flipped or given oversized length
    fields: ELF `.elf-replace`, `.elf-layout-reuse` and `.elf-churn`;
    Mach-O `.macho-incremental`, `.macho-patch`, `.macho-reuse` and
    `.output`; PE `.pe-incr`, `.pe-reuse`, `.pe-outputs` and `.relink-map`;
    Wasm `.wasm-patch` and `.wasm-reuse`;
  * SIGKILL at random points of in-place and re-placing patches, followed by
    a relink or a revert;
  * two caches for one output;
  * an output edited in place with its mtime restored.

  All of these fell back to a correct link, with no panic and no stale
  image.

## Observations not counted as bugs

* The only divergence found was already filed: a Mach-O patch keeps an
  import that only dead-stripped code references
  (`audit30_nonelf.rs::incremental_patch_drops_an_import_only_dead_code_references`).
* Missed patch opportunities. Each falls back to a correct replan or full
  link:
  * Mach-O: any changed object with `__DATA,__const` or `__DATA,__mod_init_func`
    declines with "needs a new section". The output names those sections
    `__DATA_CONST,…` (`bald-macho-incr-place/src/place.rs`).
  * Mach-O: `-static` never patches or null-links ("the output is not an
    incremental image bald wrote").
  * PE: linking a GNU import library (`libkernel32.a`) or using `/debug`
    makes every patch decline ("patch proofs belong to another cache
    generation"). Every mingw-gcc link declines re-placement ("GNU CRT
    geometry changed its linker-script bounds").
* An ELF re-placing patch does not add a changed object's new `.comment`
  string. This is metadata only.
* Outside this area: bald's lld-link personality ignores `SOURCE_DATE_EPOCH`
  for the COFF `TimeDateStamp`, which stays 0. LLD 23 uses it. Full and
  cached links behave the same.
