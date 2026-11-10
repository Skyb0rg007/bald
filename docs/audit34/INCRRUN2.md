# Audit 34 (round 18) — INCRRUN2: run-time differential of the extended ELF re-placing patch

Round 18 strict criteria: only (A) run-time divergences, (B) linker crashes,
(C) output a real consumer misreads and (D) valid links refused count.

**Result: no new strict-criteria bug to file.** One run-time bug turned up, but
`6922840b01` had already fixed it on main by the time it was isolated, so it
is not filed (see "Seen, not counted").

Binary: `/home/user/bald/target/debug/bald` built from `dc39ac8b88`. The only
re-placing code that changed between `dc39ac8b88` and the main this ledger is
pushed on is `6922840b01`: import removal, weak imports left to the loader,
and renumbering of the patch's own dynamic relocations. Nothing else in
`bald-elf-replace*` changed, so the clean results below also hold for current
main. The two `6922840b01` features (removal, weak imports) could not be run
with this binary.

## Method

Harness as in INCRRUN.md: link with `--incremental` under a cache, edit,
relink, and run the result beside a cold link (`BALD_CACHE=0`, same objects
and flags). Each step compares every printed value and the exit status or
signal. The route each step took (`replace-link`, `patch-link`, `null-link`
or the decline reason) was read from `--stats`, so every scenario below was
checked to take re-placing patches. Native x86-64 with GNU personality.

* **Imports added** (`147ffb0435`): libc, libm, libpthread-in-libc and a test
  library's functions, IFUNCs, data through the GOT (`-fPIC`, including
  `stdout`/`stderr`/`environ`/`optind`/`errno`), TLS from a `.so` (default,
  IE, GD, `-fPIC` code; TLSDESC declines). Each scenario was run in PIE,
  non-PIE and non-PIE with `-fPIC` objects, with and without `-z now`. A chain
  of eight patches each needing a new GLIBC version (2.14, 2.25, 2.26, 2.27,
  2.28, 2.38) was compared against the cold link for imported names,
  `.gnu.version_r` and run-time results. Copy-relocated library data was read
  through the GOT by a changed PIC object and written by an unchanged
  non-PIC one.
* **Export changes** (`cd6e43bd43`): `-rdynamic`, `--dynamic-list`,
  `--export-dynamic-symbol=glob`, `--dynamic-list-data`, version scripts.
  Steps added, removed and re-added exported functions and data, checked with
  `dlsym` and with a `dlopen`ed plugin that weakly uses the host's names,
  including a plugin definition the new export interposes. A 400-name stress
  test checked the rebuilt `.gnu.hash` and bloom filter (every present and
  absent name). Function-pointer identity was checked across the image, the
  `.so`, `dlsym` and saved pointers while an exported callback moved.
* **Initializers kept in place** (`3a05be2e9e`): C `constructor`/`destructor`
  in up to four objects, and C++ globals with and without function sections
  under g++ and clang++, over six-step chains. Runs used
  `-z pack-relative-relocs` (PIE declines, non-PIE re-places) and
  `--gc-sections`. Initializer priorities were left out: `audit37_replace.rs`
  covers them.
* **C++ builds without function sections** (`dca40dac27`): exceptions thrown
  through moved code (own and std types, rethrow), vtables in anonymous
  namespaces, `inline` static locals and template statics shared with a
  `.so`. g++ and clang++, `-O0` and `-O2`, PIE and non-PIE.
* **Debug units** (`c74b3717b7`, `dca40dac27`): gdb breakpoints, backtraces,
  locals and `info macro` after re-placing `-g3`, `.debug_frame`-only and
  `-ggnu-pubnames` objects. All matched the cold link.
* **Random differential**: a generator of 2–4-object C programs (global and
  static functions, data and BSS, constructors with priorities and
  destructors, libc and test-library calls, TLS, IFUNC, cross-object calls,
  function moves, visibility changes, `dlsym` of every name), six-step edit
  chains. Configs: PIE `-O0`/`-O1`, non-PIE, no function sections, `-fPIC -z
  now`, `-rdynamic` (PIE, non-PIE, with `--gc-sections -z now`). About 410
  sequences, about 2,400 relinks, about 1,500 of them re-placing patches: no
  divergence.
* AArch64 and other targets are not re-placed ("only x86-64 images are
  re-placed"). `-shared` outputs take only in-place patches, which INCRRUN
  covered.

## Seen, not counted

* Already fixed on main: in an image that exports anything (`-rdynamic`, or
  only a copy-relocated library variable), a re-placing patch that adds an
  import gave the new GOT slot's `R_X86_64_GLOB_DAT`/`R_X86_64_TPOFF64` the
  import's provisional `.dynsym` index. That index is the image's old entry
  count, which after the rebuild names an export (`_end`, `L_data`): calls
  jumped into data (SIGSEGV) and TLS reads faulted (SIGFPE). `bald-elf-replace`
  `tables.rs` `rela_dyn` renumbered only the relocations the image already
  had. `6922840b01` ("... and number them right") fixed it, so it is not filed.
* `readelf --debug-dump=info` on a re-placed `-g` image warns "Bogus
  end-of-siblings marker" (the emptied old unit). gdb reads the image
  correctly, so this is a warning only.
