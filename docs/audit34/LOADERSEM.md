# Audit 34 — loader-observed semantics with several shared libraries (LOADERSEM)

Round 10 strict criteria (only run-time divergences, linker crashes, output a
real consumer rejects, or refused valid links are filed).

Method: the same C/C++/assembly objects linked by GNU ld 2.42 (`/usr/bin/ld`),
GNU ld 2.44 (Ubuntu `*-linux-gnu-ld.bfd`), LLD 23.1.1 and bald in both
personalities (gcc `-B` with an `ld` / `ld.lld` symlink), run on x86-64
natively and on AArch64 under `qemu-aarch64-static -L /usr/aarch64-linux-gnu`
(glibc 2.39), comparing what each program prints.

Tests: `crates/bald/tests/audit34_loadersem.rs`.

| ID | Title | Category | Severity | Offender | Test | Status |
|---|---|---|---|---|---|---|
| A34-LOADERSEM-01 | Both modes, x86-64 and AArch64: an IFUNC in a dynamic executable (non-PIE or PIE) or shared library whose output has no `JUMP_SLOT` (no other PLT symbol, e.g. gcc `-fno-plt` code, or a library whose only PLT entry is its own local IFUNC) gets `R_*_NONE` at offset 0 instead of its `R_*_IRELATIVE`; the `.igot` slot keeps the resolver address, so non-PIE calls run the resolver (wrong value) and PIE executables / libraries segfault. GNU ld 2.42/2.44 and LLD 23 write the record. Regression from 3e375755f9 | A | wrong-output (run time) | crates/bald-output-dyn-relocs/src/lib.rs `write_ifunc_records` (`.rela.dyn` IRELATIVEs now only without a loader; `write_iplt` returns early without `.rela.plt`) | `a34_loadersem_01_irelative_written_without_jump_slots` | [fixed](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md) |
| A34-LOADERSEM-02 | GNU mode AArch64: `-z nodynamic-undefined-weak` is applied (undefined weak settled to 0, not in `.dynsym`); GNU ld 2.42/2.44 for AArch64 warn "-z nodynamic-undefined-weak ignored" and keep it dynamic, so a weak function supplied by `LD_PRELOAD` is bound by GNU's program (exit 5) and not by bald's (exit 1). Keyword omitted from the A34-GNUOPTS-19 repair (same root: target-independent x86 `-z` keywords), so arguably not a new root cause | A | wrong-output (run time) | crates/bald-args-values/src/lib.rs `handle_z`; crates/bald-resolve-bind-undefined | `a34_loadersem_02_aarch64_ignores_nodynamic_undefined_weak` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

Final verification on `15e53a1287db8943203a0333402ac1974db674c8`: LOADERSEM-01 and CCFLAGS-01 pass and cover the same no-JUMP_SLOT IFUNC routing repair. They do not add two distinct bugs or enlarge the selected 100; [evidence](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md). LOADERSEM-02 remains open.

A34-LOADERSEM-01 notes: `IfuncRouting::new` (crates/bald-layout-dyn-got)
routes the records to `.rela.dyn` whenever the output has no PLT symbols, and
`.rela.dyn` is sized for them (the `R_*_NONE` is that unwritten slot); the
writer's condition no longer matches that routing. The same record is lost in
ld.lld mode `-shared -z lazy` with a TLS descriptor and no PLT symbol, and for
every IFUNC in gcc `-fno-plt` programs (`call *f@GOTPCREL`, data words that
use the PLT address). Not repaired here: the writer needs the routing
decision rather than `rela_plt_sec.is_none()`, which also covers a
`/DISCARD/`ed `.rela.plt` (A34-SCRIPTDYN-01).

## Seen, not counted

- GNU mode AArch64 non-PIE: an executable's exported IFUNC compares equal to
  a library's view of it (canonical `.iplt` address); GNU ld 2.42/2.44 give
  the library the resolver's result, so `&f` differs between modules. bald
  matches LLD 23 and the C rule; GNU's behaviour is the defect.
- ld.lld mode: PIE IFUNCs whose resolvers read GOT- or RELATIVE-relocated data
  work where LLD 23 segfaults (LLD writes IRELATIVE before other records).
- GNU mode accepts `-Bsymbolic-non-weak[-functions]`, which GNU ld 2.42/2.44
  reject (accepts-invalid; the program behaves as with LLD).
- GNU mode `-shared`: a function with both GOT and PLT references keeps a
  `JUMP_SLOT` next to its `GLOB_DAT` (GNU uses `.plt.got`); same binding, one
  more glibc "Relink ... for IFUNC symbol" warning when the target is a
  not-yet-relocated library's IFUNC.
- The order of glibc's run-time "copy relocation against non-copyable
  protected symbol" warnings follows bald's record order (diagnostic only).

## Areas checked and clean (both personalities, x86-64 and AArch64)

Constructor/destructor order across executable and libraries (`DT_INIT` /
`-init`/`-fini`, `.init_array`, `.ctors`/`.dtors`, `.preinit_array`, init
priorities and `.ctors.N` ↔ `.init_array.N` mapping, also through `-r`
consumed by GNU ld 2.42, static); C++ `__cxa_atexit`/`__dso_handle` with
`dlclose`, `thread_local` destructors, `STB_GNU_UNIQUE` keeping a library
loaded, exceptions/typeinfo/inline statics across `dlopen` (also with
`-static-libstdc++`, `--exclude-libs`, `--gc-sections`,
`-Bsymbolic-functions`); interposition by `DT_NEEDED` order with `-l` order,
`--as-needed`/`--no-as-needed`/`--push-state`, `INPUT`/`GROUP`/`AS_NEEDED`
scripts, indirect references (GNU keeps an as-needed library a needed
library references; LLD does not), exports for references from indirect
dependencies found by `-rpath-link`/`-rpath`; `-Bsymbolic`,
`-Bsymbolic-functions`, `--dynamic-list`, `--export-dynamic-symbol`,
`--dynamic-list-data`, `-Bno-symbolic`, version-script locals; copy
relocations seen from `dlopen`ed libraries and copy aliases (weak/strong
pairs); protected functions and data with `LD_PRELOAD`; `--wrap`/`--defsym`
over imports; versioned lookup with `dlvsym` and default versions across
libraries; IFUNC resolvers that depend on RELATIVE/GLOB_DAT/JUMP_SLOT
records (static, static-pie, PIE, non-PIE, libraries, `-z now`/`-z lazy`)
when the output has PLT symbols; lazy binding with `LD_BIND_NOT`, IBT/SHSTK
and `-z ibtplt` PLTs; `DF_STATIC_TLS` libraries `dlopen`ed into static TLS
surplus, TLSDESC (lazy and eager), GD/LD across threads, TLS alignment up to
4096 in executable and library; `-z nodelete`, `-z nodlopen`,
`-z initfirst`, `-z interpose`, `-z origin`, `-z nodefaultlib`,
`--audit`/`--depaudit`, `-f`/`-F` filters, `RTLD_DEEPBIND`, RPATH vs RUNPATH
for indirect dependencies, `$ORIGIN`; undefined weak references bound by
`LD_PRELOAD` or `dlopen` (`-z [no]dynamic-undefined-weak` on x86-64);
`__start_`/`__stop_` per module; `--hash-style=gnu|sysv|both` with 3,000
`dlsym` lookups; RELR (`-z pack-relative-relocs`) in PIE and libraries.
Two randomized differential runs (350 seeds; 3 libraries + executable,
random definitions/visibility/weakness/kinds incl. IFUNC and TLS, link order,
`-Bsymbolic*`, `-fno-plt`, `-z lazy`, `LD_PRELOAD`, `dlopen`, constructors)
found no divergence beyond the items above and GNU ld AArch64 assertion
failures (`elfnn-aarch64.c:9754`, IFUNC with `-Bsymbolic-functions`) that
bald does not share.
