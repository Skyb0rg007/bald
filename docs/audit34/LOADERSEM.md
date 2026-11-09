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
| A34-LOADERSEM-01 | Both modes, x86-64 and AArch64: an IFUNC in a dynamic executable (non-PIE or PIE) or shared library whose output has no `JUMP_SLOT` (no other PLT symbol, e.g. gcc `-fno-plt` code, or a library whose only PLT entry is its own local IFUNC) gets `R_*_NONE` at offset 0 instead of its `R_*_IRELATIVE`; the `.igot` slot keeps the resolver address, so non-PIE calls run the resolver (wrong value) and PIE executables / libraries segfault. GNU ld 2.42/2.44 and LLD 23 write the record. Regression from 3e375755f9 | A | wrong-output (run time) | crates/bald-output-dyn-relocs/src/lib.rs `write_ifunc_records` (`.rela.dyn` IRELATIVEs now only without a loader; `write_iplt` returns early without `.rela.plt`) | `a34_loadersem_01_irelative_written_without_jump_slots` | failing |
| A34-LOADERSEM-02 | GNU mode AArch64: `-z nodynamic-undefined-weak` is applied (undefined weak settled to 0, not in `.dynsym`); GNU ld 2.42/2.44 for AArch64 warn "-z nodynamic-undefined-weak ignored" and keep it dynamic, so a weak function supplied by `LD_PRELOAD` is bound by GNU's program (exit 5) and not by bald's (exit 1). Keyword omitted from the A34-GNUOPTS-19 repair (same root: target-independent x86 `-z` keywords), so arguably not a new root cause | A | wrong-output (run time) | crates/bald-args-values/src/lib.rs `handle_z`; crates/bald-resolve-bind-undefined | `a34_loadersem_02_aarch64_ignores_nodynamic_undefined_weak` | failing |
