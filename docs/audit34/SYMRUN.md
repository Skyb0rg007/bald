# Audit 34 — symbol kind × reference form × output kind run-time matrix (SYMRUN)

Round 10 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

Method: one C program (`refs.c` compiled as several translation units:
the output kind's own code model, `-fPIC` GD, `-fPIC` IE, local-exec, and
TLS descriptors where the compiler has them; `defs.c`; a shared library;
a dlopened library) covering defined local / default / protected / hidden
symbols, hidden definitions referenced with default visibility, undefined
weak (default, hidden, and hidden-by-merge), weak and common definitions,
`SHN_ABS` object symbols (default and hidden), `--defsym` and script
numeric absolutes, a `--defsym` expression relative to a defined symbol,
`__start_`/`__stop_` bounds, local, global and hidden IFUNCs, TLS in every
model, a library's functions, data, protected function/data and weak data
alias, and symbols defined only in a dlopened library; each referenced by
PC-relative code, GOT load, `.data`, `.data.rel.ro` and `.rodata` words,
PLT calls, cross-module pointer comparison and TLS access. Output kinds:
non-PIE, PIE, static, static PIE, shared library linked by and dlopened from
a PIE. Targets: x86-64 and i386 (native), AArch64, ARM (hard-float),
RISC-V 64, ppc64le, s390x, LoongArch64 (qemu-user, Ubuntu glibc 2.39 cross
sysroots). Each cell linked by GNU ld 2.44 (Ubuntu cross builds), LLD
23.1.1, and bald as `ld` and `ld.lld`; the printed values (address
equalities, call results, `&weak == 0`, absolute values, TLS values) were
compared per personality. Where the references disagree the ABI decided.

Tests: `crates/bald/tests/audit34_symrun.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-SYMRUN-01 | GNU mode LoongArch `-pie`/`-static -pie`: the GOT slot of a `--defsym`/script numeric absolute (`abs = 0x5678`) gets `R_LARCH_RELATIVE`, so the program reads load base + 0x5678; GNU ld 2.44 (LoongArch back end) and LLD 23 keep 0x5678 with no dynamic relocation | A (wrong run-time value) | `crates/bald-elf-absolute-assignments/src/lib.rs` `moving_absolute` (all targets) → `GF_BASE_REL` in `crates/bald-reloc/src/lib.rs` `build_global_flags` | `a34_symrun_01_loongarch_gnu_static_pie_got_slot_of_a_defsym_absolute_is_not_relocated` | failing |
| A34-SYMRUN-02 | GNU mode AArch64 non-PIE: a data word (`R_AARCH64_ABS64`, from `-fPIC` code's `void *w = pf;`) naming a library's protected function is refused ("non-PIC code takes the address of a protected function"); GNU ld 2.44 links it (canonical PLT) and LLD 23 links it (symbolic `ABS64`) | D (valid link refused) | `crates/bald-layout-dyn-imports/src/lib.rs` `canonical_unless_protected` | `a34_symrun_02_aarch64_gnu_data_word_naming_a_library_protected_function_links` | failing |
