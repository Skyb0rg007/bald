# Audit 34 — unusual compiler code-generation flags (CCFLAGS)

Round 10 strict criteria (run-time divergence, linker crash, broken output for
a real consumer, or a refused valid link). A small C/C++ corpus (exceptions,
TLS incl. `thread_local std::string`, local and exported IFUNCs, constructor
priorities, function-pointer tables, a shared library) was compiled with gcc
13.3 and clang 18 under unusual flags, linked by bald in both personalities
(`ld` via `gcc -B`, `ld.lld` via `-fuse-ld=lld -B` / `--ld-path`) as PIE,
non-PIE, static and against a shared library, each with and without
`--gc-sections` and `--icf=all`, and run (natively on x86-64, under
qemu-aarch64 for AArch64). References: GNU ld 2.42 (`/usr/bin/ld`; no 2.44
was available on the machine this round) and LLD 23.1.1.

Tests: `crates/bald/tests/audit34_ccflags.rs`.

| ID | Title | Category | Severity | Offender | Test | Status |
|---|---|---|---|---|---|---|
| A34-CCFLAGS-01 | Both modes: a dynamic executable with no ordinary PLT entries (gcc `-fno-plt`, clang `-mcmodel=large -no-pie`) that calls a local IFUNC through its GOT/`.igot` slot gets an `R_X86_64_NONE` record where the `R_X86_64_IRELATIVE` belongs, so the call jumps to the resolver and returns its result (prints `4198720`; GNU ld 2.42 and LLD 23 print `201`). ld.lld mode likewise loses the IRELATIVE for a data word naming the IFUNC | A (run time) | wrong-output | `crates/bald-output-dyn-relocs/src/lib.rs` `write_ifunc_records` / `write_iplt` vs `crates/bald-layout-dyn-got/src/lib.rs` `IfuncRouting::new` (layout routes to `.rela.dyn` when there is no PLT; the writer emits there only for `irelative_in_rela_dyn` arches or loader-less static PIE) | `a34_ccflags_01_no_plt_dynamic_exe_keeps_local_ifunc_irelative` | failing |
