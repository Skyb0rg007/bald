# Audit 34 — XARCH (whole-program runtime differential testing, non-x86-64 ELF)

Method: random multi-file C programs (uint32 checksum; globals, pointer tables,
function-pointer tables, jump tables, weak/hidden/static functions, TLS incl.
over-aligned TLS, big BSS, string merging, optional 17 MiB padding sections
to force range-extension thunks), plus glibc C/C++ programs (exceptions,
vtables, thread_local with dynamic init, IFUNC, constructor priorities,
`__start_`/`__stop_`) on aarch64/riscv64 sysroots and an i386 dynamic mode
against /usr/lib32 glibc. Compiled with clang (freestanding `_start`/syscall
shims, own TLS setup and own static-PIE self-relocator) or the gcc cross
toolchains; linked by bald as `ld.lld` and as `ld`, and by LLD 23 / GNU ld;
run under qemu-user; outputs compared with a native x86-64 oracle build.
Targets: aarch64, riscv64, loongarch64, arm, thumb (armv4t..v8 mixes),
i386, ppc32, ppc64 (ELFv2), ppc64le (incl. pwr10 pcrel/TOC mixes), s390x,
sparc64; m68k only at -O0 (clang's m68k backend miscompiles above -O0).

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-XARCH-01 | Input sections after a range-extension thunk group lose their `sh_addralign` (shifted by the raw stub bytes); POWER10 `pli` then straddles a 64-byte line and traps; same on ARM veneers | wrong-output (medium) | `bald-layout-veneer/src/lib.rs` `Islands::apply` (+ `bald-veneer-calls` `group_bytes`) | `crates/bald/tests/audit34_xarch.rs::ppc64_sections_after_long_branch_stubs_keep_their_alignment`, `::arm_sections_after_veneers_keep_their_alignment` | failing |
