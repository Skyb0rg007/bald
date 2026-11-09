# Audit 34 — PE/COFF ARM64 (PEARM64)

Round 9. Deep dive on ARM64 PE/COFF images (`aarch64-pc-windows-msvc`
through lld-link, `aarch64-w64-mingw32` through `ld.lld -m arm64pe`)
against LLD 23.1.1 (`target/reference-lld/*/lld-link`, `ld.lld`), comparing
`llvm-readobj --file-headers --sections --coff-imports --coff-basereloc
--coff-load-config --coff-tls-directory --unwind` and `llvm-objdump -d`
output of clang 18 / llvm-mc 18 objects. Nothing was run (no Windows ARM64
runtime). Several findings are machine-independent; they were found here
and are noted as such.

| ID | Title | Severity | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-PEARM64-01 | Every `/guard:` option accumulates (`/guard:cf /guard:ehcont` gives CF+longjmp+ehcont, `/guard:cf /guard:noehcont` keeps CF); lld-link 23 (and 18) read only the last `/guard:` (`getLastArg`), each starting from guard off (`GuardFlags` 0x400500 and 0x100). Machine-independent | wrong-output | crates/bald-args-pe-options/src/pe.rs (`"guard"` arm) | crates/bald-args/tests/audit34_pearm64.rs::a34_pearm64_01_only_the_last_guard_option_counts | fixed |
| A34-PEARM64-02 | A user `/merge:` that conflicts with a default merge other than `.bss=.data` (`/merge:.xdata=.pdata`, `.idata`, `.edata`, `.didat`, `.00cfg`, MinGW `.CRT`/`.ctors`/`.dtors`) is silent; lld-link 23 warns "`.xdata=.rdata: already merged into .pdata`" for each. Machine-independent | wrong-output (missing diagnostic) | crates/bald-pe-section-placement/src/merge.rs `apply` | crates/bald-pe-section-placement/tests/audit34_pearm64.rs::a34_pearm64_02_conflicting_default_merges_warn | fixed |
