# Audit 34 — RELOCRUN (round 11 strict criteria)

Round 11 strict criteria (same as round 10): only (A) wrong run-time
behaviour, (B) linker crash, (C) output a real consumer rejects, (D) valid
link refused.

Method: a generator of random-but-valid assembly programs per target
(`_start` + raw syscalls, no libc) that exercise rarely emitted relocation
types with negative, large and odd addends against local labels, globals in
other objects, section symbols, merged-string labels, far symbols behind
large PROGBITS/NOBITS padding, absolute symbols and weak undefined symbols,
from code and from `.data`/`.rodata`/`.data.rel.ro`. Each probe recomputes
the expected value through an independent addressing path at run time and
marks a byte; the program writes the marks. Every program is assembled with
GNU as 2.44 (clang for the ARM/Thumb near-literal forms), linked by bald as
`ld` and as `ld.lld` and by GNU ld 2.44 and LLD 23 as static exe, PIE (run
through the target's ld.so), shared library + driver, and `-r` then final
link, and run natively or under qemu-user.

| ID | Cat | Title | Severity | Location | Test | Status |
|----|-----|-------|----------|----------|------|--------|
| A34-RELOCRUN-01 | B | GNU-mode static link with an undefined weak symbol panics (index out of bounds) when no `.symtab` is written: `-s`, or the stripped stub-sizing retry of a large ARM output (8 MiB `.text`) without `-s`. Regression from `3e375755f9` | crash | `crates/bald-layout-assign-records/src/lib.rs` `apply_locality` (omitted-weak loop indexes an empty `records`) | `crates/bald/tests/audit34_relocrun.rs::gnu_strip_all_with_an_undefined_weak_symbol_links_and_runs` | fixed (bounds guard; test failed on `7541a69b0b`) |
