# Audit 34 — EHRUN (C++ exceptions and unwinding at run time)

Round 15 strict criteria (Round 10 rules): only (A) wrong run-time behaviour,
(B) linker crash, (C) output a real consumer rejects, (D) valid link refused.

Method: multi-file C++ programs (throw across files and through C frames,
catch by base class / `int` / `std::exception` / `...`, rethrow, destructor
order logged, `std::exception_ptr` across modules, `backtrace()`), and a
three-module variant (executable, shared library, `dlopen`ed library, throws
in both directions, callbacks, `typeid` comparison, throw from a signal
handler), linked by bald as `ld` and as `ld.lld` and by GNU ld 2.42 / LLD 23,
and run (natively or under qemu-user); every printed line compared with the
reference personality's run.

Tests: `crates/bald/tests/audit34_ehrun.rs` (need the `bald` binary and host `as`).

| ID | Cat | Title | Location | Test | Status |
|----|-----|-------|----------|------|--------|
| A34-EHRUN-01 | B | GNU-mode static (or non-PIE without `--eh-frame-hdr`) link with `SECTIONS { .eh_frame_hdr : { *(.eh_frame_hdr) } } INSERT AFTER .rodata;` and `.tdata` or `.data.rel.ro` fails "internal error: planned and emitted real program-header counts differ"; GNU ld 2.42 links it and it runs (exit 42). Hit by `g++ -static` programs whose script moves `.eh_frame`/`.eh_frame_hdr` | GNU-mode phnum planning for an empty INSERTed `.eh_frame_hdr` (`crates/bald-layout-assign-sections/src/lib.rs`) vs `crates/bald-output-patch/src/lib.rs` | `audit34_ehrun.rs::a34_ehrun_01_gnu_static_insert_of_an_empty_eh_frame_hdr_links_and_runs` | failing |
