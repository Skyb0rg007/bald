# Audit 34 — FARRUN (far code: range-extension thunks/veneers at run time)

Round 12 strict criteria (Round 10 rules): only (A) wrong run-time behaviour,
(B) linker crash, (C) output a real consumer rejects, (D) valid link refused.

Method: programs whose code is placed far apart (NOBITS `.space` padding,
`--section-start`) so calls need range-extension veneers, linked by bald as
`ld` and as `ld.lld` and by GNU ld 2.44 / LLD 23, run under qemu-user
(`-cpu max`, so AArch64 BTI is enforced).

| ID | Cat | Title | Severity | Location | Test | Status |
|----|-----|-------|----------|----------|------|--------|
| A34-FARRUN-01 | B | AArch64 `-z force-bti` with a BTI shared library: a veneer from code 132 MiB past `.plt` to a PLT entry panics ("attempt to subtract with overflow"), both personalities; GNU ld 2.44 and LLD 23 link it and it runs (exit 42) | crash (debug build) | `crates/bald-veneer-pads/src/lib.rs` `Pads::plan` (`target - start` before the `o == output` check) | `crates/bald/tests/audit34_farrun.rs::aarch64_bti_veneer_to_a_far_plt_entry_links_and_runs` | failing |
| A34-FARRUN-02 | B | ld.lld mode static link with a far call (veneer, large output) and a reference to `__init_array_end` panics (index out of bounds, release builds too); LLD 23 and GNU ld 2.44 link it and it runs (exit 42). Hit by static glibc C++ with far code | crash | `crates/bald-layout-symbol-range/src/lib.rs` `lld_end_section` indexing an empty `prep.sec_shndx` (from `bald-layout-assign-values` `script_symbol_shndx`) | `crates/bald/tests/audit34_farrun.rs::lld_static_far_call_with_init_array_end_links_and_runs` | failing |

## Coverage that came back clean

- AArch64 static and PIE, 132 MiB apart: direct far calls, tail calls through
  veneers, function pointers (`adrp/add` and `.quad`) equal to the function
  and not the veneer, `adr` inside the far function; BTI enforced, including
  far targets without a landing pad (bald adds a `bti c` pad as LLD does).
- AArch64 glibc C++ (gcc 13) with a 132 MiB pad in both the executable and a
  shared library: exceptions thrown from far code and through far callbacks,
  virtual calls, calls from far code to PLT entries, address equality of a
  far function seen from the executable, the far TU and the library.
  All four linkers gave the same output.
