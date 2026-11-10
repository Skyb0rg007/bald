# Audit 34 (round 17) — ld.lld-mode `INSERT` / `OVERWRITE_SECTIONS`, new dimensions (LLDINSERT2)

Round 17 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed. Reference: LLD 23.1.1
(`target/reference-lld/*/ld.lld`), bald run as `ld.lld`.

Tests: `crates/bald/tests/audit34_lldinsert2.rs` (all run the program).

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-LLDINSERT2-01 | ld.lld mode: any `OVERWRITE_SECTIONS`-only script (even `OVERWRITE_SECTIONS { .foo : { *(.foo) } }`) turns off the priority sort of orphan `.init_array`/`.fini_array`, so GCC `constructor(N)`/`destructor(N)` run in input order (`cabd\|A\nCB`; LLD 23.1.1 and bald without a script or with `INSERT` print `abcd\|CBA`); executables (`-no-pie`, `-pie`, `-static`) and dlopened shared libraries, x86-64 glibc | A (wrong order) | `crates/bald-script-sections/src/lib.rs` `Sections::owns_addresses` (true without `INSERT`) used as "scripted" for `crates/bald-layout-bin-ordering/src/lib.rs` `sort_init_priority` | `a34_lldinsert2_01_lld_overwrite_sections_keeps_init_priority_order` | failing |
