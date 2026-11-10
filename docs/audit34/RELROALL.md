# Audit 34 (round 16) — RELRO extents and segment permissions, every back end (RELROALL)

Round 16 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

(Method and results: see the end of this file.)

Tests: `crates/bald/tests/audit34_relroall.rs`,
`crates/bald-layout-script-order/tests/relroall_got_plt_anchor.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-RELROALL-01 | GNU mode x86-64 / i386 `-z norelro -z now -z noseparate-code`: `INSERT BEFORE/AFTER .got.plt` refused (".got.plt not found for insert", every output kind); GNU ld 2.44 picks its `.got.plt`-less `-z now` script on the five separate-`.got.plt` targets only for `-z relro` or `-z separate-code`, so it links and the glibc program prints `13` (PIE and non-PIE). bald also ignored `-z separate-code` on AArch64/RISC-V/LoongArch (accepted where GNU refuses) | D (valid link refused) | `crates/bald-layout-script-order/src/lib.rs` `insert_order` | `a34_relroall_01_gnu_x86_norelro_now_noseparate_code_insert_at_got_plt_links`, `a34_relroall_01_gnu_norelro_now_noseparate_code_keeps_got_plt_anchor` | fixed (unit test passes; e2e test fails on the pre-fix shared binary, passes once bald is rebuilt) |
| A34-RELROALL-02 | GNU mode ARM / armeb, lazy binding, a full script with a `.got.plt` statement after `DATA_SEGMENT_RELRO_END` (the x86/AArch64 default-script shape: `.got : { *(.got) *(.igot) } . = DATA_SEGMENT_RELRO_END (0, .); .got.plt : { *(.got.plt) *(.igot.plt) }`): bald folds the PLT header and `R_ARM_JUMP_SLOT` slots into its `.got` output whatever the script says, so the slots end up inside PT_GNU_RELRO (slot 0x2fffc, RELRO 0x2ff60..0x30000) and ld.so's lazy-binding store faults: the assembler program calling `f` from a shared library through the PLT gets SIGSEGV under qemu-arm with glibc 2.39's ld.so, while GNU ld 2.44 keeps the slots in `.got.plt` (writable) and its program exits 13 (`-z now` programs exit 13 in both). PIE, non-PIE and shared outputs | A (crash) | `crates/bald-layout-dyn/src/sections.rs` (`arm_got` ignores the script) and `crates/bald-layout-dyn-plt/src/lib.rs` `configure_plt_relocations` (`table_name` `.got`) | `a34_relroall_02_gnu_arm_script_got_plt_statement_keeps_lazy_slots_writable` | failing |
