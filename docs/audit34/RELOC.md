# Audit 34 — RELOC (relocation application, encodings, branch ranges)

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-RELOC-01 | ld.lld mode refuses an out-of-range `R_AARCH64_PLT32` that LLD 23 routes through a range-extension thunk | rejection (low) | `bald-output-apply-aarch64` `apply_with_mode` (PLT32 arm); thunk planning considers only CALL26/JUMP26 | `crates/bald/tests/audit34_reloc.rs::aarch64_plt32_out_of_range_goes_through_a_thunk_as_in_lld` | failing |
| A34-RELOC-02 | GNU mode accepts negative `R_AARCH64_ABS32`/`ABS16` values that GNU ld 2.42 (`complain_overflow_unsigned`) refuses | accepts-invalid (low) | `bald-output-apply-aarch64/src/lib.rs` `apply_with_mode` (ABS32/ABS16 arms) | `crates/bald-output-apply-aarch64/tests/audit34_gnu_abs_unsigned.rs::gnu_mode_refuses_negative_abs32_and_abs16` | failing |
