# Audit 34 — UNWIND (unwind-table output)

ELF `.eh_frame` / `.eh_frame_hdr` / `.sframe` output of both personalities,
compared with GNU ld 2.42 (system) and 2.44 (cross build) and ld.lld 23.1.
Tests: `crates/bald/tests/audit34_unwind.rs` (need the `bald` binary,
`llvm-mc`, GNU `readelf`).

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-UNWIND-01 | GNU mode keeps zero-length FDEs (`pc_range` 0) in `.eh_frame`; GNU ld 2.42/2.44 remove them | wrong-output (low) | `crates/bald-eh-frame/src/lib.rs` `parse_records` | `audit34_unwind.rs::gnu_drops_zero_length_fdes` | fixed (baseline failed; final integrated regression passes) |
| A34-UNWIND-02 | GNU mode writes a datarel\|sdata8 `.eh_frame_hdr` table when an FDE is >2 GiB from the header; GNU ld fails ".eh_frame_hdr entry overflow" | wrong-output (accepts) | header table encoding choice (not personality-dependent) | `audit34_unwind.rs::gnu_refuses_eh_frame_hdr_entry_overflow` | fixed (baseline failed; final integrated regression passes) |
| A34-UNWIND-03 | GNU mode silently omits the header table for an unparseable `.eh_frame` (unknown augmentation, CIE version 2/4); GNU warns "error in x.o(.eh_frame); no .eh_frame_hdr table will be created" | missing diagnostic | `crates/bald-eh-frame/src/lib.rs` `collect_with_policy` (opaque path skips `plan`'s warning) | `audit34_unwind.rs::gnu_warns_when_eh_frame_cannot_be_parsed` | fixed (baseline failed; final integrated regression passes) |
| A34-UNWIND-04 | ld.lld mode rejects augmentation "zRX"; LLD 23 stops scanning at 'R' and links | rejection (low) | `crates/bald-eh-frame-read/src/augmentation.rs` `parse_cie_full` | `audit34_unwind.rs::lld_ignores_augmentation_after_r` | fixed (baseline failed; final integrated regression passes) |
| A34-UNWIND-05 | GNU mode accepts an absolute 4-byte FDE pc_begin (`R_X86_64_32`, encoding sdata4) in `-shared`/`-pie`, rewriting it PC-relative; GNU ld refuses the relocation | wrong-output (accepts) | `crates/bald-eh-frame/src/lib.rs` `parse_records` (`relative` for every absolute width) | `audit34_unwind.rs::gnu_refuses_absolute_32bit_fde_pointer_in_shared_object` | fixed (baseline failed; final integrated regression passes) |
| A34-UNWIND-06 | GNU mode accepts partially overlapping FDEs (only equal starts are refused); GNU ld fails ".eh_frame_hdr refers to overlapping FDEs" | wrong-output (accepts) | `crates/bald-layout-settle/src/unwind.rs` `count` | `audit34_unwind.rs::gnu_refuses_partially_overlapping_fdes` | fixed (baseline failed; final integrated regression passes) |
| A34-UNWIND-07 | ICF reuse cache carries fold decisions across personalities: after a GNU-mode link to the same output, an ld.lld-mode `--icf=all` folds LSDA sections LLD never folds (and the reverse loses GNU's fold) | wrong-output | `crates/bald-icf-reuse/src/proof.rs` `key` (no personality in the key; adding `context.relocations.binding.lld` should fix it) | `audit34_unwind.rs::icf_reuse_does_not_carry_folds_across_personalities` | fixed (baseline failed; final integrated regression passes) |
| A34-UNWIND-08 | GNU mode writes `.eh_frame_hdr` and `PT_GNU_EH_FRAME` when a script collects `.eh_frame` into another output name (`.myeh`); GNU ld 2.42/2.44 build the header only for an output `.eh_frame` (the statement stays empty and is dropped) | wrong-output (low) | GNU-mode header decision (bald-layout-unwind) | `audit34_unwind.rs::gnu_writes_no_eh_frame_hdr_for_a_renamed_eh_frame` | fixed (baseline failed; final integrated regression passes) |
| A34-UNWIND-09 | GNU mode `--gc-sections` roots every function an FDE names by a global symbol, so dead code is kept (and its undefined references fail the link); GNU ld 2.42/2.44 and LLD collect it | wrong-output | `crates/bald-gc-unwind/src/lib.rs` `arm_fdes_mode` (GNU `group_roots`) | `audit34_unwind.rs::gnu_gc_does_not_root_functions_named_by_fdes` | fixed (baseline failed; final integrated regression passes) |

| A34-UNWIND-10 | ld.lld mode `--icf=all` never folds empty function sections (clang `__builtin_unreachable` bodies); LLD folds them and drops their zero-length FDEs, so bald keeps zero-length FDEs whose one-row-per-address header entry hides the next function: `_Unwind_Backtrace` from it returns 2 frames (LLD: 7) | wrong-output (runtime) | `crates/bald-icf-candidates/src/lib.rs` `collect_candidates` (`sh_size == 0` skipped) | `audit34_unwind.rs::lld_icf_folds_empty_function_sections` | repaired separately after the incoming-main merge; exact regression and GNU/LLD reference FDE checks pass (outside the selected 66 baseline findings) |

## Repairs and validation — 2026-11-09

All nine original regressions and two adjacent cases pass. GNU collection now
prunes constant zero ranges while preserving relocation-computed ranges;
GNU header planning rejects entry overflow and full FDE interval overlap,
including local-symbol ranges. Unparseable GNU tables warn, narrow absolute
PIC fields retain normal relocation validation, and renamed frame outputs do
not create GNU headers. LLD stops its encoding scan at `R`. FDE references no
longer root GNU functions; personality-specific ICF reuse is covered separately.

The range replay runs only on cold, uncertain header layouts. The ordinary
writer allocates no range vector. Existing collector ownership fixtures now
use nonempty FDE ranges, preserving their original key/order assertions.
Forty-four affected library checks and an added augmentation-policy check pass;
selected Clippy checks pass. GNU ld 2.44 independently confirms the seven GNU
outcomes; LLD 23.1.1 confirms `zRX` acceptance. Performance qualification is
pending the integrated campaign; these functional checks do not claim it.
