use bald_elf_ppc64::{ThunkPolicy, thunk_parts};
use bald_reloc_scan_ppc64::calls::{CallSite, plan_call};
const THUNK_TOC: u64 = 0;
const THUNK_PCREL: u64 = 1;
const THUNK_SAVE_R2: u64 = 2;
const THUNK_FORCED: u64 = 2;
fn thunk_slots(at: u64, key: u64) -> u64 {
    bald_reloc_scan_ppc64::calls::thunk_slots(at, key, ThunkPolicy { toc: 0, power10: true, save_restore: None })
}
fn thunk_slots_bound(at: u64, key: u64) -> u64 {
    bald_reloc_scan_ppc64::calls::thunk_slots_bound(at, key, ThunkPolicy { toc: 0, power10: true, save_restore: None })
}

fn site(notoc: bool, st_other: u8, stubs: Option<(u64, u64)>) -> CallSite {
    CallSite { notoc, value: 0x1000, st_other, stubs }
}

#[test]
fn long_or_misaligned_thunks_take_two_slots() {
    let save = |target: u64| target | THUNK_SAVE_R2 | THUNK_FORCED;
    // The `b` sits 4 bytes in and reaches 32 MiB either way.
    assert_eq!(thunk_slots(0x1000, save(0x1004 + (1 << 25) - 4)), 1);
    assert_eq!(thunk_slots(0x1000, save(0x1004 + (1 << 25))), 2);
    assert_eq!(thunk_slots(0x1000 + (1 << 25), save(0x1004)), 1);
    assert_eq!(thunk_slots(0x1000 + (1 << 25), save(0x1000)), 2);
    // A `pla` may not start 4 bytes before a 64-byte boundary.
    assert_eq!(thunk_slots(0x103c, 0x9000 | THUNK_PCREL), 2);
    assert_eq!(thunk_slots(0x102c, 0x9000 | THUNK_PCREL), 1);
    assert_eq!(thunk_slots(0x103c, 0x9000 | THUNK_TOC), 1);
    // Planning reserves two wherever the exact answer could be two.
    for at in (0x1000..0x1100).step_by(4) {
        let key = 0x9000 | THUNK_PCREL;
        assert!(thunk_slots_bound(at, key) >= thunk_slots(at, key));
    }
    assert_eq!(thunk_slots_bound(0x1000, save(0x1000 + (1 << 23))), 2);
    assert_eq!(thunk_slots_bound(0x1000, save(0x1000 + (1 << 22))), 1);
    // A far target: the whole offset from r2, and std r2 before it.
    let far = 0x1000 + bald_elf_ppc64::FAR_THUNK;
    assert_eq!(thunk_slots(0x1000, far | THUNK_TOC), 2);
    assert_eq!(thunk_slots(0x1004, far | THUNK_TOC), 1);
    assert_eq!(thunk_slots(0x1000, save(far)), 3);
    for at in [0x1000, far / 2, far / 2 + 0x1000] {
        for key in [far | THUNK_TOC, save(far)] {
            assert!(thunk_slots_bound(at, key) >= thunk_slots(at, key));
        }
    }
}

#[test]
fn each_caller_and_callee_pair_gets_its_route() {
    // TOC -> TOC: local entry, nothing else.
    let plan = plan_call(site(false, 3 << 5, None)).unwrap();
    assert_eq!((plan.target, plan.restore_r2, plan.forced), (0x1008, false, None));
    // Stubs: the caller's kind picks one, and only TOC callers reload r2.
    let stubs = Some((0x2000, 0x3000));
    assert_eq!(plan_call(site(false, 0, stubs)).unwrap().target, 0x2000);
    assert!(plan_call(site(false, 0, stubs)).unwrap().restore_r2);
    assert_eq!(plan_call(site(true, 0, stubs)).unwrap().target, 0x3000);
    // Power10 -> TOC: a forced PC-relative thunk to the global entry.
    let plan = plan_call(site(true, 3 << 5, None)).unwrap();
    assert_eq!(thunk_parts(plan.forced.unwrap()), (0x1000, THUNK_PCREL));
    // TOC -> r2-clobbering: a forced save, and the caller reloads.
    let plan = plan_call(site(false, 1 << 5, None)).unwrap();
    assert_eq!(thunk_parts(plan.forced.unwrap()), (0x1000, THUNK_SAVE_R2));
    assert!(plan.restore_r2);
    // Power10 -> Power10: straight there.
    let plan = plan_call(site(true, 1 << 5, None)).unwrap();
    assert_eq!((plan.target, plan.forced), (0x1000, None));
    assert_eq!(plan.thunk_key(true), 0x1001);
    assert!(plan_call(site(false, 7 << 5, None)).is_none());
    // A hostile addend can leave the value anywhere: no overflow panic.
    let far = CallSite { value: u64::MAX - 3, ..site(false, 3 << 5, None) };
    assert_eq!(plan_call(far).unwrap().target, 4);
}

#[test]
fn exact_slots_cover_emitted_code_for_toc_overflow_and_both_stub_isas() {
    use bald_elf_ppc64::V2;
    use bald_output_plt_ppc64::thunk_code_with_policy_in;
    for addr in [0x1000u64, 0x103c, 0x2002001c, 0x52002001c] {
        for target in [0x10010000u64, 0x1004, 0x20010000, 0x520020000] {
            for toc in [0, 0x8000, 0x80008000, 0x520028040] {
                for power10 in [false, true] {
                    let policy = ThunkPolicy { toc, power10, save_restore: None };
                    for kind in [0, 1, 2] {
                        let key = target | kind;
                        let exact = bald_reloc_scan_ppc64::calls::thunk_slots(addr, key, policy);
                        let bound = bald_reloc_scan_ppc64::calls::thunk_slots_bound(addr, key, policy);
                        let (_, len) = thunk_code_with_policy_in::<V2>(addr, target, kind, policy);
                        assert_eq!(
                            exact * 16,
                            len as u64,
                            "addr={addr:x}, target={target:x}, TOC={toc:x}, kind={kind}, Power10={power10}"
                        );
                        assert!(bound >= exact);
                    }
                }
            }
        }
    }
}

#[test]
fn target_bits_do_not_change_thunk_kind() {
    for target in [0x1001, 0x1002, 0xffff_ffff_ffff_fffa] {
        for (notoc, other, expected_kind) in [(false, 0, 0), (true, 0, 1), (false, 32, 2)] {
            let plan = plan_call(CallSite { value: target, ..site(notoc, other, None) }).unwrap();
            let (address, kind) = thunk_parts(plan.thunk_key(notoc));
            assert_eq!(address, target & !3);
            assert_eq!(kind, expected_kind);
        }
    }
}

#[test]
fn power10_bound_survives_preceding_island_growth() {
    for planned in (0x1000..0x1040).step_by(4) {
        let bound = thunk_slots_bound(planned, 0x9001);
        for grown in (planned..planned + 64).step_by(4) {
            assert!(bound >= thunk_slots(grown, 0x9001));
        }
    }
}

#[test]
fn a_rewritten_marker_drops_only_its_own_call_once() {
    use bald_elf_ppc64::{R_PPC64_TLSGD, R_PPC64_TLSLD};
    use bald_reloc_scan_ppc64::RelaxedCall;
    let mut call = RelaxedCall::default();
    // A shared library keeps the sequence: its call stays.
    call.marker(R_PPC64_TLSGD, 0x10, true, false, || true);
    assert!(!call.take(0x10));
    // An executable rewrites it; a Power10 marker sits one byte on.
    call.marker(R_PPC64_TLSLD, 0x21, false, false, || true);
    assert!(!call.take(0x24));
    assert!(call.take(0x20));
    // The mark is spent: a later call at the same place is a call.
    assert!(!call.take(0x20));
    // Without markers throughout the section nothing is rewritten.
    call.marker(R_PPC64_TLSGD, 0x30, false, true, || false);
    assert!(!call.take(0x30));
}

#[test]
fn copied_helpers_reserve_every_instruction_without_distance_or_alignment_slack() {
    use bald_output_plt_ppc64::copied_helper_len;
    use bald_reloc_scan_ppc64::calls::{thunk_slots, thunk_slots_bound};
    for base in [0x4000, 0xffff_ffff_ffff_f000] {
        for power10 in [false, true] {
            let policy = ThunkPolicy { toc: 0, power10, save_restore: Some(base) };
            for offset in (0..720).step_by(4) {
                for kind in [0, 1, 2, 3] {
                    let key = (base + offset) | kind;
                    let (target, decoded_kind) = thunk_parts(key);
                    let len = copied_helper_len(target, decoded_kind, policy).unwrap() as u64;
                    for at in [0x1000, 0x103c, 0x20_0000_0000] {
                        assert_eq!(thunk_slots(at, key, policy), len.div_ceil(16));
                        assert_eq!(thunk_slots_bound(at, key, policy), len.div_ceil(16));
                    }
                }
            }
        }
    }
}
