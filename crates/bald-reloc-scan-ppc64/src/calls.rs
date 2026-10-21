//! Where a ppc64 `bl` goes, decided once for the thunk planner and the
//! apply pass, which must agree on it.
//!
//! A caller is either TOC code (`R_PPC64_REL24`: r2 holds this module's TOC
//! pointer, and a `nop` after the call is there for restoring it) or
//! Power10 code (`R_PPC64_REL24_NOTOC`: r2 means nothing, and there is no
//! `nop`). A callee's st_other says which it expects. Most pairs branch
//! straight to the callee; two need a thunk however near the callee is:
//!
//! * Power10 code calling a function that uses the TOC must enter it at its
//!   global entry with r12 holding that address, so the callee can derive
//!   r2 from it: `pla r12, callee@pcrel; mtctr r12; bctr`.
//! * TOC code calling a function that may clobber r2 (local entry 1) must
//!   have r2 saved first: `std r2, 24(r1); b callee`, and the caller's
//!   `nop` restores it.
//!
//! And any call whose target is out of the 32 MiB reach of `bl` goes through
//! a long branch: `addis r12, r2, x@toc@ha; addi r12, r12, x@toc@l; mtctr
//! r12; bctr` from TOC code, the `pla` form from Power10 code.

use bald_elf_ppc64::{local_entry_offset, preserves_r2, thunk_parts, uses_toc};

/// A thunk's shape, in the low bits of its key (targets are 4-byte aligned).
const THUNK_TOC: u64 = 0;
const THUNK_PCREL: u64 = 1;
const THUNK_SAVE_R2: u64 = 2;
/// Forced PC-relative and r2-saving thunks use the upper of the two tag bits.
const THUNK_FORCED: u64 = 2;

/// What one call site is, from the caller's relocation and the callee.
#[derive(Clone, Copy)]
pub struct CallSite {
    /// `R_PPC64_REL24_NOTOC`: a Power10 caller.
    pub notoc: bool,
    /// The callee's address plus the addend (its global entry).
    pub value: u64,
    /// The callee's st_other (its local-entry bits), zero for a section.
    pub st_other: u8,
    /// A PLT or IFUNC call stub (the TOC caller's one, then the Power10
    /// caller's) when the call leaves this module or its target is picked
    /// at run time.
    pub stubs: Option<(u64, u64)>,
}

/// Where a call branches and what else it needs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CallPlan {
    pub target: u64,
    /// The caller's `nop` becomes `ld r2, 24(r1)`.
    pub restore_r2: bool,
    /// The key of the thunk the call needs at any distance.
    pub forced: Option<u64>,
}

impl CallPlan {
    /// The key of the thunk this call takes if its target is out of reach.
    #[inline]
    pub fn thunk_key(self, notoc: bool) -> u64 {
        self.forced
            .unwrap_or(self.target | if notoc { THUNK_PCREL } else { THUNK_TOC })
    }
}

/// The 16-byte thunk slots the thunk `key` at `at` takes. Two for an
/// r2-saving thunk whose `b` cannot reach (it reaches through r2 instead),
/// for a Power10 thunk whose `pla` would cross a 64-byte boundary, which a
/// prefixed instruction may not (a `nop` moves it past), and for a TOC
/// caller's thunk to a far target (`thunk_is_far`), which builds the whole
/// 64-bit offset from r2; three for an r2-saving one to a far target. One
/// otherwise.
#[inline]
pub fn thunk_slots(at: u64, key: u64) -> u64 {
    let (target, kind) = thunk_parts(key);
    let far = bald_elf_ppc64::thunk_is_far(at, target);
    match kind {
        THUNK_SAVE_R2 if far => 3,
        THUNK_SAVE_R2 => 1 + u64::from(!bald_elf_ppc64::save_r2_branch_reaches(at, target)),
        THUNK_PCREL => 1 + u64::from(at % 64 == 60),
        _ => 1 + u64::from(far),
    }
}

/// `thunk_slots` for planning, from a group's address before the islands
/// around it grow. An r2-saving thunk takes two whenever the distance could
/// still reach the `b`'s 32 MiB limit: a quarter of it leaves room for the
/// group's own entries and every island that can come between the thunk and
/// its target. A Power10 thunk takes two in a group whose slots can fall at
/// 60 mod 64: every slot is a multiple of 16 bytes, so only a group at 12
/// mod 16 has any. And a thunk is planned as far from half the far
/// distance: the islands cannot close the other half.
#[inline]
pub fn thunk_slots_bound(at: u64, key: u64) -> u64 {
    let (target, kind) = thunk_parts(key);
    let far = at.abs_diff(target) >= bald_elf_ppc64::FAR_THUNK / 2;
    match kind {
        THUNK_SAVE_R2 if far => 3,
        THUNK_SAVE_R2 => 1 + u64::from(at.abs_diff(target) >= 1 << 23),
        THUNK_PCREL => 1 + u64::from(at % 16 == 12),
        _ => 1 + u64::from(far),
    }
}

/// Decide a call; `None` when the callee's local-entry field is the reserved
/// value 7.
pub fn plan_call(site: CallSite) -> Option<CallPlan> {
    if let Some((toc_stub, notoc_stub)) = site.stubs {
        return Some(if site.notoc {
            CallPlan {
                target: notoc_stub,
                restore_r2: false,
                forced: None,
            }
        } else {
            CallPlan {
                target: toc_stub,
                restore_r2: true,
                forced: None,
            }
        });
    }
    let local = local_entry_offset(site.st_other)?;
    Some(if site.notoc && uses_toc(site.st_other) {
        CallPlan {
            target: site.value,
            restore_r2: false,
            forced: Some(site.value | THUNK_PCREL | THUNK_FORCED),
        }
    } else if !site.notoc && !preserves_r2(site.st_other) {
        CallPlan {
            target: site.value,
            restore_r2: true,
            forced: Some(site.value | THUNK_SAVE_R2 | THUNK_FORCED),
        }
    } else {
        CallPlan {
            target: site.value.wrapping_add(local),
            restore_r2: false,
            forced: None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(notoc: bool, st_other: u8, stubs: Option<(u64, u64)>) -> CallSite {
        CallSite {
            notoc,
            value: 0x1000,
            st_other,
            stubs,
        }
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
        assert_eq!(
            (plan.target, plan.restore_r2, plan.forced),
            (0x1008, false, None)
        );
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
        let far = CallSite {
            value: u64::MAX - 3,
            ..site(false, 3 << 5, None)
        };
        assert_eq!(plan_call(far).unwrap().target, 4);
    }
}
