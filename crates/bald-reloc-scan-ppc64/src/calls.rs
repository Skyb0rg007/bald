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
        self.forced.unwrap_or((self.target & !3) | if notoc { THUNK_PCREL } else { THUNK_TOC })
    }
}

/// Bytes copied for a generated helper, preserving its special register contract.
pub fn save_restore_len(key: u64, policy: bald_elf_ppc64::ThunkPolicy) -> Option<u64> {
    let (target, kind) = thunk_parts(key);
    let body = bald_ppc64_save_restore::routine(target, policy.save_restore)?;
    Some(body.byte_len() as u64 + 4 * u64::from(kind == THUNK_SAVE_R2))
}

/// The 16-byte thunk slots the thunk `key` at `at` takes. Two for an
/// r2-saving thunk whose `b` cannot reach (it reaches through r2 instead),
/// for a Power10 thunk whose `pla` would cross a 64-byte boundary, which a
/// prefixed instruction may not (a `nop` moves it past), and for a TOC
/// caller's thunk to a far target (`thunk_is_far`), which builds the whole
/// 64-bit offset from r2; three for an r2-saving one to a far target. One
/// otherwise.
#[inline]
pub fn thunk_slots(at: u64, key: u64, policy: bald_elf_ppc64::ThunkPolicy) -> u64 {
    if let Some(len) = save_restore_len(key, policy) {
        return len.div_ceil(16);
    }
    let (target, kind) = thunk_parts(key);
    let far =
        bald_elf_ppc64::thunk_is_far(at, target) || !bald_elf_ppc64::fits_ha(target.wrapping_sub(policy.toc) as i64);
    match kind {
        THUNK_SAVE_R2 if bald_elf_ppc64::save_r2_branch_reaches(at, target) => 1,
        THUNK_SAVE_R2 if far => 3,
        THUNK_SAVE_R2 => 1 + u64::from(!bald_elf_ppc64::save_r2_branch_reaches(at, target)),
        THUNK_PCREL if !policy.power10 => {
            2 + u64::from(!bald_elf_ppc64::fits_ha(target.wrapping_sub(at.wrapping_add(8)) as i64))
        }
        THUNK_PCREL => 1 + u64::from(at % 64 == 60),
        _ => 1 + u64::from(far),
    }
}

/// `thunk_slots` for planning, from a group's address before the islands
/// around it grow. An r2-saving thunk takes two whenever the distance could
/// still reach the `b`'s 32 MiB limit: a quarter of it leaves room for the
/// group's own entries and every island that can come between the thunk and
/// its target. A Power10 thunk reserves two slots because earlier islands can move
/// its prefixed instruction to 60 mod 64. And a thunk is planned as far from half the far
/// distance: the islands cannot close the other half.
#[inline]
pub fn thunk_slots_bound(at: u64, key: u64, policy: bald_elf_ppc64::ThunkPolicy) -> u64 {
    if let Some(len) = save_restore_len(key, policy) {
        return len.div_ceil(16);
    }
    let (target, kind) = thunk_parts(key);
    let far = at.abs_diff(target) >= bald_elf_ppc64::FAR_THUNK / 2 || target.abs_diff(policy.toc) >= 1 << 30;
    match kind {
        THUNK_SAVE_R2 if far => 3,
        THUNK_SAVE_R2 => 1 + u64::from(at.abs_diff(target) >= 1 << 23),
        THUNK_PCREL if !policy.power10 => 3,
        THUNK_PCREL => 2,
        _ => 1 + u64::from(far),
    }
}

/// Decide a call; `None` when the callee's local-entry field is the reserved
/// value 7.
pub fn plan_call(site: CallSite) -> Option<CallPlan> {
    if let Some((toc_stub, notoc_stub)) = site.stubs {
        return Some(if site.notoc {
            CallPlan { target: notoc_stub, restore_r2: false, forced: None }
        } else {
            CallPlan { target: toc_stub, restore_r2: true, forced: None }
        });
    }
    let local = local_entry_offset(site.st_other)?;
    Some(if site.notoc && uses_toc(site.st_other) {
        CallPlan { target: site.value, restore_r2: false, forced: Some((site.value & !3) | THUNK_PCREL | THUNK_FORCED) }
    } else if !site.notoc && !preserves_r2(site.st_other) {
        CallPlan {
            target: site.value,
            restore_r2: true,
            forced: Some((site.value & !3) | THUNK_SAVE_R2 | THUNK_FORCED),
        }
    } else {
        CallPlan { target: site.value.wrapping_add(local), restore_r2: false, forced: None }
    })
}
