//! Output-section coordinates at the current evaluation point.
use crate::{Env, SectionRef};

#[inline]
pub fn vma(env: &dyn Env, section: &SectionRef) -> u64 {
    env.section_ref(section).map_or(0, |(addr, _)| addr)
}
#[inline]
pub fn offset_end(
    env: &dyn Env,
    current_section: Option<&SectionRef>,
    section: &SectionRef,
) -> u64 {
    let (address, size) = env.section_ref(section).unwrap_or((0, 0));
    if current_section == Some(section) {
        return env.dot().wrapping_sub(address);
    }
    let (current, offset) = env.dot_provenance();
    if offset && current.as_ref() == Some(section) {
        0
    } else {
        size
    }
}
