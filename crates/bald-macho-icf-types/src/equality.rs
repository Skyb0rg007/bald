use crate::RefinementTarget;
use crate::metadata::ObjectUnwind;
use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;

/// Are two atoms equivalent, given the current classification?
///
/// Content and relocation metadata are compared in full: on Mach-O the addend
/// lives in the field, and masking it would fold instructions that differ
/// only in a register. Names compare by interned ID, candidate targets by
/// class, and other local targets by their full identity.
pub fn equivalent(
    objects: &[MachoObject],
    classes: &[u32],
    unwind: &[ObjectUnwind],
    has_plain: bool,
    atoms: (AtomId, AtomId),
    targets: (&[RefinementTarget], &[RefinementTarget]),
) -> bool {
    let (a, b) = atoms;
    let (left_targets, right_targets) = targets;
    let (ao, bo) = (&objects[a.object().index()], &objects[b.object().index()]);
    let (asec, bsec) = (
        &ao.sections[a.section().index()],
        &bo.sections[b.section().index()],
    );
    if asec.size != bsec.size
        || asec.flags != bsec.flags
        || asec.sectname != bsec.sectname
        || asec.segname != bsec.segname
        || ao.section_bytes(asec) != bo.section_bytes(bsec)
        || asec.relocs.len() != bsec.relocs.len()
    {
        return false;
    }
    if left_targets.len() != right_targets.len() {
        return false;
    }
    if has_plain
        && unwind[a.object().index()].plain(a.section().index())
            != unwind[b.object().index()].plain(b.section().index())
    {
        return false;
    }
    for (ra, rb) in asec.relocs.iter().zip(&bsec.relocs) {
        if ra.r_address != rb.r_address
            || ra.r_type() != rb.r_type()
            || ra.length() != rb.length()
            || ra.pcrel() != rb.pcrel()
            || ra.is_extern() != rb.is_extern()
        {
            return false;
        }
    }
    for (left, right) in left_targets.iter().zip(right_targets) {
        match (left, right) {
            (RefinementTarget::Candidate(x, ox), RefinementTarget::Candidate(y, oy))
                if ox == oy && classes[*x] == classes[*y] => {}
            (RefinementTarget::Local(x, ox), RefinementTarget::Local(y, oy))
                if a.object() == b.object() && x == y && ox == oy => {}
            (RefinementTarget::Name(x), RefinementTarget::Name(y)) if x == y => {}
            (RefinementTarget::Slot(x), RefinementTarget::Slot(y)) if x == y => {}
            (RefinementTarget::Constant(x), RefinementTarget::Constant(y)) if x == y => {}
            (RefinementTarget::Metadata(x), RefinementTarget::Metadata(y))
                if unwind[a.object().index()].exceptions.as_slice()[*x as usize].equivalent(
                    &unwind[b.object().index()].exceptions.as_slice()[*y as usize],
                    ao,
                    bo,
                ) => {}
            _ => return false,
        }
    }
    true
}
