use bald_macho_atoms::Folds;
use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;

use bald_macho_icf_types::{Candidates, RefinementTarget, hash};

fn same_metadata(
    a: &bald_macho_input::MachoSection,
    b: &bald_macho_input::MachoSection,
    ao: &MachoObject,
    bo: &MachoObject,
) -> bool {
    a.size == b.size
        && a.flags == b.flags
        && a.sectname == b.sectname
        && a.segname == b.segname
        && ao.section_bytes(a) == bo.section_bytes(b)
        && a.relocs.len() == b.relocs.len()
        && a.relocs.iter().zip(&b.relocs).all(|(a, b)| {
            a.r_address == b.r_address
                && a.r_type() == b.r_type()
                && a.length() == b.length()
                && a.pcrel() == b.pcrel()
                && a.is_extern() == b.is_extern()
        })
}

/// Are two atoms equivalent, given the current classification?
///
/// Content and relocation metadata are compared in full: on Mach-O the addend
/// lives in the field, and masking it would fold instructions that differ
/// only in a register. Names compare by interned ID, candidate targets by
/// class, and other local targets by their full identity.
fn equivalent(
    objects: &[MachoObject],
    classes: &[u32],
    a: AtomId,
    b: AtomId,
    left_targets: &[RefinementTarget],
    right_targets: &[RefinementTarget],
) -> bool {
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
        || left_targets.len() != right_targets.len()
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
            (RefinementTarget::Constant(x), RefinementTarget::Constant(y)) if x == y => {}
            (RefinementTarget::Bytes(x), RefinementTarget::Bytes(y))
                if same_metadata(&ao.sections[x.index()], &bo.sections[y.index()], ao, bo) => {}
            _ => return false,
        }
    }
    true
}

pub fn fold(objects: &[MachoObject], candidates: Candidates) -> Folds {
    let Candidates { atoms, prepared } = candidates;
    let mut folds = Folds::default();
    let coarse = vec![0; atoms.len()];
    let (initial, _) = bald_icf_partition::partition(
        atoms.len(),
        |i| prepared[i].0,
        |a, b| {
            a == b
                || equivalent(
                    objects,
                    &coarse,
                    atoms[a],
                    atoms[b],
                    &prepared[a].1,
                    &prepared[b].1,
                )
        },
    );
    let classes = bald_icf_partition::refine_classes(
        initial,
        |i| {
            prepared[i].1.iter().filter_map(|t| match t {
                RefinementTarget::Candidate(id, _) => Some(*id),
                _ => None,
            })
        },
        |i, classes| {
            prepared[i]
                .1
                .iter()
                .fold(classes[i] as u64, |h, t| match t {
                    RefinementTarget::Candidate(id, _) => hash(h, classes[*id] as u64),
                    _ => h,
                })
        },
        |a, b, classes| {
            prepared[a].1.iter().zip(&prepared[b].1).all(|(a, b)| {
                match (a, b) {
                    (RefinementTarget::Candidate(a, _), RefinementTarget::Candidate(b, _)) => {
                        classes[*a] == classes[*b]
                    }
                    _ => true, // Static target identities already share an exact partition.
                }
            })
        },
    );
    for (i, &representative) in classes.iter().enumerate() {
        if i != representative as usize {
            folds.insert(atoms[i], atoms[representative as usize]);
        }
    }
    folds
}
