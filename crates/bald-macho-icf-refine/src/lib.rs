use bald_macho_atoms::Folds;
use bald_macho_input::MachoObject;

use bald_macho_icf_types::equality::equivalent;
use bald_macho_icf_types::{Candidates, RefinementTarget, hash};

pub fn fold(objects: &[MachoObject], candidates: Candidates) -> Folds {
    fold_reusing(objects, candidates, None)
}
pub fn fold_reusing(
    objects: &[MachoObject],
    candidates: Candidates,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Folds {
    let Candidates {
        atoms,
        prepared,
        unwind,
    } = candidates;
    let mut folds = Folds::default();
    let has_plain = unwind.iter().any(|object| !object.plain.is_empty());
    let coarse = vec![0; atoms.len()];
    let (initial, _) = bald_icf_partition::partition(
        atoms.len(),
        |i| prepared[i].0,
        |a, b| {
            a == b
                || equivalent(
                    objects,
                    &coarse,
                    &unwind,
                    has_plain,
                    (atoms[a], atoms[b]),
                    (&prepared[a].1, &prepared[b].1),
                )
        },
    );
    // The exact initial partition is final when every dependency has a
    // static identity. Exception type-info imports commonly take this path.
    let dynamic = prepared.iter().any(|(_, targets)| {
        targets
            .iter()
            .any(|target| matches!(target, RefinementTarget::Candidate(_, _)))
    });
    let classes = if !dynamic {
        initial
    } else {
        bald_icf_partition::retained::refine(
            initial,
            |i| {
                prepared[i].1.iter().filter_map(|t| match t {
                    RefinementTarget::Candidate(id, _) => Some(*id),
                    RefinementTarget::Local(..)
                    | RefinementTarget::Name(_)
                    | RefinementTarget::Slot(_)
                    | RefinementTarget::Constant(_)
                    | RefinementTarget::Metadata(_)
                    | RefinementTarget::Missing => None,
                })
            },
            |i, classes| {
                prepared[i]
                    .1
                    .iter()
                    .fold(classes[i] as u64, |h, t| match t {
                        RefinementTarget::Candidate(id, _) => hash(h, classes[*id] as u64),
                        RefinementTarget::Local(..)
                        | RefinementTarget::Name(_)
                        | RefinementTarget::Slot(_)
                        | RefinementTarget::Constant(_)
                        | RefinementTarget::Metadata(_)
                        | RefinementTarget::Missing => h,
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
            reuse,
            "macho-icf-components",
        )
    };
    for (i, &representative) in classes.iter().enumerate() {
        if i != representative as usize {
            folds.insert(atoms[i], atoms[representative as usize]);
        }
    }
    folds
}
