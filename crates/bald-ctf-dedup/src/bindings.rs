//! Named function prototypes vote by source type occurrence, independently of bindings.
use bald_ctf_types::{Binding, Dictionary, Partition};
use std::collections::{BTreeMap, HashMap};

pub type BindingShape = (u8, Option<usize>);
pub fn binding_class(binding: &Binding, partition: &Partition) -> Option<usize> {
    (binding.ty.0 != 0).then(|| partition.class_of[binding.ty.0 as usize - 1])
}
pub fn binding_conflicts<'a>(
    units: impl Iterator<Item = (&'a [(usize, Vec<u8>)], &'a Dictionary)> + Clone,
    partition: &Partition,
    private: &[bool],
) -> BTreeMap<Vec<u8>, BindingShape> {
    let mut votes: HashMap<(&[u8], usize), usize> = HashMap::new();
    for (names, _) in units.clone() {
        for (node, name) in names {
            if !name.is_empty() {
                *votes.entry((name, partition.class_of[*node])).or_default() += 1;
            }
        }
    }
    let mut seen: HashMap<Vec<u8>, BindingShape> = HashMap::new();
    let mut conflicts = BTreeMap::new();
    for (_, dictionary) in units {
        for (kind, bindings) in [(0, &dictionary.objects), (1, &dictionary.functions), (0, &dictionary.variables)] {
            for binding in bindings {
                let shape = (kind, binding_class(binding, partition));
                let first = seen.entry(binding.name.clone()).or_insert(shape);
                if *first == shape {
                    continue;
                }
                let score = |shape: BindingShape| {
                    shape.1.map_or((false, 0), |class| {
                        (
                            !private[class],
                            if shape.0 == 1 {
                                votes.get(&(binding.name.as_slice(), class)).copied().unwrap_or(0)
                            } else {
                                0
                            },
                        )
                    })
                };
                // Prototype popularity is chosen before checking whether its
                // type may live in the parent. A private winner does not make
                // a less popular public prototype eligible to replace it.
                let candidate = score(shape);
                let incumbent = score(*first);
                let prefer = if shape.0 == 1 && first.0 == 1 && (candidate.1 != 0 || incumbent.1 != 0) {
                    // Class IDs follow the first occurrence of any input type,
                    // including anonymous prototypes with no function binding.
                    candidate.1 > incumbent.1 || candidate.1 == incumbent.1 && shape.1 < first.1
                } else {
                    candidate > incumbent
                };
                if prefer {
                    *first = shape;
                }
                conflicts.insert(binding.name.clone(), *first);
            }
        }
    }
    conflicts
}
