//! Exact partition refinement for PE identical COMDAT folding.
//!
//! Hashes only select comparison buckets: bytes, relocations, and associated
//! metadata are always compared before sections share a physical placement.
use std::hash::{Hash, Hasher};

use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SCN_MEM_EXECUTE;
use bald_coff_types::IMAGE_SCN_MEM_WRITE;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use bald_icf_partition::{partition, refine_classes};
use bald_parallel_write::UninitVec;
use bald_pe_comdat::Comdat;
use bald_pe_write_types::InputSectionRef;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Target<'a> {
    Candidate(u32, u32),
    Section(InputSectionRef, u32),
    Absolute(u32),
    Name(&'a [u8]),
}

impl Target<'_> {
    fn refined(self, classes: &[u32]) -> Self {
        match self {
            Self::Candidate(node, value) => Self::Candidate(classes[node as usize], value),
            other => other,
        }
    }
}

struct Node<'a> {
    input: InputSectionRef,
    targets: std::ops::Range<usize>,
    children: Vec<Target<'a>>,
}

fn eligible(object: &CoffObject<'_>, si: usize, role: &Option<Comdat<'_>>) -> bool {
    let chars = object.sections[si].characteristics;
    if role.is_none() || object.is_droppable_section(si) || chars & IMAGE_SCN_MEM_WRITE != 0 {
        return false;
    }
    // /OPT:ICF permits function address equality. Other read-only data can have
    // significant addresses, so only unwind metadata and vtables qualify here.
    chars & IMAGE_SCN_MEM_EXECUTE != 0
        || matches!(object.section_name_at(si), b".pdata" | b".xdata")
        || matches!(role, Some(Comdat::Leader { key, .. }) if key.starts_with(b"??_7") || key.starts_with(b"_ZTV"))
}

pub fn fold<'a>(
    objects: &'a [CoffObject<'a>],
    roles: &[Vec<Option<Comdat<'a>>>],
    kept: &[Vec<bool>],
    shared_definitions: Option<super::gc::Definitions<'a>>,
    unique: Option<&[Vec<bool>]>,
    phase: &mut dyn FnMut(&str),
) -> FxHashMap<InputSectionRef, InputSectionRef> {
    let mut ids: Vec<Vec<u32>> = objects
        .iter()
        .map(|o| vec![u32::MAX; o.sections.len()])
        .collect();
    let mut nodes = Vec::new();
    let mut target_count = 0usize;
    for (oi, object) in objects.iter().enumerate() {
        for si in 0..object.sections.len() {
            if kept[oi][si]
                && unique.is_none_or(|unique| !unique[oi][si])
                && eligible(object, si, &roles[oi][si])
            {
                ids[oi][si] = u32::try_from(nodes.len()).expect("too many PE ICF candidates");
                let target_end = target_count
                    .checked_add(object.relocs(si).len())
                    .expect("too many PE ICF relocations");
                nodes.push(Node {
                    input: InputSectionRef::from_indices_unchecked(oi, si),
                    targets: target_count..target_end,
                    children: Vec::new(),
                });
                target_count = target_end;
            }
        }
    }
    if nodes.len() < 2 {
        return FxHashMap::default();
    }
    let base = |i: usize| {
        let input = nodes[i].input;
        let object = &objects[input.object().index()];
        let si = input.section().index();
        let header = &object.sections[si];
        (
            object.header.machine,
            object.section_name_at(si),
            header.characteristics,
            header.virtual_size,
            header.size_of_raw_data,
            object.section_data(header),
        )
    };
    let relocs = |i: usize| {
        let input = nodes[i].input;
        objects[input.object().index()]
            .relocs(input.section().index())
            .map(|r| (r.virtual_address, r.rtype))
    };
    let (classes, class_count) = partition(
        nodes.len(),
        |i| {
            let mut h = FxHasher::default();
            base(i).hash(&mut h);
            for r in relocs(i) {
                r.hash(&mut h);
            }
            h.finish()
        },
        |a, b| base(a) == base(b) && relocs(a).eq(relocs(b)),
    );
    phase("pe-icf-base");
    if class_count == nodes.len() {
        return FxHashMap::default();
    }
    // Initial singleton classes can never fold or change representative.
    // Their outgoing relocations cannot influence another class, so resolve
    // targets only for candidates that still need an exact refinement pass.
    let mut sizes = vec![0u32; nodes.len()];
    for &class in &classes {
        sizes[class as usize] += 1;
    }
    target_count = 0;
    for (index, node) in nodes.iter_mut().enumerate() {
        let count = if sizes[classes[index] as usize] > 1 {
            node.targets.len()
        } else {
            0
        };
        node.targets = target_count..target_count + count;
        target_count += count;
    }
    let section_target = |input: InputSectionRef, value| {
        let id = ids[input.object().index()][input.section().index()];
        if id == u32::MAX {
            Target::Section(input, value)
        } else {
            Target::Candidate(id, value)
        }
    };
    let definitions = if let Some(shared) = shared_definitions {
        let definitions = shared.into_icf(kept, |definition| match definition {
            super::gc::Definition::Section(input, value) => section_target(input, value),
            super::gc::Definition::Absolute(value) => Target::Absolute(value),
            _ => unreachable!("shared ICF map contains only live sections and absolutes"),
        });
        phase("pe-icf-reused-definitions");
        definitions
    } else {
        let definition_groups: Vec<Vec<_>> = objects
            .par_iter()
            .enumerate()
            .map(|(oi, object)| {
                object
                    .symbols
                    .iter()
                    .filter_map(|symbol| {
                        if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                            return None;
                        }
                        let target = if symbol.section_number > 0 {
                            let si = symbol.section_number as usize - 1;
                            if !kept[oi][si] || object.is_droppable_section(si) {
                                return None;
                            }
                            section_target(
                                InputSectionRef::from_indices_unchecked(oi, si),
                                symbol.value,
                            )
                        } else if symbol.section_number == -1 {
                            Target::Absolute(symbol.value)
                        } else {
                            return None;
                        };
                        Some((object.symbol_name(symbol), target))
                    })
                    .collect()
            })
            .collect();
        let definitions =
            bald_pe_names::names::NameMap::from_groups(&definition_groups, |_, _| {});
        drop(definition_groups);
        definitions
    };
    phase("pe-icf-definitions");
    let mut targets = UninitVec::new(target_count);
    let writer = targets.writer();
    nodes
        .par_iter()
        .with_min_len(256)
        .filter(|node| !node.targets.is_empty())
        .for_each(|node| {
            let oi = node.input.object().index();
            let object = &objects[oi];
            let resolved = object.relocs(node.input.section().index()).map(|reloc| {
                let symbol = &object.symbols[reloc.symbol.index()];
                if symbol.section_number > 0 {
                    let si = symbol.section_number as usize - 1;
                    // Match relocation resolution's object-local definition first.
                    if kept[oi][si] && !object.is_droppable_section(si) {
                        return section_target(
                            InputSectionRef::from_indices_unchecked(oi, si),
                            symbol.value,
                        );
                    }
                } else if symbol.section_number == -1 {
                    return Target::Absolute(symbol.value);
                }
                let name = object.symbol_name(symbol);
                if let Some(&target) = definitions.get(name) {
                    return target;
                }
                // A weak name may have a different absolute fallback in each
                // object, even when its external spelling is identical.
                if let Some(fallback) = object
                    .weak_fallback_index(reloc.symbol)
                    .and_then(|id| object.symbols.get(id.index()))
                    && fallback.section_number == -1
                {
                    return Target::Absolute(fallback.value);
                }
                Target::Name(name)
            });
            for (index, target) in resolved.enumerate() {
                // SAFETY: checked prefix sums assign one range per node; the
                // immutable relocation iterator initializes every slot exactly once.
                unsafe { writer.write(node.targets.start + index, target) };
            }
        });
    // SAFETY: each relocation range has been initialized above.
    let targets = unsafe { targets.assume_init() };
    drop(definitions);
    phase("pe-icf-relocations");

    for (oi, object_roles) in roles.iter().enumerate() {
        for (si, role) in object_roles.iter().enumerate() {
            let Some(Comdat::Associative { parent }) = role else {
                continue;
            };
            let parent_id = ids[oi][parent.index()];
            let name = objects[oi].section_name_at(si);
            if parent_id == u32::MAX
                || sizes[classes[parent_id as usize] as usize] == 1
                || !kept[oi][si]
                || objects[oi].is_droppable_section(si)
                || matches!(name, b".gfids$y" | b".giats$y" | b".gljmp$y")
            {
                continue;
            }
            nodes[parent_id as usize].children.push(section_target(
                InputSectionRef::from_indices_unchecked(oi, si),
                0,
            ));
        }
    }
    drop(sizes);
    phase("pe-icf-targets");
    let classes = refine_classes(
        classes,
        |i| {
            targets[nodes[i].targets.clone()]
                .iter()
                .chain(&nodes[i].children)
                .filter_map(|target| match target {
                    Target::Candidate(node, _) => Some(*node as usize),
                    _ => None,
                })
        },
        |i, classes| {
            let mut h = FxHasher::default();
            classes[i].hash(&mut h);
            for target in &targets[nodes[i].targets.clone()] {
                target.refined(classes).hash(&mut h);
            }
            nodes[i].children.len().hash(&mut h);
            for child in &nodes[i].children {
                child.refined(classes).hash(&mut h);
            }
            h.finish()
        },
        |a, b, classes| {
            classes[a] == classes[b]
                && targets[nodes[a].targets.clone()]
                    .iter()
                    .map(|t| t.refined(classes))
                    .eq(targets[nodes[b].targets.clone()]
                        .iter()
                        .map(|t| t.refined(classes)))
                && nodes[a]
                    .children
                    .iter()
                    .map(|t| t.refined(classes))
                    .eq(nodes[b].children.iter().map(|t| t.refined(classes)))
        },
    );
    phase("pe-icf-refine");
    nodes
        .iter()
        .enumerate()
        .filter_map(|(i, node)| {
            let representative = nodes[classes[i] as usize].input;
            (node.input != representative).then_some((node.input, representative))
        })
        .collect()
}
