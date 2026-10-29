use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_parallel_write::UninitVec;
use bald_pe_comdat::Comdat;
use bald_pe_icf_types::{Candidates, Target};
use bald_pe_section_gc::gc;
use bald_pe_write_types::InputSectionRef;
use rayon::prelude::*;
pub fn resolve<'a>(
    objects: &'a [CoffObject<'a>],
    roles: &[Vec<Option<Comdat<'a>>>],
    kept: &[Vec<bool>],
    shared_definitions: Option<gc::Definitions<'a>>,
    candidates: &mut Candidates<'a>,
    phase: &mut dyn FnMut(&str),
    command_absolute_values: &[u64],
) -> Vec<Target<'a>> {
    let Candidates {
        ids,
        nodes,
        classes,
        ..
    } = candidates;
    // Initial singleton classes can never fold or change representative.
    // Their outgoing relocations cannot influence another class, so resolve
    // targets only for candidates that still need an exact refinement pass.
    let mut sizes = vec![0u32; nodes.len()];
    for &class in classes.iter() {
        sizes[class as usize] += 1;
    }
    let mut target_count = 0;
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
    let mut definitions = if let Some(shared) = shared_definitions {
        let definitions = shared.into_icf(kept, |definition| match definition {
            gc::Definition::Section(input, value) => section_target(input, value),
            gc::Definition::Absolute(value) => Target::Absolute(value),
            gc::Definition::Common | gc::Definition::Alternatives(_) => {
                unreachable!("shared ICF map contains only live sections and absolutes")
            }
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
                            // A section past the table is malformed input,
                            // which relocation resolution reports.
                            if !kept[oi].get(si).copied().unwrap_or(false)
                                || roles[oi][si].is_some_and(|role| {
                                    role.replaces_name(object.symbol_name(symbol))
                                })
                                || object.is_droppable_section(si)
                            {
                                return None;
                            }
                            section_target(
                                InputSectionRef::from_indices_unchecked(oi, si),
                                symbol.value,
                            )
                        } else if symbol.section_number == IMAGE_SYM_ABSOLUTE {
                            Target::Absolute(u64::from(symbol.value))
                        } else {
                            return None;
                        };
                        Some((object.symbol_name(symbol), target))
                    })
                    .collect()
            })
            .collect();
        let definitions =
            bald_pe_names::names::NameMap::from_groups(&definition_groups, |old, new| {
                if matches!(old, Target::Absolute(_)) && !matches!(new, Target::Absolute(_)) {
                    *old = new;
                }
            });
        drop(definition_groups);
        definitions
    };
    phase("pe-icf-definitions");
    // A command absolute replaces native bindings, and repeated values keep
    // their last definition. The COFF carrier's low word is never its identity.
    let mut overrides_inputs = false;
    if let Some(command) = objects.first().filter(|object| object.name == "<defsym>") {
        for (index, symbol) in command.symbols.iter().enumerate() {
            let name = command.symbol_name(symbol);
            let value = command_absolute_values
                .get(index)
                .copied()
                .unwrap_or(u64::from(symbol.value));
            let target = Target::Absolute(value);
            if definitions.get(name) != Some(&target) {
                overrides_inputs |= matches!(
                    definitions.get(name),
                    Some(Target::Section(..) | Target::Candidate(..))
                );
                definitions.insert(name, target);
            }
        }
    }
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
                // Malformed indices, which relocation resolution reports,
                // name nothing.
                let Some(symbol) = object.symbols.get(reloc.symbol.index()) else {
                    return Target::Name(b"");
                };
                if symbol.section_number > 0 {
                    if overrides_inputs
                        && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && let Some(target @ Target::Absolute(_)) =
                            definitions.get(object.symbol_name(symbol))
                    {
                        return *target;
                    }
                    let si = symbol.section_number as usize - 1;
                    // Match relocation resolution's object-local definition first.
                    if kept[oi].get(si).copied().unwrap_or(false)
                        && !(symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                            && roles[oi][si]
                                .is_some_and(|role| role.replaces_name(object.symbol_name(symbol))))
                        && !object.is_droppable_section(si)
                    {
                        return section_target(
                            InputSectionRef::from_indices_unchecked(oi, si),
                            symbol.value,
                        );
                    }
                } else if symbol.section_number == IMAGE_SYM_ABSOLUTE
                    && symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL
                {
                    return Target::Absolute(u64::from(symbol.value));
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
                    && fallback.section_number == IMAGE_SYM_ABSOLUTE
                {
                    return Target::Absolute(u64::from(fallback.value));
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
    targets
}
