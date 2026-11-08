//! Shared native/IR member selection and Objective-C read priorities.
use bald_macho_names::NameId;
use rustc_hash::{FxHashMap, FxHashSet};
#[derive(Default)]
pub struct Symbols {
    pub defined: Vec<NameId>,
    pub undefined: Vec<NameId>,
}
// Specialize force-load policy so ordinary scans avoid per-member ObjC checks.
pub fn select<const OBJC: bool, S: std::hash::BuildHasher + Default>(
    symbols: &[Symbols],
    positions: &[((usize, usize), usize)],
    forced: &[u8],
    providers: &FxHashMap<NameId, usize>,
    live: &mut bald_archive_providers::SymbolState<NameId, S>,
) -> Vec<bool> {
    let mut selected = vec![false; symbols.len()];
    loop {
        let mut progress = false;
        let mut start = 0;
        while start < positions.len() {
            let end = start + positions[start..].partition_point(|&(position, _)| position.0 == positions[start].0.0);
            // Force categories in this archive before considering any lazy member.
            for force in [true, false] {
                if force && !OBJC {
                    continue;
                }
                for &(_, index) in &positions[start..end] {
                    let symbols = &symbols[index];
                    if selected[index]
                        || if force {
                            forced[index] == 0
                        } else {
                            !symbols.defined.iter().any(|name| {
                                providers.get(name) == Some(&index)
                                    && live.references().contains(name)
                                    && !live.is_defined(name)
                            })
                        }
                    {
                        continue;
                    }
                    selected[index] = true;
                    progress = true;
                    live.add_definitions(symbols.defined.iter().copied());
                    for &name in &symbols.undefined {
                        live.reference(name);
                    }
                }
            }
            start = end;
        }
        if !progress {
            break;
        }
    }
    selected
}

/// Rewrite only -ObjC archive ranks: classes are read before categories.
pub fn classes_first(state: &mut bald_macho_load_types::LoadedState<'_>, bitcode: Vec<(usize, bool)>) {
    let Some(order) = &mut state.input_order else { return };
    let groups: FxHashSet<_> = bitcode.iter().filter_map(|(data, _)| order.get(data).map(|p| p.0)).collect();
    let mut classes: FxHashSet<_> = bitcode.into_iter().filter_map(|(data, class)| class.then_some(data)).collect();
    for object in &state.objects {
        let data = object.data.as_ptr() as usize;
        if order.get(&data).is_some_and(|p| groups.contains(&p.0)) && super::has_objc_class(object) {
            classes.insert(data);
        }
    }
    // Retain each phase's original member rank without sorting the map.
    const AFTER_CLASSES: usize = 1usize << (usize::BITS - 1);
    for (&data, position) in order.iter_mut() {
        if groups.contains(&position.0) {
            position.1 = (position.1 & !AFTER_CLASSES) | if classes.contains(&data) { 0 } else { AFTER_CLASSES };
        }
    }
}
