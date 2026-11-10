//! Update automatically weak library loads when new imports require them.
use bald_macho_incr_image::{image::OutputImage, overlay::Overlay};
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::StateView;
use rustc_hash::FxHashMap;

pub(crate) type Source<'a, 'link> =
    (&'a bald_input_load::InputContext<'link>, &'a crate::DylibSearch<'a>, &'a FxHashMap<String, i64>);

pub fn rewrite(
    source: Source<'_, '_>,
    image: &OutputImage,
    state: &StateView<'_>,
    mini: &Mini,
    deltas: &FxHashMap<usize, (i64, i64)>,
    overlay: &mut Overlay<'_, '_>,
    added_optional: &[u32],
) -> Result<Vec<u32>, String> {
    let mut optional: FxHashMap<i64, (bool, bool)> = state
        .optional_dylibs()
        .chain(added_optional.iter().copied())
        .map(|ordinal| (i64::from(ordinal), (false, false)))
        .collect();
    if optional.is_empty() {
        return Ok(Vec::new());
    }
    let flat = u32::from_le_bytes(image.head[24..28].try_into().unwrap_or_default()) & 0x80 == 0;
    let mut strong_names = Vec::new();
    for (index, import) in state.imports().enumerate() {
        let (delta, strong_delta) = deltas.get(&index).copied().unwrap_or_default();
        if !flat && import.ordinal == -3 && i64::from(state.strong_import_users(index)) + strong_delta > 0 {
            strong_names.push(import.name.to_owned());
        }
        let Some(usage) = optional.get_mut(&import.ordinal) else {
            continue;
        };
        usage.0 |= i64::from(state.import_users(index)) + delta > 0;
        usage.1 |= i64::from(state.strong_import_users(index)) + strong_delta > 0;
    }
    for (&name, ordinal) in &mini.import_ordinal {
        let weak = mini.declared_imports.get(&name).copied().unwrap_or(false);
        let provider = std::str::from_utf8(mini.names.get(name))
            .ok()
            .and_then(|name| source.2.get(name))
            .copied()
            .unwrap_or(ordinal.raw());
        if let Some(usage) = optional.get_mut(&provider) {
            usage.0 = true;
            usage.1 |= !weak;
        }
    }
    if !strong_names.is_empty() {
        strong_names.retain(|name| {
            if let Some(ordinal) = source.2.get(name) {
                if let Some(usage) = optional.get_mut(ordinal) {
                    usage.1 = true;
                }
                false
            } else {
                true
            }
        });
        strong_names.sort_unstable();
        strong_names.dedup();
        if !strong_names.is_empty() {
            for ordinal in crate::providers(source.0, image, source.1, &strong_names)?.values() {
                if let Some(usage) = optional.get_mut(ordinal) {
                    usage.1 = true;
                }
            }
        }
    }
    if flat {
        let declarations = super::declarations::flat(state, mini);
        let mut names = Vec::new();
        for (name, &weak) in &declarations {
            if let Some(provider) = source.2.get(name) {
                if let Some(usage) = optional.get_mut(provider) {
                    usage.0 = true;
                    usage.1 |= !weak;
                }
            } else {
                names.push(name.clone());
            }
        }
        if !names.is_empty() {
            let providers = crate::providers(source.0, image, source.1, &names)?;
            for (name, weak) in declarations {
                if let Some(usage) = providers.get(&name).and_then(|ordinal| optional.get_mut(ordinal)) {
                    usage.0 = true;
                    usage.1 |= !weak;
                }
            }
        }
    } else {
        for (&ordinal, usage) in &mut optional {
            if !usage.0 {
                usage.0 = super::declarations::library(state, mini, ordinal).1;
            }
        }
    }
    for (ordinal, at, command) in image.dylib_commands() {
        if let Some(&(any, strong)) = optional.get(&ordinal) {
            let wanted: u32 = if any && !strong { 0x8000_0018 } else { 0xc };
            if command != wanted {
                overlay.write(at as u64, &wanted.to_le_bytes()).ok_or("dylib command cannot be updated")?;
            }
        }
    }
    Ok(added_optional
        .iter()
        .copied()
        .filter(|ordinal| optional.get(&i64::from(*ordinal)).is_some_and(|&(any, strong)| any && !strong))
        .collect())
}

/// Explicit weak-library options also weaken newly introduced imports.
pub fn prepare(
    source: Source<'_, '_>,
    no_weak_imports: bool,
    image: &OutputImage,
    state: &StateView<'_>,
    mini: &mut Mini,
) -> Result<Vec<u32>, String> {
    // The first changed object may declare a new import weak. Any strong
    // declaration in another changed object wins, independent of input order.
    if !mini.weak_imports.is_empty() {
        for (&name, &weak) in &mini.declared_imports {
            if !weak && state.import(std::str::from_utf8(mini.names.get(name)).unwrap_or("")).is_none() {
                mini.weak_imports.remove(&name);
            }
        }
    }
    let weak: Vec<i64> = image
        .dylib_commands()
        .filter(|(ordinal, _, command)| {
            *command == 0x8000_0018 && !state.optional_dylibs().any(|auto| i64::from(auto) == *ordinal)
        })
        .map(|(ordinal, _, _)| ordinal)
        .collect();
    let declared_weak = mini.declared_imports.values().any(|&weak| weak);
    if weak.is_empty() && mini.weak_imports.is_empty() && !declared_weak {
        return Ok(Vec::new());
    }
    let mut added_optional = Vec::new();
    for (&name, ordinal) in &mini.import_ordinal {
        let ordinal = source
            .2
            .get(std::str::from_utf8(mini.names.get(name)).map_err(|_| "invalid import name")?)
            .copied()
            .unwrap_or(ordinal.raw());
        if weak.contains(&ordinal) {
            mini.weak_imports.insert(name);
        } else if mini.declared_imports.get(&name) == Some(&true)
            && image.dylib_commands().any(|(index, _, command)| index == ordinal && command == 0xc)
        {
            added_optional.push(ordinal as u32);
        }
    }
    if no_weak_imports && (!mini.weak_imports.is_empty() || declared_weak) {
        return Err("new weak imports require validation of -no_weak_imports".into());
    }
    added_optional.sort_unstable();
    added_optional.dedup();
    Ok(added_optional)
}
