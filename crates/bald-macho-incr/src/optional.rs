//! Update automatically weak library loads when new imports require them.
use bald_macho_incr_image::{image::OutputImage, overlay::Overlay};
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::StateView;
use rustc_hash::FxHashMap;

pub fn rewrite(
    request: &crate::patch::PatchRequest<'_, '_, '_>,
    image: &OutputImage,
    state: &StateView<'_>,
    mini: &Mini,
    deltas: &FxHashMap<usize, (i64, i64)>,
    overlay: &mut Overlay<'_>,
) -> Result<(), String> {
    let mut optional: FxHashMap<i64, (bool, bool)> = state
        .optional_dylibs()
        .map(|ordinal| (i64::from(ordinal), (false, false)))
        .collect();
    if optional.is_empty() {
        return Ok(());
    }
    let flat = u32::from_le_bytes(image.head[24..28].try_into().unwrap_or_default()) & 0x80 == 0;
    let mut strong_names = Vec::new();
    if flat {
        optional.values_mut().for_each(|usage| usage.0 = true);
    }
    for (index, import) in state.imports().enumerate() {
        let (delta, strong_delta) = deltas.get(&index).copied().unwrap_or_default();
        if flat && i64::from(state.strong_import_users(index)) + strong_delta > 0 {
            strong_names.push(import.name.to_owned());
        }
        let Some(usage) = optional.get_mut(&import.ordinal) else {
            continue;
        };
        usage.0 |= i64::from(state.import_users(index)) + delta > 0;
        usage.1 |= i64::from(state.strong_import_users(index)) + strong_delta > 0;
    }
    for (&name, ordinal) in &mini.import_ordinal {
        if flat && !mini.weak_imports.contains(&name) {
            strong_names.push(String::from_utf8_lossy(mini.names.get(name)).into_owned());
        }
        if let Some(usage) = optional.get_mut(&ordinal.raw()) {
            usage.0 = true;
            usage.1 |= !mini.weak_imports.contains(&name);
        }
    }
    if !strong_names.is_empty() {
        strong_names.sort_unstable();
        strong_names.dedup();
        for ordinal in bald_macho_incr_imports::providers(
            request.context,
            image,
            &request.dylibs,
            &strong_names,
        )?
        .values()
        {
            if let Some(usage) = optional.get_mut(ordinal) {
                usage.1 = true;
            }
        }
    }
    for (ordinal, at, command) in image.dylib_commands() {
        if let Some(&(any, strong)) = optional.get(&ordinal) {
            let wanted: u32 = if any && !strong { 0x8000_0018 } else { 0xc };
            if command != wanted {
                overlay
                    .write(at as u64, &wanted.to_le_bytes())
                    .ok_or("dylib command cannot be updated")?;
            }
        }
    }
    Ok(())
}

/// Explicit weak-library options also weaken newly introduced imports.
pub fn imports(
    request: &crate::patch::PatchRequest<'_, '_, '_>,
    image: &OutputImage,
    state: &StateView<'_>,
    mini: &mut Mini,
) -> Result<(), String> {
    // The first changed object may declare a new import weak. Any strong
    // declaration in another changed object wins, independent of input order.
    if !mini.weak_imports.is_empty() {
        for (object, input) in mini.objects.iter().enumerate() {
            for (symbol, entry) in input.symbols.iter().enumerate() {
                if entry.is_undef()
                    && entry.is_ext()
                    && !entry.is_stab()
                    && entry.n_desc & bald_macho_types::N_WEAK_REF == 0
                {
                    let name = mini.object_names.get(
                        bald_macho_ids::InputSymbolId::from_indices_unchecked(object, symbol),
                    );
                    if state
                        .import(std::str::from_utf8(mini.names.get(name)).unwrap_or(""))
                        .is_none()
                    {
                        mini.weak_imports.remove(&name);
                    }
                }
            }
        }
    }
    let weak: Vec<i64> = image
        .dylib_commands()
        .filter(|(ordinal, _, command)| {
            *command == 0x8000_0018
                && !state
                    .optional_dylibs()
                    .any(|auto| i64::from(auto) == *ordinal)
        })
        .map(|(ordinal, _, _)| ordinal)
        .collect();
    if weak.is_empty() {
        return Ok(());
    }
    let flat = u32::from_le_bytes(image.head[24..28].try_into().unwrap_or_default()) & 0x80 == 0;
    let providers = if flat {
        let names = mini
            .import_ordinal
            .keys()
            .map(|&name| String::from_utf8_lossy(mini.names.get(name)).into_owned())
            .collect::<Vec<_>>();
        bald_macho_incr_imports::providers(request.context, image, &request.dylibs, &names)?
    } else {
        FxHashMap::default()
    };
    for (&name, ordinal) in &mini.import_ordinal {
        let ordinal = if flat {
            providers
                .get(std::str::from_utf8(mini.names.get(name)).map_err(|_| "invalid import name")?)
                .copied()
                .unwrap_or(ordinal.raw())
        } else {
            ordinal.raw()
        };
        if weak.contains(&ordinal) {
            mini.weak_imports.insert(name);
        }
    }
    Ok(())
}
