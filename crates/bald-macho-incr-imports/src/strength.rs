//! Change effective import strengths only after accounting for every live user.
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::StateView;
use rustc_hash::FxHashMap;

pub fn update(
    source: super::policy::Source<'_, '_>,
    no_weak_imports: bool,
    image: &OutputImage,
    state: &StateView<'_>,
    mini: &mut Mini,
    deltas: &FxHashMap<usize, (i64, i64)>,
    added_optional: &mut Vec<u32>,
) -> Result<FxHashMap<String, bool>, String> {
    let mut changes = Vec::new();
    for (&index, &(delta, strong_delta)) in deltas {
        let import = state.import_at(index);
        if import.ordinal == 0 {
            continue;
        }
        let users = i64::from(state.import_users(index)) + delta;
        if delta < 0 && users <= 0 {
            return Err(format!("nothing uses {} any more, which the image imports", import.name));
        }
        let before = i64::from(state.strong_import_users(index));
        let after = before + strong_delta;
        if state.import_users(index) == 0 && users == 0 && import.ordinal > 0 && (before == 0 || after == 0) {
            let (was_declared, declared) = super::declarations::library(state, mini, import.ordinal);
            if was_declared && !declared {
                // Implicit re-export loads can appear/disappear here. Changing
                // their ordinal namespace needs the full load-command planner.
                return Err("dead-only library declaration presence changed".into());
            }
        }
        if after < 0 {
            return Err("import reference counts are inconsistent".into());
        }
        if (before == 0) != (after == 0) || (state.import_users(index) == 0 && users > 0) {
            changes.push((import, after == 0));
        }
    }
    let mut strengths = FxHashMap::default();
    if changes.is_empty() {
        return Ok(strengths);
    }
    let flat: Vec<String> = changes
        .iter()
        .filter(|(import, _)| matches!(import.ordinal, -2 | -3))
        .map(|(import, _)| import.name.to_owned())
        .collect();
    let providers =
        if flat.is_empty() { FxHashMap::default() } else { super::providers(source.0, image, source.1, &flat)? };
    for (import, declared_weak) in changes {
        let ordinal = providers.get(import.name).copied().unwrap_or(import.ordinal);
        let command = image.dylib_commands().find(|(index, _, _)| *index == ordinal).map(|(_, _, command)| command);
        let forced = command == Some(0x8000_0018) && !state.optional_dylibs().any(|index| i64::from(index) == ordinal);
        let weak = declared_weak || forced;
        if no_weak_imports && weak {
            return Err("changed weak imports require validation of -no_weak_imports".into());
        }
        if weak && command == Some(0xc) {
            added_optional.push(ordinal as u32);
        }
        if weak == import.weak {
            continue;
        }
        if let Some(name) = mini.names.find(import.name.as_bytes()) {
            if weak {
                mini.weak_imports.insert(name);
            } else {
                mini.weak_imports.remove(&name);
            }
        }
        strengths.insert(import.name.to_owned(), weak);
    }
    added_optional.sort_unstable();
    added_optional.dedup();
    Ok(strengths)
}
