//! Canonical alias definitions before GC, exports and resolution consume them.
use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};

fn weak<'a>(
    name: &'a str,
    edges: &FxHashMap<&'a str, Vec<&'a str>>,
    definition: &impl Fn(&str) -> Option<bool>,
    memo: &mut FxHashMap<&'a str, bool>,
    active: &mut FxHashSet<&'a str>,
) -> Option<bool> {
    if let Some(&value) = memo.get(name) {
        return Some(value);
    }
    let original = definition(name);
    if original == Some(false) {
        memo.insert(name, false);
        return Some(false);
    }
    if !active.insert(name) {
        return None;
    }
    let mut answer = original;
    if let Some(sources) = edges.get(name) {
        for source in sources {
            match weak(source, edges, definition, memo, active) {
                Some(false) => {
                    answer = Some(false);
                    break;
                }
                Some(true) => {
                    answer.get_or_insert(true);
                }
                None => {}
            }
        }
    }
    active.remove(name);
    if let Some(value) = answer {
        memo.insert(name, value);
    }
    answer
}

/// Weak definitions coalesce in encounter order; a strong definition replaces
/// a weak one. Keep one edge for every alias, so all downstream consumers agree.
pub fn select(
    aliases: &[(String, String)],
    positions: &[usize],
    definition: impl Fn(&str) -> Option<(bool, usize)>,
    demangle: bool,
) -> Result<Vec<usize>> {
    let mut edges: FxHashMap<&str, Vec<&str>> = FxHashMap::default();
    for (real, alias) in aliases {
        edges.entry(alias).or_default().push(real);
    }
    let mut memo = FxHashMap::default();
    let mut active = FxHashSet::default();
    let mut chosen: FxHashMap<&str, (usize, bool)> = FxHashMap::default();
    let strength = |name: &str| definition(name).map(|(weak, _)| weak);
    for (index, (real, alias)) in aliases.iter().enumerate() {
        let incoming = weak(real, &edges, &strength, &mut memo, &mut active).unwrap_or(false);
        if let Some(&(_, old)) = chosen.get(alias.as_str()) {
            if !old && !incoming {
                return Err(bald_error::resolution(format!(
                    "duplicate symbol: {}",
                    bald_macho_names::diagnostic_symbol(alias.as_bytes(), demangle)
                )));
            }
            if incoming {
                continue;
            }
        } else if let Some((old, position)) = definition(alias) {
            if !old && !incoming {
                return Err(bald_error::resolution(format!(
                    "duplicate symbol: {}",
                    bald_macho_names::diagnostic_symbol(alias.as_bytes(), demangle)
                )));
            }
            if !old || incoming && position <= positions[index] {
                continue;
            }
        }
        chosen.insert(alias, (index, incoming));
    }
    let mut result: Vec<_> = chosen.into_values().map(|(index, _)| index).collect();
    result.sort_unstable();
    Ok(result)
}
