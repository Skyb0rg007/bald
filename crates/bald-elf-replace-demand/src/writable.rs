//! A subset of the planner's live graph, used only to refuse doomed attempts.
use bald_elf_replace::Changed;
use bald_elf_types::{SHF_TLS, SHF_WRITE, SHT_NOBITS, STB_GLOBAL, STB_LOCAL};
use rustc_hash::{FxHashMap, FxHashSet};

#[cfg(test)]
mod tests;

fn unsupported(changed: &Changed<'_>, section: usize) -> bool {
    let flags = changed.object.elf.sections[section].flags;
    changed.old.present.is_some()
        && !changed
            .old
            .present
            .as_ref()
            .is_some_and(|p| p.contains_key(&section))
        && flags & (SHF_WRITE | SHF_TLS) == SHF_WRITE
        && (changed.object.elf.sections[section].kind == SHT_NOBITS
            || changed.object.section_name(section).starts_with(b".bss"))
}

/// Follow only pinned, unique strong definitions outside COMDAT groups.
/// Every reached section is live in a successful late plan; weak/ambiguous
/// providers and COMDAT selection remain the ordinary planner's decision.
pub fn preflight(changed: &[Changed<'_>], gc: bool) -> Result<(), String> {
    if !changed.iter().any(|c| {
        c.old.present.is_some() && (0..c.object.elf.sections.len()).any(|i| unsupported(c, i))
    }) {
        return Ok(());
    }
    let blocked: Vec<Vec<bool>> = changed
        .iter()
        .map(|c| {
            let mut blocked: Vec<bool> = (0..c.object.elf.sections.len())
                .map(|i| {
                    c.object.ignored_by_patch(i)
                        || c.old.present.as_ref().is_some_and(|p| p.contains_key(&i))
                })
                .collect();
            for group in c.object.groups.iter().filter(|g| g.comdat) {
                for &i in &group.members {
                    blocked[i] = true;
                }
            }
            blocked
        })
        .collect();
    // Count every nonlocal definition, including weak and discarded copies,
    // before choosing a unique strong provider. Skipping an ambiguous edge
    // can only leave work for the late proof.
    let mut definitions: FxHashMap<&[u8], Option<(usize, usize)>> = FxHashMap::default();
    for (k, c) in changed.iter().enumerate() {
        for (i, symbol) in c.object.symbols.iter().enumerate() {
            if symbol.binding() != STB_LOCAL && symbol.in_section() {
                let provider = (symbol.binding() == STB_GLOBAL
                    && !blocked[k][symbol.shndx as usize])
                    .then_some((k, symbol.shndx as usize));
                definitions
                    .entry(c.object.symbol_name(i))
                    .and_modify(|p| *p = None)
                    .or_insert(provider);
            }
        }
    }
    let pinned: FxHashSet<&[u8]> = changed
        .iter()
        .flat_map(|c| c.old.globals.keys().map(Vec::as_slice))
        .collect();
    let mut pending: Vec<(usize, usize)> = definitions
        .iter()
        .filter_map(|(name, provider)| {
            provider.filter(|&(k, _)| pinned.contains(name) && changed[k].old.present.is_none())
        })
        .collect();
    if !gc {
        for (k, c) in changed
            .iter()
            .enumerate()
            .filter(|(_, c)| c.old.present.is_none())
        {
            pending.extend(
                (0..c.object.elf.sections.len())
                    .filter(|&i| !blocked[k][i])
                    .map(|i| (k, i)),
            );
        }
    }
    let mut visited: Vec<Vec<bool>> = changed
        .iter()
        .map(|c| vec![false; c.object.elf.sections.len()])
        .collect();
    while let Some((k, section)) = pending.pop() {
        if std::mem::replace(&mut visited[k][section], true) {
            continue;
        }
        let c = &changed[k];
        if unsupported(c, section) {
            return Err(format!(
                "early writable-data refusal: an unchanged object's writable data would be added: {}",
                String::from_utf8_lossy(c.object.section_name(section))
            ));
        }
        for relocation in c.object.applied_relocations_of(section) {
            let i = relocation.sym as usize;
            let Some(symbol) = c.object.symbols.get(i) else {
                continue;
            };
            if symbol.binding() == STB_LOCAL && symbol.in_section() {
                let target = symbol.shndx as usize;
                if !blocked[k][target] {
                    pending.push((k, target));
                }
            } else if symbol.binding() != STB_LOCAL
                && let Some(&Some(target)) = definitions.get(c.object.symbol_name(i))
            {
                pending.push(target);
            }
        }
    }
    Ok(())
}
