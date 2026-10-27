//! The changed objects a re-placing patch needs besides the relink's own:
//! the unchanged objects that define what the changed ones newly use, where
//! a full link dropped it. And the globals the changed objects may stop
//! defining, which nothing else uses.

use crate::old::{from_cache, from_state, stable};
use crate::unchanged::Shelf;
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_state::State;
use bald_elf_types::{SHN_UNDEF, STB_LOCAL, STB_WEAK};
use bald_input_cache_format::Loaded;
use rustc_hash::FxHashSet;

fn lossy(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// Names that go, and names needed with whether only weakly.
type Missing = (Vec<Vec<u8>>, Vec<(Vec<u8>, bool)>);

/// The globals the changed objects no longer define, and the names they use
/// that neither they nor the image define: each with whether only weak
/// references use it.
fn missing(image: &Image<'_>, changed: &[Changed<'_>]) -> Missing {
    let mut defined: FxHashSet<&[u8]> = FxHashSet::default();
    let mut undefined: Vec<(&[u8], bool)> = Vec::new();
    for c in changed.iter().filter(|c| c.old.present.is_none()) {
        for (i, symbol) in c.object.symbols.iter().enumerate() {
            if symbol.binding() == STB_LOCAL {
                continue;
            }
            let name = c.object.symbol_name(i);
            if symbol.in_section() {
                defined.insert(name);
            } else if symbol.shndx == u32::from(SHN_UNDEF) && !name.is_empty() {
                undefined.push((name, symbol.binding() == STB_WEAK));
            }
        }
    }
    // An unchanged object adds only what the others use and what that uses.
    for c in changed.iter().filter(|c| c.old.present.is_some()) {
        let wanted: FxHashSet<&[u8]> = undefined.iter().map(|&(name, _)| name).collect();
        let object = &c.object;
        let present = |i: usize| c.old.present.as_ref().is_some_and(|p| p.contains_key(&i));
        let mut roots = Vec::new();
        for (i, symbol) in object.symbols.iter().enumerate() {
            if symbol.binding() == STB_LOCAL || !symbol.in_section() {
                continue;
            }
            let name = object.symbol_name(i);
            defined.insert(name);
            if wanted.contains(name) && !present(symbol.shndx as usize) {
                roots.push(symbol.shndx as usize);
            }
        }
        let live = object.live(roots, &present);
        for section in (0..live.len()).filter(|&i| live[i]) {
            for rela in object.relocations_of(section) {
                let index = rela.sym as usize;
                let Some(symbol) = object.symbols.get(index) else {
                    continue;
                };
                let name = object.symbol_name(index);
                if symbol.binding() != STB_LOCAL
                    && symbol.shndx == u32::from(SHN_UNDEF)
                    && !name.is_empty()
                {
                    undefined.push((name, symbol.binding() == STB_WEAK));
                }
            }
        }
    }
    let mut dropped: Vec<Vec<u8>> = (changed.iter())
        .flat_map(|c| c.old.globals.keys())
        .filter(|name| !defined.contains(name.as_slice()))
        .cloned()
        .collect();
    dropped.sort_unstable();
    dropped.dedup();
    undefined.retain(|(name, _)| !defined.contains(name));
    let names: FxHashSet<&[u8]> = undefined.iter().map(|&(name, _)| name).collect();
    let globals = image.globals(&names);
    let imports = image.imports(&names);
    let mut needed: Vec<(Vec<u8>, bool)> = Vec::new();
    for (name, weak) in undefined {
        if globals.contains_key(name) || imports.contains_key(name) {
            continue;
        }
        match needed.iter_mut().find(|(n, _)| n == name) {
            Some(entry) => entry.1 &= weak,
            None => needed.push((name.to_vec(), weak)),
        }
    }
    (dropped, needed)
}

/// `changed` with the unchanged objects its new uses need, and the globals
/// it may stop defining.
pub fn complete<'a>(
    loaded: &Loaded<'_>,
    image: &Image<'_>,
    state: Option<&State>,
    mut changed: Vec<Changed<'a>>,
    shelf: &'a Shelf<'_, '_>,
) -> Result<(Vec<Changed<'a>>, FxHashSet<Vec<u8>>), String> {
    let mut unused = FxHashSet::default();
    let mut asked: FxHashSet<Vec<u8>> = FxHashSet::default();
    loop {
        let (dropped, needed) = missing(image, &changed);
        let fresh: FxHashSet<Vec<u8>> = (dropped.iter().chain(needed.iter().map(|(n, _)| n)))
            .filter(|name| !asked.contains(*name))
            .cloned()
            .collect();
        if fresh.is_empty() {
            return Ok((changed, unused));
        }
        let exported = image.exports(&dropped.iter().map(Vec::as_slice).collect());
        if let Some(name) = exported.iter().next() {
            return Err(format!("the image exports {}, which goes", lossy(name)));
        }
        asked.extend(fresh.iter().cloned());
        let keys: FxHashSet<String> = changed.iter().map(|c| c.key.clone()).collect();
        let (seen, held) = shelf.scan(&fresh, &keys);
        for name in dropped.iter().filter(|name| fresh.contains(*name)) {
            if let Some(input) = &seen.incomplete {
                return Err(format!("{} goes, and {input} is unreadable", lossy(name)));
            }
            if seen.used.contains(name) {
                return Err(format!(
                    "{} goes, and an unchanged object uses it",
                    lossy(name)
                ));
            }
            unused.insert(name.clone());
        }
        let mut pulled: Vec<usize> = Vec::new();
        for (name, weak) in needed.iter().filter(|(name, _)| fresh.contains(name)) {
            match seen.defined.get(name) {
                Some(&Some(index)) => {
                    if !pulled.contains(&index) {
                        pulled.push(index);
                    }
                }
                Some(None) if !weak => {
                    return Err(format!(
                        "{} is in an archive member the link did not select",
                        lossy(name)
                    ));
                }
                Some(None) | None => {}
            }
        }
        if pulled.is_empty() {
            return Ok((changed, unused));
        }
        for index in pulled {
            let held = &held[index];
            let key = stable(&held.key);
            if keys.contains(&key) {
                continue;
            }
            // Only what the image lacks is added: the rest stays where it is.
            let object = Object::parse(held.data)?;
            let old = match state.and_then(|s| from_state(s, &key)) {
                Some(old) => old,
                None => from_cache(loaded, image, state, &held.key, Some(&object))?,
            };
            changed.push(Changed {
                key,
                hash: bald_input_fingerprint::probe_hash(held.data),
                object,
                old,
            });
        }
    }
}
