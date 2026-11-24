//! Data a patch moves, and the unchanged objects that read it.
use crate::MOST_OBJECTS;
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::{Shelf, Tables};
use bald_elf_replace_object::Object;
use bald_elf_replace_old::{from_cache, from_state, stable};
use bald_elf_replace_plan::Old;
use bald_elf_replace_state::State;
use bald_input_cache_format::Loaded;
use bald_performance_policy::fast_relink::PRODUCTION;
use rustc_hash::FxHashSet;

/// Add to `changed` the unchanged objects that name one of `names`, data
/// the patch moves: nothing forwards a read of data's old address, so each
/// is laid out again, as an edited object is, and reads it where it is.
/// A shared library finds it by name.
pub fn dependents<'a>(
    loaded: &Loaded<'_>,
    image: &Image<'_>,
    state: Option<&State>,
    changed: &mut Vec<Changed<'a>>,
    shelf: &'a Shelf<'_, '_, '_>,
    tables: &std::cell::OnceCell<Tables<'a>>,
    names: &FxHashSet<Vec<u8>>,
) -> Result<(), String> {
    let narrowed = std::cell::OnceCell::new();
    let tables = tables.get().unwrap_or_else(|| narrowed.get_or_init(|| shelf.holding(names)));
    let users = tables.users(names).ok_or("data moves, and an input that may read it is unreadable")?;
    let held: FxHashSet<&str> = changed.iter().map(|c| c.key.as_str()).collect();
    let reached = held.len() + users.iter().filter(|(recorded, _)| !held.contains(stable(recorded).as_str())).count();
    let most = PRODUCTION.replace_sooner_objects(image.elf.data.len() as u64, bald_elf_replace_old::rustc(loaded));
    if reached > most {
        return Err(format!("what moves reaches {reached} objects, more than {most}, which a full link places sooner"));
    }
    // Told before a user is read: laying them out is most of what this costs.
    let relocatable = |data: &[u8]| data.get(16..18) == Some(&bald_elf_types::ET_REL.to_le_bytes());
    let fresh = users.iter().filter(|(recorded, data)| relocatable(data) && !held.contains(stable(recorded).as_str()));
    let bytes = fresh.map(|(_, data)| data.len()).chain(changed.iter().map(|c| c.object.elf.data.len())).sum::<usize>();
    let rustc = bald_elf_replace_old::rustc(loaded);
    if bytes as u64 > PRODUCTION.replace_sooner_bytes(image.elf.data.len() as u64, rustc) {
        return Err(format!("what moves reaches {} MiB of objects, which a full link places sooner", bytes >> 20));
    }
    for (recorded, data) in users {
        adopt(loaded, image, state, changed, &recorded, data, &shelf.copies)?;
    }
    Ok(())
}

/// Add the unchanged object the link records as `recorded` to `changed`,
/// to be laid out again whole, unless it is there. A shared library is
/// not laid out: it finds what it reads by name.
pub(crate) fn adopt<'a>(
    loaded: &Loaded<'_>,
    image: &Image<'_>,
    state: Option<&State>,
    changed: &mut Vec<Changed<'a>>,
    recorded: &str,
    data: &'a [u8],
    copies: &'a bald_elf_replace_object::Copies,
) -> Result<(), String> {
    let key = stable(recorded);
    // One a patch placed in part, or adds to now, is laid out whole too.
    let at = changed.iter().position(|c| c.key == key);
    if at.is_some_and(|at| changed[at].old.present.is_none()) {
        return Ok(());
    }
    if data.get(16..18) != Some(&bald_elf_types::ET_REL.to_le_bytes()) {
        return Ok(());
    }
    let whole = |object: &Object<'a>| match state.and_then(|s| from_state(s, &key)) {
        Some(old) if old.present.is_some() => bald_elf_replace_old::whole(old, image, loaded, &key),
        Some(old) => Ok(old),
        // As the full link placed it, section by section.
        None => {
            let placed = from_cache(loaded, image, state, recorded, Some(object), data)?;
            Ok(Old {
                was: placed.present,
                folded: placed.folded,
                shrunk: placed.shrunk,
                ..from_cache(loaded, image, state, recorded, None, data)?
            })
        }
    };
    if let Some(at) = at {
        changed[at].old = whole(&changed[at].object)?;
        return Ok(());
    }
    let object = Object::parse_in(data, copies)?;
    let old = whole(&object)?;
    let hash = bald_input_fingerprint::probe_hash(data);
    changed.push(Changed { key, hash, object, old });
    if changed.len() > MOST_OBJECTS {
        return Err(format!("an edit that lays more than {MOST_OBJECTS} objects out again needs a full link"));
    }
    Ok(())
}
