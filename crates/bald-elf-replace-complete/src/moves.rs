//! Data a patch moves, and the unchanged objects that read it.
use crate::MOST_OBJECTS;
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::{Shelf, Tables};
use bald_elf_replace_object::Object;
use bald_elf_replace_old::{from_cache, from_state, stable};
use bald_elf_replace_state::State;
use bald_input_cache_format::Loaded;
use rustc_hash::{FxHashMap, FxHashSet};

const PART: &str = "data moves that an object placed in part reads";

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
    let tables = tables.get_or_init(|| shelf.tables());
    let users = tables.users(names).ok_or("data moves, and an input that may read it is unreadable")?;
    let have: FxHashMap<String, bool> = changed.iter().map(|c| (c.key.clone(), c.old.present.is_some())).collect();
    for (recorded, data) in users {
        let key = stable(&recorded);
        match have.get(&key) {
            Some(true) => return Err(PART.into()),
            Some(false) => continue,
            None => {}
        }
        if data.get(16..18) != Some(&bald_elf_types::ET_REL.to_le_bytes()) {
            continue;
        }
        let old = match state.and_then(|s| from_state(s, &key)) {
            Some(old) if old.present.is_some() => return Err(PART.into()),
            Some(old) => old,
            None => from_cache(loaded, image, state, &recorded, None)?,
        };
        let hash = bald_input_fingerprint::probe_hash(data);
        changed.push(Changed { key, hash, object: Object::parse(data)?, old });
        if changed.len() > MOST_OBJECTS {
            return Err(format!("data moves that more than {MOST_OBJECTS} objects read"));
        }
    }
    Ok(())
}
