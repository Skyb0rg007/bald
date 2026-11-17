//! The objects a thread-local template laid out afresh takes: every one
//! of the link that has thread-local data, and every one that reads some.
use crate::moves::adopt;
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::{Shelf, Tables};
use bald_elf_replace_old::{order, stable};
use bald_elf_replace_state::State;
use bald_elf_types::{SHF_TLS, STB_LOCAL, STT_TLS};
use bald_input_cache_format::Loaded;
use bald_input_cache_types::patch_header::PatchBlobHeader;
use rustc_hash::{FxHashMap, FxHashSet};

/// The most objects with thread-local data a template is laid out afresh
/// for. Each is laid out again whole, with those that read its data: with
/// mold's hundred such objects that took three times a full link.
const MOST: usize = 32;

fn thread_local(c: &Changed<'_>) -> bool {
    c.object.elf.sections.iter().any(|section| section.flags & SHF_TLS != 0)
}

/// Add those objects to `changed`. Returns, for each object that has
/// thread-local data, its place in the link's order, by its key: a full
/// link lays the template out in that order.
pub fn objects<'a>(
    loaded: &Loaded<'_>,
    image: &Image<'_>,
    state: Option<&State>,
    changed: &mut Vec<Changed<'a>>,
    shelf: &'a Shelf<'_, '_, '_>,
    tables: &std::cell::OnceCell<Tables<'a>>,
) -> Result<FxHashMap<String, u64>, String> {
    // What each object had when it was last laid out: the state's record
    // of one a patch placed, the cache's of the rest.
    let none = bald_input_fingerprint::tls_shape(std::iter::empty());
    let placed: FxHashMap<&str, bool> =
        state.iter().flat_map(|s| &s.objects).map(|o| (o.key.as_str(), o.tls_shape != none)).collect();
    let has = |recorded: &str| {
        let key = stable(recorded);
        placed.get(key.as_str()).copied().unwrap_or_else(|| {
            let entry = loaded.index.get(recorded.as_bytes());
            entry.and_then(|entry| PatchBlobHeader::decode(entry.patch)).is_some_and(|header| header.tls_shape != none)
        })
    };
    // Past a few dozen objects a full link is sooner, and is not kept
    // waiting: the cache's records say how many have such data before any
    // input is read.
    let having = loaded.index.keys().filter(|key| std::str::from_utf8(key).is_ok_and(has)).count();
    let lost = || bald_elf_replace_spaced::Record::of(shelf.context.cache_read().cache_path()).template_lost();
    if having > MOST {
        lost();
        return Err(format!(
            "{having} objects have thread-local data, more than {MOST}, which a full link places sooner"
        ));
    }
    let tables = tables.get_or_init(|| shelf.tables());
    for (recorded, data) in tables.recorded(&has) {
        adopt(loaded, image, state, changed, &recorded, data, &shelf.copies)?;
    }
    // Whatever names one of their thread-local globals reads it.
    let mut names: FxHashSet<Vec<u8>> = FxHashSet::default();
    for c in changed.iter() {
        for (i, symbol) in c.object.symbols.iter().enumerate() {
            if symbol.binding() != STB_LOCAL && symbol.kind() == STT_TLS {
                names.insert(c.object.symbol_name(i).to_vec());
            }
        }
    }
    let users = tables.users(&names).ok_or("an input that may read thread-local data is unreadable")?;
    if changed.len() + users.len() > 2 * MOST {
        lost();
        return Err(format!("more than {} objects read thread-local data, which a full link places sooner", 2 * MOST));
    }
    for (recorded, data) in users {
        adopt(loaded, image, state, changed, &recorded, data, &shelf.copies)?;
    }
    let mut places = FxHashMap::default();
    for c in changed.iter().filter(|c| thread_local(c)) {
        let place = order(loaded, &c.key).ok_or("a thread-local object's place in the link is unknown")?;
        places.insert(c.key.clone(), place);
    }
    Ok(places)
}
