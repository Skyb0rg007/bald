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
use bald_performance_policy::fast_relink::PRODUCTION;
use rustc_hash::{FxHashMap, FxHashSet};

/// The most objects with thread-local data a template is laid out afresh
/// for. Each is laid out again whole, with those that read its data: with
/// mold's hundred such objects that took three times a full link.
const MOST: usize = 32;

fn thread_local(c: &Changed<'_>) -> bool {
    c.object.elf.sections.iter().any(|section| section.flags & SHF_TLS != 0)
}

/// Tells whether the object recorded under a key had thread-local data
/// when it was last laid out: by the state's record of one a patch placed,
/// the cache's of the rest.
fn had<'a>(loaded: &'a Loaded<'_>, state: Option<&'a State>) -> impl Fn(&str) -> bool + 'a {
    let none = bald_input_fingerprint::tls_shape(std::iter::empty());
    let placed: FxHashMap<&str, bool> =
        state.iter().flat_map(|s| &s.objects).map(|o| (o.key.as_str(), o.tls_shape != none)).collect();
    move |recorded: &str| {
        placed.get(stable(recorded).as_str()).copied().unwrap_or_else(|| {
            let entry = loaded.index.get(recorded.as_bytes());
            entry.and_then(|entry| PatchBlobHeader::decode(entry.patch)).is_some_and(|header| header.tls_shape != none)
        })
    }
}

/// Fail if more objects have thread-local data than a template is laid
/// out afresh for: past a few dozen a full link is sooner, and is not kept
/// waiting. The cache's records say how many have such data before any
/// input is read.
pub(crate) fn few(loaded: &Loaded<'_>, state: Option<&State>) -> Result<(), String> {
    let has = had(loaded, state);
    match loaded.index.keys().filter(|key| std::str::from_utf8(key).is_ok_and(&has)).count() {
        having if having > MOST => {
            Err(format!("{having} objects have thread-local data, more than {MOST}, which a full link places sooner"))
        }
        _ => Ok(()),
    }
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
    few(loaded, state)?;
    let has = had(loaded, state);
    // What follows is refused late if at all: the next such edits are not
    // kept waiting for it, unless this one's patch is made.
    bald_elf_replace_spaced::Record::of(shelf.context.cache_read().cache_path()).template_tried();
    let tables = tables.get_or_init(|| shelf.tables());
    // Told before one is read: laying them out is most of what this costs
    // (DuckDB's 23, of 26 MB: 180 ms, where the link takes 370).
    let most = PRODUCTION.replace_sooner_bytes(image.elf.data.len() as u64, bald_elf_replace_old::rustc(loaded));
    let sooner = |changed: &[Changed<'_>], more: &[(String, &[u8])]| {
        let held: FxHashSet<&str> = changed.iter().map(|c| c.key.as_str()).collect();
        let relocatable = |data: &[u8]| data.get(16..18) == Some(&bald_elf_types::ET_REL.to_le_bytes());
        let fresh =
            more.iter().filter(|(recorded, data)| relocatable(data) && !held.contains(stable(recorded).as_str()));
        let bytes = fresh.map(|(_, data)| data.len()).chain(changed.iter().map(|c| c.object.elf.data.len()));
        match bytes.sum::<usize>() {
            bytes if bytes as u64 > most => Err(format!(
                "thread-local data that changes reaches {} MiB of objects, which a full link places sooner",
                bytes >> 20
            )),
            _ => Ok(()),
        }
    };
    let having = tables.recorded(&has);
    sooner(changed, &having)?;
    for (recorded, data) in having {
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
    // Not what a shared library exports for any module to define: every
    // object reads such a variable where the loader says it is, by name.
    if bald_elf_replace_elf::shared() {
        names.retain(|name| !bald_elf_replace_tls::interposable(image, name));
    }
    let users = tables.users(&names).ok_or("an input that may read thread-local data is unreadable")?;
    if changed.len() + users.len() > 2 * MOST {
        return Err(format!("more than {} objects read thread-local data, which a full link places sooner", 2 * MOST));
    }
    sooner(changed, &users)?;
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
