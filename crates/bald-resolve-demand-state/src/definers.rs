//! Which shared libraries define a name, remembered across demand queries.
//!
//! GNU --as-needed demand asks, for each candidate reference, whether any
//! library before the one under query defines the name; on libmergedlo
//! that is 360k questions about 1.3k names over a hundred libraries each.
//! The answer depends only on the name and each library's definitions, so
//! it is computed once per name. A library recorded here is trusted only
//! while it is the same library (by source identity) at the same position
//! and its definitions have not been edited since; otherwise it is asked.
use bald_dynamic::SharedObject;
use rustc_hash::FxHashMap;
use std::sync::{Arc, Mutex};

/// The libraries defining one name, as (input position, source identity),
/// and how many inputs the search covered.
pub type Entry = Arc<(usize, Box<[(usize, usize)]>)>;

#[derive(Default)]
pub struct Definers {
    names: Mutex<FxHashMap<Box<[u8]>, Entry>>,
}

impl Definers {
    /// The libraries among `libraries` (input position, library: every
    /// library of the first `covered` inputs) that define `name`, computed
    /// on first use of `name`.
    pub fn of<'a, 'link: 'a>(
        &self,
        name: &[u8],
        covered: usize,
        libraries: impl Iterator<Item = (usize, &'a SharedObject<'link>)>,
    ) -> Entry {
        if let Some(entry) = self.names.lock().unwrap_or_else(|poison| poison.into_inner()).get(name) {
            return entry.clone();
        }
        let hash = bald_dso_definitions::name_hash(name);
        let found = libraries
            .filter(|(_, dso)| dso.defs.contains_key_hashed(name, hash))
            .map(|(index, dso)| (index, dso.source_identity()))
            .collect();
        let entry: Entry = Arc::new((covered, found));
        let mut names = self.names.lock().unwrap_or_else(|poison| poison.into_inner());
        names.entry(name.into()).or_insert(entry).clone()
    }
}

/// Whether `dso`, at input `index`, defines `name`, from `entry` when the
/// entry can vouch for this library, else by asking it.
pub fn defines(entry: &Entry, index: usize, dso: &SharedObject<'_>, name: &[u8], hash: u32) -> bool {
    let (covered, found) = &**entry;
    if dso.defs.is_edited() || index >= *covered {
        return dso.defs.contains_key_hashed(name, hash);
    }
    match found.binary_search_by_key(&index, |&(at, _)| at) {
        Ok(at) if found[at].1 == dso.source_identity() => true,
        Ok(_) => dso.defs.contains_key_hashed(name, hash),
        Err(_) => false,
    }
}
