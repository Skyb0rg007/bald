//! GNU auto-imports join the ordinary ordered archive frontier.
use crate::names::ArchiveNames;
use rustc_hash::FxHashMap;
use std::borrow::Cow;

pub fn aliases(names: &mut ArchiveNames<'_>) -> FxHashMap<usize, usize> {
    // Intern bare spellings up front, including names first referenced by
    // a lazy member, so selecting members needs no additional symbol scans.
    let mut aliases = FxHashMap::with_capacity_and_hasher(names.import_names().len(), Default::default());
    let mut missing = Vec::new();
    for (slot, name) in names.import_names() {
        let public = &name[6..];
        let hash = ArchiveNames::hash(public);
        if let Some(public) = names.lookup_hashed(public, hash) {
            aliases.insert(public, slot);
        } else {
            let public = match name {
                Cow::Borrowed(bytes) => Cow::Borrowed(&bytes[6..]),
                Cow::Owned(_) => Cow::Owned(public.to_vec()),
            };
            missing.push((slot, public, hash));
        }
    }
    for (slot, public, hash) in missing {
        // Distinct import spellings have distinct bare names. Nothing added
        // after the first lookup can have inserted another missing name.
        aliases.insert(names.insert_missing_hashed(public, hash), slot);
    }
    aliases
}
