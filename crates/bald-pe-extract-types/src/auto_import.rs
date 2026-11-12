//! GNU auto-imports join the ordinary ordered archive frontier.
use crate::names::ArchiveNames;
use rustc_hash::FxHashMap;

pub fn aliases(names: &mut ArchiveNames<'_>) -> FxHashMap<usize, usize> {
    // Intern bare spellings up front, including names first referenced by
    // a lazy member, so selecting members needs no additional symbol scans.
    let mut aliases = FxHashMap::with_capacity_and_hasher(names.import_names().len(), Default::default());
    let mut missing = Vec::new();
    for (slot, name) in names.import_names() {
        let Some(public) = name.strip_prefix(b"__imp_") else { continue };
        if let Some(public) = names.lookup(public) {
            aliases.insert(public, slot);
        } else {
            missing.push((slot, public.to_vec()));
        }
    }
    for (slot, public) in missing {
        aliases.insert(names.intern_owned(public), slot);
    }
    aliases
}
