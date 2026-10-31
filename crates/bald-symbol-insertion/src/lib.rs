//! Preserve parse-time names before extraction and wrapping rewrite file maps.
use bald_input_types::{LazySym, RawInput};
pub fn names<'a>(
    storage: &'a bald_input_storage::LinkStorage,
    raw: &[RawInput<'a>],
) -> Vec<&'a [u8]> {
    let mut names = Vec::new();
    let mut archives = std::collections::HashSet::new();
    for unit in raw {
        match unit {
            RawInput::Object(file) => names.extend(
                file.symbols[file.first_global..]
                    .iter()
                    .map(|s| file.sym_name(s)),
            ),
            RawInput::Member(member) => {
                let archive = &member.name[..member.archive_name_len as usize];
                if !archive.is_empty() {
                    if archives.contains(archive) {
                        continue;
                    }
                    if let Some(index) = storage.archive_symbols(archive) {
                        archives.insert(archive);
                        names.extend(index);
                        continue;
                    }
                }
                names.extend(member.syms.iter().filter_map(|s| match s {
                    LazySym::Def(n) | LazySym::StrongDef(n) | LazySym::Common(n) => Some(*n),
                    LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => None,
                }));
            }
            RawInput::Dso(dso) => {
                let mut defs: Vec<_> = dso.defs.iter().collect();
                defs.sort_unstable_by_key(|(_, s)| dso.definition_index(s));
                names.extend(defs.into_iter().map(|(name, _)| *name));
            }
            RawInput::Lto(_) => {}
        }
    }
    names
}

pub fn ranks<'a>(
    resolution: &bald_resolve_types::Resolution<'_>,
    names: impl Iterator<Item = &'a [u8]>,
) -> Vec<usize> {
    let mut ranks = vec![usize::MAX; resolution.globals.len()];
    let mut next = 0;
    for name in names {
        if let Some(id) = resolution.lookup_idx(name)
            && ranks[id.index()] == usize::MAX
        {
            ranks[id.index()] = next;
            next += 1;
        }
    }
    for id in resolution.file_globals.iter().flat_map(|ids| ids.iter()) {
        if ranks[id.index()] == usize::MAX {
            ranks[id.index()] = next;
            next += 1;
        }
    }
    ranks
}
