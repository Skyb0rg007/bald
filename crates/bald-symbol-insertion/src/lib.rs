//! Preserve parse-time names before extraction and wrapping rewrite file maps.
use bald_input_types::{FileRef, LazySym, RawInput};
use rustc_hash::{FxHashMap, FxHashSet};
const DEFINED: u8 = 0;
const LAZY: u8 = 1;
const STRONG_UNDEF: u8 = 2;
const WEAK_UNDEF: u8 = 3;
fn kind(undefined: bool, weak: bool) -> u8 {
    if !undefined {
        DEFINED
    } else if weak {
        WEAK_UNDEF
    } else {
        STRONG_UNDEF
    }
}
/// (input position, name, insertion kind).
pub type Name<'a> = (usize, &'a [u8], u8);
pub fn names<'a>(storage: &'a bald_input_storage::LinkStorage, raw: &[RawInput<'a>]) -> Vec<Name<'a>> {
    let mut names = Vec::new();
    let mut archives = FxHashSet::default();
    for (position, unit) in raw.iter().enumerate() {
        match unit {
            RawInput::Object(file) => names.extend(
                file.symbols[file.first_global..]
                    .iter()
                    .map(|s| (position, file.sym_name(s), kind(s.is_undef(), s.binding() == 2))),
            ),
            RawInput::Member(member) => {
                let archive = &member.name[..member.archive_name_len as usize];
                if !archive.is_empty() {
                    if archives.contains(archive) {
                        continue;
                    }
                    if let Some(index) = storage.archive_symbols(archive) {
                        archives.insert(archive);
                        names.extend(index.into_iter().map(|name| (position, name, LAZY)));
                        continue;
                    }
                }
                names.extend(member.syms.iter().filter_map(|s| match s {
                    LazySym::Def(n) | LazySym::StrongDef(n) | LazySym::Common(n) => Some((position, *n, LAZY)),
                    LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => None,
                }));
            }
            RawInput::Dso(dso) => {
                let mut defs: Vec<_> = dso.defs.iter().collect();
                defs.sort_unstable_by_key(|(_, s)| dso.definition_index(s));
                names.extend(defs.into_iter().map(|(name, _)| (position, *name, DEFINED)));
            }
            RawInput::Lto(_) => {}
        }
    }
    names
}

pub fn ranks<'a>(resolution: &bald_resolve_types::Resolution<'_>, names: impl Iterator<Item = &'a [u8]>) -> Vec<usize> {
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

/// Expand selected archive members where parsing their lazy definition caused
/// them to load. The armap itself does not contain undefined symbol names.
pub fn selected<'n, 'a>(
    names: &'n [Name<'a>],
    members: &[(usize, FileRef<'a>)],
    roots: impl Iterator<Item = &'a [u8]>,
) -> SelectedNames<'n, 'a> {
    if members.is_empty() {
        return SelectedNames { names: names.iter(), expanded: None };
    }
    // A member with just its one defining global adds no names when it is
    // loaded: the lazy event that can select it already inserted that name.
    // Check the actual event rather than assuming any archive-map order.
    if let [(at, file)] = members
        && let [symbol] = &file.symbols[file.first_global..]
        && !symbol.is_undef()
    {
        let defined = file.sym_name(symbol);
        if names.iter().any(|&(position, name, kind)| kind == LAZY && position <= *at && name == defined) {
            return SelectedNames { names: names.iter(), expanded: None };
        }
    }
    let mut replay = Replay {
        members,
        definitions: FxHashMap::default(),
        demanded: roots.collect(),
        available: FxHashSet::default(),
        emitted: vec![false; members.len()],
        result: Vec::with_capacity(names.len()),
        pending: Vec::new(),
    };
    for (index, (_, file)) in members.iter().enumerate() {
        for symbol in &file.symbols[file.first_global..] {
            if !symbol.is_undef() {
                replay.definitions.entry(file.sym_name(symbol)).or_insert(index);
            }
        }
    }
    let mut next_member = 0;
    for &(position, name, kind) in names {
        // Delayed extractions join when the selection actually loaded them.
        while next_member < members.len() && members[next_member].0 < position {
            replay.expand(next_member);
            replay.drain(position);
            next_member += 1;
        }
        replay.pending.push((name, kind));
        replay.drain(position);
    }
    for index in 0..members.len() {
        replay.expand(index);
        replay.drain(usize::MAX);
    }
    SelectedNames { names: names.iter(), expanded: Some(replay.result.into_iter()) }
}
struct Replay<'m, 'a> {
    members: &'m [(usize, FileRef<'a>)],
    definitions: FxHashMap<&'a [u8], usize>,
    demanded: FxHashSet<&'a [u8]>,
    available: FxHashSet<&'a [u8]>,
    emitted: Vec<bool>,
    result: Vec<&'a [u8]>,
    pending: Vec<(&'a [u8], u8)>,
}
impl<'a> Replay<'_, 'a> {
    fn expand(&mut self, index: usize) {
        if self.emitted[index] {
            return;
        }
        self.emitted[index] = true;
        let file = self.members[index].1;
        self.pending.extend(
            file.symbols[file.first_global..]
                .iter()
                .rev()
                .map(|s| (file.sym_name(s), kind(s.is_undef(), s.binding() == 2))),
        );
    }
    fn drain(&mut self, position: usize) {
        while let Some((name, kind)) = self.pending.pop() {
            self.result.push(name);
            if kind == LAZY {
                self.available.insert(name);
            }
            if kind == STRONG_UNDEF {
                self.demanded.insert(name);
            }
            if (kind == LAZY || kind == STRONG_UNDEF)
                && self.available.contains(name)
                && self.demanded.contains(name)
                && let Some(&index) = self.definitions.get(name)
                && self.members[index].0 <= position
            {
                self.expand(index);
            }
        }
    }
}

/// Avoid collecting a second name vector for links without extracted members.
pub struct SelectedNames<'n, 'a> {
    names: std::slice::Iter<'n, Name<'a>>,
    expanded: Option<std::vec::IntoIter<&'a [u8]>>,
}
impl<'a> Iterator for SelectedNames<'_, 'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<Self::Item> {
        match self.expanded.as_mut() {
            Some(expanded) => expanded.next(),
            None => self.names.next().map(|&(_, name, _)| name),
        }
    }
}
