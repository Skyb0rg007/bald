//! Exact group-rescan flags, materialized only when a literal name is used.
pub mod eager;
use bald_input_name::{NameHashKeys, name_confirm};
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::Visit;
use hashbrown::{HashTable, hash_table::Entry};
use rayon::prelude::*;
use rustc_hash::FxHashSet;
use std::borrow::Cow;

pub const SEEN: u8 = 1;
pub const DEFINED: u8 = 2;
pub const WEAK_ONLY: u8 = 4;
pub(crate) const COMMON: u8 = 8;
pub(crate) const WEAK_DEFINED: u8 = 16;

#[inline]
pub fn note_definition(flags: &mut u8, weak: bool) {
    if weak {
        if *flags & (DEFINED | COMMON) == 0 {
            *flags |= WEAK_DEFINED;
        }
    } else {
        *flags = (*flags | DEFINED) & !WEAK_DEFINED;
    }
}

/// How a symbol refers to a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reference {
    Strong,
    Common,
    Weak,
}

/// A symbol an eager input reads, in the group-rescan order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Event {
    StrongReference = 0,
    Common = 1,
    StrongDefinition = 2,
    WeakReference = 3,
    WeakDefinition = 4,
}

impl Event {
    /// Record the event in `flags`: whether it grows GNU's undefined list.
    #[inline]
    pub fn note(self, flags: &mut u8) -> bool {
        match self {
            Self::StrongReference => note_reference(flags, Reference::Strong),
            Self::Common => note_reference(flags, Reference::Common),
            Self::WeakReference => note_reference(flags, Reference::Weak),
            Self::StrongDefinition => {
                note_definition(flags, false);
                false
            }
            Self::WeakDefinition => {
                note_definition(flags, true);
                false
            }
        }
    }
}

/// A COMMON after a weak reference does not grow GNU's undefined list;
/// a strong reference does, even when the name was observed weakly first.
#[inline]
pub fn note_reference(flags: &mut u8, kind: Reference) -> bool {
    if *flags & DEFINED != 0 || kind != Reference::Common && *flags & WEAK_DEFINED != 0 {
        return false;
    }
    if kind == Reference::Common {
        let promoted = *flags & WEAK_DEFINED != 0;
        *flags = (*flags | COMMON) & !WEAK_DEFINED;
        if promoted {
            *flags = (*flags | SEEN) & !WEAK_ONLY;
            return false;
        }
    }
    if kind == Reference::Weak {
        if *flags & SEEN == 0 {
            *flags |= SEEN | WEAK_ONLY;
        }
    } else if *flags & SEEN == 0 || kind == Reference::Strong && *flags & WEAK_ONLY != 0 {
        *flags = (*flags | SEEN) & !WEAK_ONLY;
        return true;
    }
    false
}
#[derive(Clone)]
struct State<'link> {
    name: Cow<'link, [u8]>,
    confirm: u64,
    flags: u8,
}
/// A mapped spelling and its identity in the parser's name-hash context.
#[derive(Clone, Copy, Default)]
pub struct EagerName<'link> {
    pub bytes: &'link [u8],
    pub confirm: u64,
}
impl<'link> EagerName<'link> {
    /// A rename invalidates the cached identity. Without keys the identity is
    /// unused by the original small-table tracker.
    #[inline]
    pub(crate) fn new(
        keys: Option<&NameHashKeys>,
        original: &'link [u8],
        cached: Option<u64>,
        renamed: Option<&'link [u8]>,
    ) -> Self {
        let bytes = renamed.unwrap_or(original);
        let confirm =
            keys.map_or(0, |keys| cached.filter(|_| renamed.is_none()).unwrap_or_else(|| name_confirm(keys, bytes)));
        Self { bytes, confirm }
    }

    pub fn hashed(keys: &NameHashKeys, bytes: &'link [u8]) -> Self {
        Self { bytes, confirm: name_confirm(keys, bytes) }
    }
}
pub type EagerEvent<'link> = (Visit, EagerName<'link>, Event);

#[derive(Clone)]
pub struct GrowingPasses<'link> {
    keys: &'link NameHashKeys,
    names: HashTable<State<'link>>,
    eager: Vec<EagerEvent<'link>>,
    read: usize,
    commons: bool,
    changed: FxHashSet<(u32, u32)>,
}

impl<'link> GrowingPasses<'link> {
    pub fn new(
        keys: &'link NameHashKeys,
        eager: Vec<EagerEvent<'link>>,
        roots: &[bald_script_name::Name],
        lazy: &LazyTable,
    ) -> Self {
        // The caller already sorted the original events. Indexed collection
        // preserves the order of every retained equal-visit event.
        let prepare =
            |(visit, name, kind): EagerEvent<'link>| lazy.may_query(name.confirm).then_some((visit, name, kind));
        let eager = if eager.len() >= 16_384 && rayon::current_num_threads() > 1 {
            eager.into_par_iter().filter_map(prepare).collect()
        } else {
            eager.into_iter().filter_map(prepare).collect()
        };
        let mut result = Self {
            keys,
            names: HashTable::new(),
            eager,
            read: 0,
            commons: lazy.has_common_queries(),
            changed: FxHashSet::default(),
        };
        for root in roots {
            let hash = name_confirm(keys, root.as_bytes());
            *result.state(hash, Cow::Owned(root.as_bytes().to_vec())) |= SEEN;
        }
        result
    }

    #[inline]
    fn state(&mut self, hash: u64, name: Cow<'link, [u8]>) -> &mut u8 {
        match self.names.entry(hash, |prior| prior.name.as_ref() == name.as_ref(), |prior| prior.confirm) {
            Entry::Occupied(entry) => &mut entry.into_mut().flags,
            Entry::Vacant(entry) => &mut entry.insert(State { name, confirm: hash, flags: 0 }).into_mut().flags,
        }
    }

    pub fn allows(&mut self, visit: Visit) -> bool {
        while let Some((at, name, kind)) = self.eager.get_mut(self.read) {
            if *at > visit {
                break;
            }
            let (at, name, kind) = (*at, std::mem::take(name), *kind);
            let flags = self.state(name.confirm, Cow::Borrowed(name.bytes));
            if kind.note(flags) {
                self.changed.insert(at.group_pass());
            }
            self.read += 1;
        }
        let (rank, pass) = visit.group_pass();
        pass == 0 || self.changed.contains(&(rank, pass - 1))
    }

    pub fn extracted<R: Fn(&[u8]) -> Option<&'link [u8]>>(
        &mut self,
        lazy: &LazyTable,
        visit: Visit,
        symbols: &[LazySym<'link>],
        metadata: &[GsymMeta],
        entries: &[Option<EntryRef<'_>>],
        rename: &R,
    ) {
        let keys = self.keys;
        let hash = |index: usize, name: &[u8], renamed: bool| {
            if renamed {
                name_confirm(keys, name)
            } else {
                metadata.get(index).map_or_else(|| name_confirm(keys, name), |m| m.c)
            }
        };
        // Weak names precede references; definitions follow them, as in the
        // original tracker. Prune only literal spellings never queried by any
        // potential input. This is not provider/default-version alias pruning.
        for (index, symbol) in symbols.iter().enumerate() {
            if let LazySym::WeakUndef(name) = symbol {
                let renamed = rename(name);
                let name = renamed.unwrap_or(name);
                let hash = hash(index, name, renamed.is_some());
                if lazy.may_query(hash) {
                    let flags = self.state(hash, Cow::Borrowed(name));
                    note_reference(flags, Reference::Weak);
                }
            }
        }
        for (index, (symbol, entry)) in symbols.iter().zip(entries).enumerate() {
            let (name, common, renamed) = match symbol {
                LazySym::StrongUndef(name) => {
                    let renamed = rename(name);
                    (renamed.unwrap_or(name), false, renamed.is_some())
                }
                LazySym::Common(name) => (*name, true, false),
                LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::StrongDef(_) => continue,
            };
            let hash = hash(index, name, renamed);
            if lazy.may_query(hash) {
                let flags = self.state(hash, Cow::Borrowed(name));
                if (common
                    || *flags & WEAK_ONLY != 0
                    || entry.is_none_or(|entry| !entry.definition_state(lazy).is_defined()))
                    && note_reference(flags, if common { Reference::Common } else { Reference::Strong })
                {
                    self.changed.insert(visit.group_pass());
                }
            }
        }
        // The ordered drain raises every selected member's definitions before
        // calling us. These states only increase until replay, which creates a
        // fresh tracker. Ordinary references therefore need no duplicate flag;
        // COMMON references bypass that state check and still need the flag.
        debug_assert!(
            !lazy.filters_definitions()
                || symbols.iter().zip(entries).enumerate().all(|(i, (s, e))| {
                    !matches!(s, LazySym::Def(_) | LazySym::StrongDef(_))
                        || e.is_some_and(|e| e.regular_state(lazy).is_defined())
                        || metadata.get(i).is_some_and(|m| lazy.definition_is_unused(m))
                })
        );
        if !self.commons {
            return;
        }
        for (index, symbol) in symbols.iter().enumerate() {
            if let LazySym::Def(name) | LazySym::StrongDef(name) = symbol {
                let hash = hash(index, name, false);
                if lazy.may_query(hash) && lazy.may_query_common(hash) {
                    note_definition(self.state(hash, Cow::Borrowed(name)), matches!(symbol, LazySym::Def(_)));
                }
            }
        }
    }
}

#[cfg(test)]
mod definition_tests;
#[cfg(test)]
mod tests;
