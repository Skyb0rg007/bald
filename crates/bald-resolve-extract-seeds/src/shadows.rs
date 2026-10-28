//! Where an input defines a name after an archive providing it, which
//! keeps the member out for references read after the input.

use std::ops::Range;

use bald_input_name::NameHashKeys;
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_lazy_table::LazyTable;
use bald_resolve_scan_order::ScanOrder;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::FileSeed;

/// Where a shared library or an object defines a name after an archive that
/// provides it. GNU ld scans an archive only at its position, and lld lets
/// the later definition replace the lazy one: either way a reference read
/// after the input binds to it rather than extracting the earlier member.
/// One read before still extracts the member it picked if GNU ld's scan
/// reaches that first; otherwise GNU ld binds it to the definition, and so
/// does bald. Keyed by table entry, valued by the first such input's index.
#[derive(Default)]
pub struct DsoShadows {
    pub first: FxHashMap<usize, usize>,
    /// The same for objects alone: a hidden reference binds to no shared
    /// library's definition.
    regular: FxHashMap<usize, usize>,
    /// The LTO plugin's objects. They sit where the first IR file did, but
    /// a reference codegen added (a library call) is read after every
    /// input, as GNU ld's rescan and lld read it.
    lto_objects: Range<usize>,
    /// Entries the IR referenced itself; those keep the objects' position.
    lto_references: FxHashSet<usize>,
    /// Entries an --as-needed shared library defines after their first
    /// archive provider, which only a reference codegen added binds to.
    /// Filled only when there are LTO objects.
    codegen: FxHashSet<usize>,
    /// The same entries, valued by each such library in input order: a
    /// reference read before one binds to the first, and so needs it, where
    /// GNU ld's scan reaches it before the member the reference picked.
    needed: FxHashMap<usize, Vec<usize>>,
}

impl DsoShadows {
    pub fn regular_definition(&mut self, key: usize, position: usize) {
        self.first
            .entry(key)
            .and_modify(|at| *at = (*at).min(position))
            .or_insert(position);
        self.regular
            .entry(key)
            .and_modify(|at| *at = (*at).min(position))
            .or_insert(position);
    }
    /// No input defines a name after its first provider.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.first.is_empty() && self.needed.is_empty()
    }

    /// Whether a plain reference from input `file` binds to a later input.
    #[inline]
    pub fn hides(&self, entry: &QueueEntry<'_>, file: usize, order: &ScanOrder) -> bool {
        if entry.local {
            return self.hides_regular(entry, file, order);
        }
        // `codegen` holds only `needed`'s entries.
        if (self.first.is_empty() && self.needed.is_empty()) || entry.upgrade_common {
            return false;
        }
        let key = entry.entry.key();
        let added_by_codegen =
            || self.lto_objects.contains(&file) && !self.lto_references.contains(&key);
        let hidden = match self.first.get(&key) {
            Some(&library) => read_first(order, library, entry, file) || added_by_codegen(),
            None => self.codegen.contains(&key) && added_by_codegen(),
        };
        // GNU ld reads the first such library after the reference with the
        // name still undefined, so keeps it and its definition.
        hidden
            || self.needed.get(&key).is_some_and(|libraries| {
                libraries
                    .iter()
                    .find(|&&library| library > file)
                    .is_some_and(|&library| read_first(order, library, entry, file))
            })
    }

    /// Conditional providers need an activation decision for DSO references;
    /// a shared reference alone may not keep a provider named in DT_NEEDED.
    pub fn has_conditional(&self) -> bool {
        !self.needed.is_empty()
    }

    pub fn conditional_for(
        &self,
        entry: &QueueEntry<'_>,
        file: usize,
        order: &ScanOrder,
    ) -> Vec<usize> {
        if entry.local
            || entry.upgrade_common
            || self
                .first
                .get(&entry.entry.key())
                .is_some_and(|&definer| read_first(order, definer, entry, file))
        {
            return Vec::new();
        }
        self.needed
            .get(&entry.entry.key())
            .into_iter()
            .flatten()
            .copied()
            .filter(|&definer| definer > file && read_first(order, definer, entry, file))
            .collect()
    }

    /// Whether an --as-needed library defines entry `key` after an archive
    /// provider (see [`Self::needed_by_object`]).
    #[inline]
    pub fn as_needed_definer(&self, key: usize) -> bool {
        self.needed.contains_key(&key)
    }

    /// Whether object `file`'s plain reference makes an --as-needed library
    /// defining its name needed before GNU ld's scan reaches the member it
    /// would extract: a command-line root for the name then finds it
    /// defined, as the object does.
    pub fn needed_by_object(&self, entry: &QueueEntry<'_>, file: usize, order: &ScanOrder) -> bool {
        !entry.local
            && !entry.upgrade_common
            && (self.needed.get(&entry.entry.key())).is_some_and(|libraries| {
                (libraries.iter().find(|&&library| library > file))
                    .is_some_and(|&library| read_first(order, library, entry, file))
            })
    }

    /// The inputs inside a group that define a name after its first
    /// provider, by entry key, and whether each is an object (a hidden
    /// reference binds to no shared library's definition): a member of an
    /// archive before such an input in its group, extracted on a later pass
    /// over the group, finds the name defined.
    pub fn grouped(&self, order: &ScanOrder) -> impl Iterator<Item = (usize, usize, bool)> {
        let any = self.first.iter().map(|(&key, &input)| (key, input, false));
        let regular = self.regular.iter().map(|(&key, &input)| (key, input, true));
        any.chain(regular)
            .filter(|&(_, input, _)| order.grouped(input))
    }

    /// Whether a non-default-visibility reference from input `file` binds to
    /// a later object.
    fn hides_regular(&self, entry: &QueueEntry<'_>, file: usize, order: &ScanOrder) -> bool {
        self.regular
            .get(&entry.entry.key())
            .is_some_and(|&object| read_first(order, object, entry, file))
    }
}

/// Whether GNU ld reads the input at `definer`, the first after the name's
/// first provider to define it, before the member a reference from input
/// `file` extracts: it is read already, or comes first in the scan from
/// `file`, or the scan never reaches the member (where lld takes it).
#[inline]
fn read_first(order: &ScanOrder, definer: usize, entry: &QueueEntry<'_>, file: usize) -> bool {
    let member = entry.target();
    definer < file
        || order.backward(member, file)
        || order.key(definer, file) < order.key(member, file)
}

/// Gather the shared definitions that follow an archive provider.
pub fn dso_shadows<'link, R>(
    name_hash_keys: &NameHashKeys,
    lazy: &LazyTable,
    file_seeds: &[FileSeed<'link, '_>],
    (lto_objects, lto_references): (Range<usize>, &[String]),
    rename: &R,
) -> DsoShadows
where
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    let mut shadows = DsoShadows::default();
    for (file_index, file) in file_seeds.iter().enumerate() {
        for entry in file
            .shadows
            .iter()
            .chain(file.strong_shadows.iter().filter(|_| file.dso))
        {
            shadows.first.entry(entry.key()).or_insert(file_index);
            if !file.dso {
                shadows.regular.entry(entry.key()).or_insert(file_index);
            }
        }
        for entry in &file.codegen_shadows {
            shadows
                .needed
                .entry(entry.key())
                .or_default()
                .push(file_index);
        }
        if !lto_objects.is_empty() {
            shadows
                .codegen
                .extend(file.codegen_shadows.iter().map(|entry| entry.key()));
        }
    }
    if (shadows.first.is_empty() && shadows.needed.is_empty()) || lto_objects.is_empty() {
        return shadows;
    }
    shadows.lto_objects = lto_objects;
    for name in lto_references {
        let name = rename(name.as_bytes()).unwrap_or(name.as_bytes());
        if let Some(entry) = lazy.entry_by_name(name_hash_keys, name) {
            shadows.lto_references.insert(entry.key());
        }
    }
    shadows
}
