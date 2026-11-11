//! Definitions binding archive references after their input is read.
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_scan_order::ScanOrder;
use rustc_hash::{FxHashMap, FxHashSet};
pub mod common_names;
pub mod commons;
mod native;
use bald_resolve_lazy_providers::MemberIndex;
use bald_resolve_lazy_table::{EntryRef, LazyTable};
#[derive(Clone)]
pub struct ConditionalProvider {
    libraries: Vec<usize>,
    unique_member: Option<MemberIndex>,
}
use std::ops::Range;
/// Where a shared library or an object defines a name after an archive that
/// provides it. GNU ld scans an archive only at its position, and lld lets
/// the later definition replace the lazy one: either way a reference read
/// after the input binds to it rather than extracting the earlier member.
/// One read before still extracts the member it picked if GNU ld's scan
/// reaches that first; otherwise GNU ld binds it to the definition, and so
/// does bald. Keyed by table entry, valued by the first such input's index.
#[derive(Clone, Default)]
pub struct DsoShadows {
    /// Replayed IR facts: bit 1 static definition, bit 2 weak reference, bit 4 shared provider.
    pub original_ir: FxHashMap<usize, u8>,
    pub plugin_inputs: FxHashSet<usize>,
    /// Native references embedded beside IR still carry ordinary reference flags.
    native_plugin_references: FxHashSet<(usize, usize)>,
    /// Default aliases and native-weak replacements do not inherit GNU's IR reference flag.
    pub plugin_version_aliases: FxHashSet<(usize, usize)>,
    /// Group libraries already retained on their initial read still defer callback decisions.
    pub first_read_libraries: FxHashSet<usize>,
    pub first: FxHashMap<usize, usize>,
    after_group: FxHashMap<usize, usize>,
    active_inputs: Vec<usize>,
    /// The same for objects alone: a hidden reference binds to no shared
    /// library's definition.
    pub regular: FxHashMap<usize, usize>,
    /// The LTO plugin's objects. They sit where the first IR file did, but
    /// compiler-added references appear after the initial scan, then inspect
    /// unversioned conditional providers from the insertion point on GNU rescan.
    pub lto_objects: Range<usize>,
    /// Entries the IR referenced itself; those keep the objects' position.
    pub lto_references: FxHashSet<usize>,
    /// Entries an --as-needed shared library defines after their first
    /// archive provider, which only a reference codegen added binds to.
    /// Filled only when there are LTO objects.
    pub codegen: FxHashSet<usize>,
    /// The same entries, valued by each such library in input order: a
    /// reference read before one binds to the first, and so needs it, where
    /// GNU ld's scan reaches it before the member the reference picked.
    pub needed: FxHashMap<usize, ConditionalProvider>,
}
impl DsoShadows {
    pub fn activate(&mut self, input: usize, entries: impl Iterator<Item = usize>) {
        for key in entries {
            self.first.entry(key).and_modify(|old| *old = (*old).min(input)).or_insert(input);
        }
    }
    pub fn activate_after_group(&mut self, boundary: usize, entries: impl Iterator<Item = usize>) {
        for key in entries {
            self.after_group.entry(key).and_modify(|old| *old = (*old).min(boundary)).or_insert(boundary);
        }
    }
    pub fn record_active(&mut self, input: usize) {
        if !self.active_inputs.contains(&input) {
            self.active_inputs.push(input);
        }
    }
    pub fn is_active(&self, input: usize) -> bool {
        self.active_inputs.contains(&input)
    }
    /// Preserve replay for compacted duplicate or version-alias providers.
    pub fn conditional(&mut self, lazy: &LazyTable, entry: EntryRef<'_>, library: usize, unaliased: bool) {
        let unique = unaliased && !entry.dup() && !entry.multi();
        let provider = self.needed.entry(entry.key()).or_insert_with(|| ConditionalProvider {
            libraries: Vec::new(),
            unique_member: unique.then(|| entry.as_match(lazy).member),
        });
        if !unique {
            provider.unique_member = None;
        }
        provider.libraries.push(library);
    }
    pub fn selected_conditional_provider(&self, selected: &[bool]) -> bool {
        self.needed.values().any(|provider| match provider.unique_member {
            None => true,
            // A needed library can settle a reference read after it even
            // when the archive precedes both. Activation must replay that
            // backward fallback as well as forward archive choices.
            Some(member) => selected[member.index()],
        })
    }
    /// A later DSO matters only if a selected member and a still-later reference straddle it.
    pub fn selected_later_boundary(&self, selected: &[bool]) -> Option<usize> {
        self.needed
            .values()
            .filter_map(|provider| {
                let member = provider.unique_member?.index();
                selected[member]
                    .then(|| provider.libraries.iter().copied().filter(|&input| input > member).min())
                    .flatten()
            })
            .min()
    }
    pub fn later_selected_reference(&self, selected: &[bool], key: usize, source: usize) -> bool {
        self.needed.get(&key).is_some_and(|provider| {
            provider.unique_member.is_some_and(|member| {
                selected[member.index()]
                    && provider.libraries.iter().any(|&input| member.index() < input && input < source)
            })
        })
    }
    /// A shared definition settles a default version's plain alias too.
    pub fn shared_before_member(&self, entry: EntryRef<'_>, member: usize, lazy: &LazyTable) -> bool {
        self.first.get(&entry.key()).is_some_and(|&input| self.is_active(input))
            || self.after_group.get(&entry.key()).is_some_and(|&end| end < member)
            || entry.default_plain(lazy).is_some_and(|plain| self.shared_before_member(plain, member, lazy))
    }
    pub fn regular_definition(&mut self, key: usize, position: usize) {
        self.first.entry(key).and_modify(|at| *at = (*at).min(position)).or_insert(position);
        self.regular.entry(key).and_modify(|at| *at = (*at).min(position)).or_insert(position);
    }
    /// No input defines a name after its first provider.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.first.is_empty() && self.needed.is_empty() && self.after_group.is_empty()
    }

    /// Whether a plain reference from input `file` binds to a later input.
    #[inline]
    pub fn hides(&self, entry: &QueueEntry<'_>, file: usize, order: &ScanOrder, regular: bool) -> bool {
        if entry.local {
            return regular
                && !entry.expression
                && order.rescanned_at_end(entry.target())
                && self.regular.contains_key(&entry.entry.key())
                || self.hides_regular(entry, file, order);
        }
        // `codegen` holds only `needed`'s entries.
        if (self.first.is_empty() && self.needed.is_empty() && self.after_group.is_empty()) || entry.upgrade_common {
            return false;
        }
        let key = entry.entry.key();
        let rescan =
            regular && !entry.expression && (order.rescanned_at_end(entry.target()) || order.rescanned_at_end(file));
        if rescan && (self.regular.contains_key(&key) || order.rescanned_at_end(file) && self.first.contains_key(&key))
        {
            return true;
        }
        if self.after_group.get(&key).is_some_and(|&boundary| {
            (!rescan || entry.target() > boundary) && (file > boundary || entry.target() > boundary)
        }) {
            return true;
        }
        let precedes = |library| !rescan || library < entry.target();
        let added_by_codegen = || self.lto_objects.contains(&file) && !self.lto_references.contains(&key);
        let hidden = match self.first.get(&key) {
            Some(&library) => precedes(library) && read_first(order, library, entry, file) || added_by_codegen(),
            None => self.codegen.contains(&key) && added_by_codegen(),
        };
        // GNU ld reads the first such library after the reference with the
        // name still undefined, so keeps it and its definition.
        hidden
            || self.needed.get(&key).is_some_and(|libraries| {
                libraries
                    .libraries
                    .iter()
                    .find(|&&library| {
                        (!entry.expression || self.is_active(library))
                            && (self.is_active(library)
                                || !self.plugin_inputs.contains(&file)
                                || !self.plugin_version_aliases.contains(&(key, library))
                                || self.native_plugin_references.contains(&(file, key)))
                            && ((self.is_active(library) && library < file)
                                || conditional_first(order, library, entry, file))
                    })
                    .is_some_and(|&library| precedes(library) && read_first(order, library, entry, file))
            })
    }

    /// Compiler-added references read libraries after the generated objects'
    /// insertion point. A passed, unneeded DSO before that point stays dropped.
    pub fn hides_plugin_reference(&self, entry: &QueueEntry<'_>, boundary: usize, order: &ScanOrder) -> bool {
        if entry.upgrade_common {
            return false;
        }
        let key = entry.entry.key();
        let before = |input: usize| input < boundary || input < entry.target();
        if entry.local {
            return self.regular.contains_key(&key);
        }
        // Already selected native definitions settle new codegen references,
        // even when their original position follows the lazy provider.
        self.first.get(&key).copied().is_some_and(|input| before(input) || self.regular.contains_key(&key))
            || self.after_group.get(&key).copied().is_some_and(before)
            || self.needed.get(&key).is_some_and(|providers| {
                providers.libraries.iter().any(|&library| {
                    self.is_active(library)
                        || library >= boundary
                            && (library < entry.target() && !self.plugin_version_aliases.contains(&(key, library))
                                // Passed archives cannot be reopened by generated input.
                                || !self.lto_objects.is_empty()
                                    && order.common_backward(entry.target(), self.lto_objects.start))
                })
            })
    }

    /// Conditional providers need an activation decision for DSO references;
    /// a shared reference alone may not keep a provider named in DT_NEEDED.
    pub fn has_conditional(&self) -> bool {
        !self.needed.is_empty()
    }

    pub fn conditional_for(&self, entry: &QueueEntry<'_>, file: usize, order: &ScanOrder) -> Vec<usize> {
        if entry.local
            || entry.upgrade_common
            || self.first.get(&entry.entry.key()).is_some_and(|&definer| read_first(order, definer, entry, file))
        {
            return Vec::new();
        }
        self.needed
            .get(&entry.entry.key())
            .into_iter()
            .flat_map(|provider| &provider.libraries)
            .copied()
            .filter(|&definer| {
                (!order.grouped(definer)
                    || order.backward(definer, file)
                    || self.is_active(definer)
                    || self.first_read_libraries.contains(&definer)
                    || conditional_first(order, definer, entry, file))
                    && read_first(order, definer, entry, file)
            })
            .collect()
    }

    /// Whether an --as-needed library defines entry `key` after an archive
    /// provider (see [`Self::needed_by_object`]).
    #[inline]
    pub fn as_needed_definer(&self, key: usize) -> bool {
        self.needed.contains_key(&key)
    }

    /// A command-line root cannot activate a conditional shared definition.
    /// Active shared providers and regular definitions retain ordinary order.
    pub fn hides_root(&self, entry: &QueueEntry<'_>, order: &ScanOrder) -> bool {
        if entry.local {
            return self.original_ir.get(&entry.entry.key()).is_some_and(|bits| bits & 5 != 0)
                || self.regular.get(&entry.entry.key()).is_some_and(|&input| read_first(order, input, entry, 0));
        }
        self.original_ir.get(&entry.entry.key()).is_some_and(|bits| bits & 5 != 0)
            || self.first.get(&entry.entry.key()).is_some_and(|&input| read_first(order, input, entry, 0))
            || self.after_group.get(&entry.entry.key()).is_some_and(|&boundary| entry.target() > boundary)
    }

    /// Whether object `file`'s plain reference makes an --as-needed library
    /// defining its name needed before GNU ld's scan reaches the member it
    /// would extract: a command-line root for the name then finds it
    /// defined, as the object does.
    pub fn needed_by_object(&self, entry: &QueueEntry<'_>, file: usize, order: &ScanOrder) -> bool {
        !entry.expression
            && !entry.local
            && !entry.upgrade_common
            && (self.needed.get(&entry.entry.key())).is_some_and(|libraries| {
                (libraries.libraries.iter().find(|&&library| {
                    (self.is_active(library) && library < file) || conditional_first(order, library, entry, file)
                }))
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
        any.chain(regular).filter(|&(_, input, _)| order.grouped(input))
    }

    /// Whether a non-default-visibility reference from input `file` binds to
    /// a later object.
    fn hides_regular(&self, entry: &QueueEntry<'_>, file: usize, order: &ScanOrder) -> bool {
        self.regular.get(&entry.entry.key()).is_some_and(|&object| read_first(order, object, entry, file))
    }
}

/// Whether GNU ld reads the input at `definer`, the first after the name's
/// first provider to define it, before the member a reference from input
/// `file` extracts: it is read already, or comes first in the scan from
/// `file`, or the scan never reaches the member (where lld takes it).
#[inline]
fn read_first(order: &ScanOrder, definer: usize, entry: &QueueEntry<'_>, file: usize) -> bool {
    let member = entry.target();
    definer < file || order.backward(member, file) || order.key(definer, file) < order.key(member, file)
}

// A DSO preceding its referrer inside a group is next read on the rescan.
// It binds before a later group's/archive's provider, not before a member
// reached during the current pass of its own group.
fn conditional_first(order: &ScanOrder, library: usize, entry: &QueueEntry<'_>, file: usize) -> bool {
    library > file || order.grouped(library) && order.key(library, file) < order.key(entry.target(), file)
}
