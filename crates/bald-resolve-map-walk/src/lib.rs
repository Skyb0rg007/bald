//! Entries GNU ld's archive map has already found defined stay skipped.
mod references;
mod revisit;
mod skipped;
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::Definition;
use bald_resolve_lazy_table::{EntryRef, LazyTable, raise_definition_state};
use bald_resolve_scan_order::Visit;
use rayon::prelude::*;
use references::References;
use rustc_hash::FxHashSet;
use skipped::Skipped;

type MemberSymbols<'a, 'link, 'table> = (&'link [LazySym<'link>], &'link [GsymMeta], &'a [Option<EntryRef<'table>>]);

#[derive(Default)]
pub struct MapWalk {
    script: Option<Box<bald_resolve_script_opening::State>>,
    at: Option<(Visit, u32, usize)>,
    skipped: Skipped,
    revisit: revisit::Revisit,
    read: usize,
    references: References,
    /// Only COMMON upgrades consult the history. None keeps the full
    /// history for callers that have not supplied all their inputs.
    commons: Option<FxHashSet<usize>>,
    common_archives: Option<FxHashSet<usize>>,
}

impl MapWalk {
    #[expect(clippy::too_many_arguments)]
    pub fn script_providers<'link, 'roots, T: ExtractionInput<'link>, R: Fn(&[u8]) -> Option<&'link [u8]>>(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        rename: &R,
        commands: bald_resolve_script_opening::Commands<'_>,
        roots: impl Iterator<Item = &'roots bald_script_name::Name>,
        keep: impl FnMut(usize) -> Option<usize>,
    ) {
        self.script = bald_resolve_script_opening::State::new(keys, files, lazy, rename, commands, roots, keep);
    }
    pub fn script_libraries(&self) -> &[(usize, Option<usize>)] {
        self.script.as_ref().map_or(&[], |script| script.libraries())
    }
    #[inline]
    pub fn script_visit(&mut self, lazy: &LazyTable, visit: Visit) -> bool {
        self.script.as_mut().is_some_and(|script| {
            script.advance(lazy.order(), visit);
            script.group_allows(visit)
        })
    }
    #[inline]
    pub fn script_source(&self, lazy: &LazyTable, cause: &[u8]) -> Option<Visit> {
        self.script.as_ref().and_then(|script| script.source(lazy.order(), cause))
    }
    #[inline]
    pub fn script_allows(&mut self, lazy: &LazyTable, entry: &QueueEntry<'_>, cause: Option<&[u8]>) -> bool {
        self.script.as_mut().is_none_or(|script| script.allows(lazy.order(), entry, cause))
    }
    pub fn script_seeds<'table>(
        &mut self,
        keys: &NameHashKeys,
        lazy: &'table LazyTable,
    ) -> Vec<bald_resolve_script_opening::Seed<'table>> {
        self.script.as_mut().map_or_else(Vec::new, |script| script.seeds(keys, lazy))
    }
    pub fn script_cause(&mut self, command: usize, cause: &[u8]) {
        self.script.as_mut().unwrap().note_cause(command, cause.as_ptr() as usize);
    }
    pub fn finish_script(&mut self, lazy: &LazyTable) -> Option<Vec<bald_script_name::Name>> {
        self.script.as_mut().and_then(|script| script.finish(lazy.order()))
    }
    pub fn script_retention(&mut self, lazy: &LazyTable) -> Vec<(&[u8], usize, bool)> {
        self.script.as_mut().map_or_else(Vec::new, |script| script.retention(lazy.order()))
    }
    pub fn script_provided(&self) -> Option<Vec<(Vec<u8>, usize)>> {
        self.script.as_ref().and_then(|script| script.provided())
    }
    pub fn script_definitions(&self) -> Vec<Vec<u8>> {
        self.script.as_ref().map_or_else(Vec::new, |script| {
            script
                .provided()
                .into_iter()
                .flatten()
                .filter(|(name, _)| script.is_ready(name))
                .map(|(name, _)| name)
                .collect()
        })
    }
    /// Find every name that can ask whether the archive map skipped its
    /// provider. Include unselected members: extraction can reveal a COMMON
    /// after the map has already passed that name's strong definition.
    pub fn track_commons<'link, T: ExtractionInput<'link>, R: Fn(&[u8]) -> Option<&'link [u8]>>(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        rename: &R,
    ) {
        let collect = |(names, archives): &mut (FxHashSet<usize>, FxHashSet<usize>), file: &T| {
            let mut add = |name| {
                if let Some(entry) = lazy.entry_by_name(keys, name)
                    && entry.state_and_members(lazy).2.is_some()
                    && names.insert(entry.key())
                {
                    // Providers retain the first member of each archive,
                    // so mark whole archives, including duplicate members.
                    lazy.for_each_provider(entry, |member| {
                        archives.insert(lazy.order().archive_start(member));
                    });
                }
            };
            match file.extraction_view() {
                ExtractionView::Object(object) => {
                    // The parse saw every symbol; most objects have no COMMON.
                    if object.symbol_features.commons() == Some(false) {
                        return;
                    }
                    for symbol in &object.symbols[object.first_global..] {
                        if symbol.is_common() {
                            add(object.sym_name(symbol));
                        }
                    }
                }
                ExtractionView::Summary { syms, meta, .. } => {
                    // The scanner certifies that every symbol is strong, never COMMON.
                    if meta.first().is_some_and(|row| row.flags & GsymMeta::PLAIN_NATIVE_MEMBER != 0) {
                        return;
                    }
                    for symbol in syms {
                        if let LazySym::Common(name) = symbol {
                            add(name);
                        }
                    }
                }
                ExtractionView::Dso(_) => {}
            }
        };
        let (commons, archives) = if files.len() < 256 || rayon::current_num_threads() == 1 {
            let mut sets = (FxHashSet::default(), FxHashSet::default());
            for file in files {
                collect(&mut sets, file);
            }
            sets
        } else {
            files
                .par_iter()
                .fold(
                    || (FxHashSet::default(), FxHashSet::default()),
                    |mut sets, file| {
                        collect(&mut sets, file);
                        sets
                    },
                )
                .reduce(
                    || (FxHashSet::default(), FxHashSet::default()),
                    |(mut names, mut archives), (other_names, other_archives)| {
                        names.extend(other_names);
                        archives.extend(other_archives);
                        (names, archives)
                    },
                )
        };
        self.references.collect_members(keys, files, lazy, &commons, rename);
        self.commons = Some(commons);
        self.common_archives = Some(archives);
    }

    pub fn track_weak<'a, 'link, 'table: 'a, T: ExtractionInput<'link>>(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        sources: impl Iterator<Item = (usize, &'a [EntryRef<'table>], &'a [QueueEntry<'table>])> + Clone,
    ) {
        if let Some(commons) = &self.commons {
            self.references.seed(lazy, commons, sources);
            if self.references.has_history() {
                self.skipped.reserve(self.references.tracked_names());
                self.revisit.collect(keys, files, lazy, &self.references);
            }
        }
    }
    pub fn strong_roots(&mut self, keys: &NameHashKeys, lazy: &LazyTable, roots: &[QueueEntry<'_>]) {
        self.revisit.roots(keys, lazy, roots);
        if let Some(commons) = &self.commons {
            self.references.strong_roots(commons, roots);
        }
    }
    #[inline]
    pub fn extracted(
        &mut self,
        member: usize,
        visit: Visit,
        symbols: &[LazySym<'_>],
        metadata: &[GsymMeta],
        entries: &[Option<EntryRef<'_>>],
    ) {
        self.references.extracted(member, visit, symbols, entries);
        self.revisit.extracted((visit, self.at.map_or(0, |at| at.1)), symbols, metadata);
        if let Some(script) = &mut self.script {
            script.extracted(visit, symbols, entries);
        }
    }

    pub fn skipped(&self, key: usize, member: usize) -> bool {
        self.skipped.contains(key, member)
    }

    pub fn advance<'a, 'link: 'a, 'table: 'a, M>(
        &mut self,
        lazy: &LazyTable,
        members: &M,
        (visit, sweep, target): (Visit, u32, usize),
        definitions: &[bald_resolve_extract_queue::ReadDefinition<'_>],
    ) where
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        let order = lazy.order();
        let same = self.at.is_some_and(|(old, pass, _)| old == visit && pass == sweep);
        let empty = self.commons.as_ref().is_some_and(FxHashSet::is_empty);
        if !empty
            && !same
            && let Some((_, _, next)) = self.at
        {
            let archive = order.archive_start(next - 1);
            for member in (next..order.inputs()).take_while(|&i| order.archive_start(i) == archive) {
                self.inspect(lazy, members, member, visit);
            }
        }
        if self.at.is_some_and(|(old, _, _)| old != visit) {
            self.skipped.clear();
        } else if !same && self.at.is_some_and(|(old, pass, _)| self.revisit.grew((old, pass))) {
            self.skipped.retain_strong();
        }
        while let Some(definition) = definitions.get(self.read)
            && order.read(definition.input) <= visit
        {
            raise_definition_state(definition.state, definition.value);
            self.read += 1;
        }
        if empty {
            return;
        }
        let start = if same { self.at.unwrap().2 } else { order.archive_start(target) };
        for member in start..=target {
            self.inspect(lazy, members, member, visit);
        }
        self.at = Some((visit, sweep, target + 1));
    }

    fn inspect<'a, 'link: 'a, 'table: 'a, M>(&mut self, lazy: &LazyTable, members: &M, member: usize, visit: Visit)
    where
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        if self.common_archives.as_ref().is_some_and(|archives| !archives.contains(&lazy.order().archive_start(member)))
        {
            return;
        }
        if let Some((symbols, _, entries)) = members(member) {
            for (symbol, entry) in symbols.iter().zip(entries) {
                if matches!(symbol, LazySym::StrongDef(_) | LazySym::Def(_) | LazySym::Common(_))
                    && let Some(entry) = entry
                    && self.commons.as_ref().is_none_or(|names| names.contains(&entry.key()))
                {
                    let state = entry.definition_state(lazy);
                    if matches!(state, Definition::Weak | Definition::Real) {
                        self.skipped.insert(entry.key(), member, false);
                    } else if state == Definition::None && self.references.weak_at(entry.key(), visit) {
                        self.skipped.insert(entry.key(), member, true);
                    }
                }
            }
        }
    }
}
