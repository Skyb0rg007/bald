//! Conditional GNU script definitions observe only inputs read before opening.
use bald_input_name::NameHashKeys;
use bald_input_types::LazySym;
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_types::expressions::{Provide, Read};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::{ScanOrder, Visit};
use bald_script_name::Name;
use rustc_hash::{FxHashMap, FxHashSet};
mod facts;
use facts::{FactTable, Operand};
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Table(usize),
    Missing(usize),
}
#[derive(Default)]
struct Facts {
    late_common: bool,
    reference: Option<usize>,
    definition: Option<usize>,
    weak_reference: Option<usize>,
    member_weak_reference: Option<Visit>,
    external_reference: Option<usize>,
    member_reference: Option<Visit>,
    member_definition: Option<Visit>,
}
impl Facts {
    #[inline]
    fn extracted(&mut self, visit: Visit, symbol: &LazySym<'_>) {
        earlier(
            match symbol {
                LazySym::StrongUndef(_) => &mut self.member_reference,
                LazySym::WeakUndef(_) => &mut self.member_weak_reference,
                LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_) => &mut self.member_definition,
            },
            visit,
        );
    }
}
fn earlier<T: Ord + Copy>(slot: &mut Option<T>, at: T) {
    *slot = Some(slot.map_or(at, |old| old.min(at)));
}
struct Provider {
    key: Key,
    operands: Vec<Operand>,
    at: Visit,
    position: usize,
    scan_position: usize,
    external: Option<Name>,
    expression: bool,
    provide: bool,
    accepted: bool,
    group: bool,
    group_end: usize,
    order: u64,
    cause: Option<usize>,
}
pub struct Seed<'table> {
    pub entry: QueueEntry<'table>,
    pub name: Name,
    pub position: usize,
    pub command: usize,
    pub external: bool,
}
#[derive(Clone, Copy)]
pub struct Commands<'a> {
    pub definitions: &'a [(Vec<u8>, usize, bool)],
    pub values: &'a [Provide],
    pub externs: &'a [Read],
    pub reads: &'a [Read],
    pub positions: &'a [bald_input_script::opening::Position],
}
#[derive(Default)]
pub struct State {
    libraries: Vec<(usize, Option<usize>)>,
    end: usize,
    pending: FxHashSet<usize>,
    providers: Vec<Provider>,
    facts: FactTable,
    active: FxHashMap<Key, usize>,
    defaults: FxHashMap<Key, usize>,
    names: FxHashMap<Vec<u8>, Key>,
    suppressed: FxHashSet<usize>,
    changed: FxHashSet<(u32, u32)>,
    sources: FxHashMap<usize, (usize, Option<usize>)>,
    undefined: Vec<Name>,
    next: usize,
}
impl State {
    pub fn new<'link, 'roots, T: ExtractionInput<'link>, R: Fn(&[u8]) -> Option<&'link [u8]>>(
        keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        rename: &R,
        Commands { definitions, values, externs, reads, positions }: Commands<'_>,
        roots: impl Iterator<Item = &'roots Name>,
        mut keep: impl FnMut(usize) -> Option<usize>,
    ) -> Option<Box<Self>> {
        if lazy.order().is_lld()
            || (!definitions.iter().any(|definition| definition.2 || definition.1 != 0)
                && externs.is_empty()
                && reads.is_empty())
        {
            return None;
        }
        let mut state = Self { end: files.len(), ..Default::default() };
        let mut ends = FxHashMap::default();
        let mut group_end = |position: usize, start: usize, group: bool| {
            if !group || start >= files.len() {
                return position;
            }
            *ends
                .entry(files[start].rank())
                .or_insert_with(|| start + files[start..].partition_point(|file| file.rank() == files[start].rank()))
        };
        let mut operands: FxHashMap<_, Vec<_>> = FxHashMap::default();
        for value in values.iter().rev() {
            operands.entry((value.name.as_bytes(), value.position)).or_default().push(value);
        }
        for (index, (name, position, provide)) in definitions.iter().enumerate() {
            {
                let key = lazy
                    .entry_by_name(keys, name)
                    .map_or(Key::Missing(state.names.len()), |entry| Key::Table(entry.key()));
                let key = *state.names.entry(name.clone()).or_insert(key);
                let descriptor = positions.binary_search_by_key(&index, |p| p.index).ok().map(|at| &positions[at]);
                let operands = {
                    operands
                        .get_mut(&(name.as_slice(), *position))
                        .and_then(Vec::pop)
                        .map(|value| {
                            value
                                .reads
                                .iter()
                                .map(|read| {
                                    let key = lazy.entry_by_name(keys, read.name.as_bytes()).map_or_else(
                                        || Key::Missing(state.names.len()),
                                        |entry| Key::Table(entry.key()),
                                    );
                                    let key = *state.names.entry(read.name.as_bytes().to_vec()).or_insert(key);
                                    state.facts.ensure(key);
                                    Operand { key, guard: read.guard.clone() }
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let group = descriptor.is_some_and(|p| p.group);
                let scan_position = descriptor.map_or(*position, |p| p.start);
                state.providers.push(Provider {
                    at: lazy.order().boundary(*position, group.then_some(scan_position)),
                    key,
                    operands,
                    position: *position,
                    scan_position,
                    external: None,
                    expression: false,
                    provide: *provide,
                    accepted: false,
                    group,
                    group_end: group_end(*position, scan_position, group),
                    order: descriptor.map_or((*position as u64).saturating_mul(2), |p| p.order),
                    cause: None,
                });
                state.facts.ensure(key);
            }
        }
        for (index, (read, expression)) in
            externs.iter().map(|read| (read, false)).chain(reads.iter().map(|read| (read, true))).enumerate()
        {
            let descriptor =
                positions.binary_search_by_key(&(definitions.len() + index), |p| p.index).ok().map(|at| &positions[at]);
            let key = lazy
                .entry_by_name(keys, read.name.as_bytes())
                .map_or_else(|| Key::Missing(state.names.len()), |entry| Key::Table(entry.key()));
            let key = *state.names.entry(read.name.as_bytes().to_vec()).or_insert(key);
            state.facts.ensure(key);
            let group = descriptor.map_or(read.scan_position != read.position, |p| p.group);
            let scan_position = descriptor.map_or(read.scan_position, |p| p.start);
            state.providers.push(Provider {
                at: lazy.order().boundary(read.position, group.then_some(scan_position)),
                key,
                operands: Vec::new(),
                position: read.position,
                scan_position,
                external: Some(read.name.clone()),
                expression,
                provide: false,
                accepted: false,
                group,
                group_end: group_end(read.position, scan_position, group),
                order: descriptor.map_or((read.position as u64).saturating_mul(2), |p| p.order),
                cause: None,
            });
        }
        if state.providers.is_empty() {
            return None;
        }
        state.providers.sort_by_key(|p| (p.at, p.position, p.order, p.external.is_none()));
        for (index, provider) in state.providers.iter().enumerate().filter(|(_, p)| p.provide) {
            state.defaults.entry(provider.key).or_insert(index);
        }
        for name in roots {
            if let Some(key) = lazy
                .entry_by_name(keys, name.as_bytes())
                .map(|entry| Key::Table(entry.key()))
                .or_else(|| state.names.get(name.as_bytes()).copied())
                && let Some(fact) = state.facts.get_mut(&key)
            {
                earlier(&mut fact.external_reference, 0);
            }
        }
        for guard in values.iter().flat_map(|v| &v.reads).filter_map(|r| r.guard.as_deref()) {
            let mut names = Vec::new();
            guard.symbol_refs(&mut names);
            for name in names {
                let key =
                    lazy.entry_by_name(keys, name).map_or(Key::Missing(state.names.len()), |e| Key::Table(e.key()));
                let key = *state.names.entry(name.to_vec()).or_insert(key);
                state.facts.ensure(key);
            }
        }
        let late: FxHashSet<_> = state
            .providers
            .iter()
            .filter(|p| !p.provide && p.external.is_none() && p.order & 1 == 0)
            .map(|p| p.key)
            .collect();
        for (index, file) in files.iter().enumerate() {
            let index = if let ExtractionView::Dso(dso) = file.extraction_view()
                && dso.as_needed
                && state.names.keys().any(|name| {
                    dso.definition(name).is_some() || dso.refs.iter().any(|reference| reference.name == name.as_slice())
                }) {
                let retained = keep(index);
                state.libraries.push((index, retained));
                let Some(visible) = retained else {
                    continue;
                };
                visible
            } else {
                index
            };
            let mut note = |name: &[u8], reference, weak, common| {
                let name = if reference { rename(name).unwrap_or(name) } else { name };
                if let Some(key) = lazy
                    .entry_by_name(keys, name)
                    .map(|entry| Key::Table(entry.key()))
                    .or_else(|| state.names.get(name).copied())
                    && let Some(fact) = state.facts.get_mut(&key)
                {
                    fact.late_common |= common && late.contains(&key);
                    earlier(
                        if weak {
                            &mut fact.weak_reference
                        } else if reference {
                            &mut fact.reference
                        } else {
                            &mut fact.definition
                        },
                        index,
                    );
                }
            };
            match file.extraction_view() {
                ExtractionView::Object(object) => {
                    for symbol in &object.symbols[object.first_global..] {
                        note(
                            object.sym_name(symbol),
                            symbol.is_undef(),
                            symbol.is_undef() && symbol.binding() == bald_elf_types::STB_WEAK,
                            symbol.is_common(),
                        );
                    }
                }
                ExtractionView::Summary { lazy: false, syms, .. } => {
                    for symbol in syms {
                        match symbol {
                            LazySym::StrongUndef(name) => note(name, true, false, false),
                            LazySym::WeakUndef(name) => note(name, true, true, false),
                            LazySym::Def(name) | LazySym::StrongDef(name) => note(name, false, false, false),
                            LazySym::Common(name) => note(
                                name,
                                file.is_plugin_input()
                                    && state.names.get(*name).is_some_and(|key| state.defaults.contains_key(key)),
                                false,
                                true,
                            ),
                        }
                    }
                }
                ExtractionView::Dso(dso) => {
                    for name in dso.defs.keys() {
                        note(name, false, false, false);
                    }
                    for (name, _) in &dso.strong_undefs {
                        note(name, true, false, false);
                    }
                    for reference in &dso.refs {
                        if matches!(reference.kind, bald_dynamic::DsoRefKind::Weak) {
                            note(reference.name, true, true, false);
                        }
                    }
                }
                ExtractionView::Summary { lazy: true, .. } => {}
            }
        }
        let mut settled = false;
        for provider in &mut state.providers {
            provider.operands.retain(|operand| {
                let key = &operand.key;
                let known = state
                    .facts
                    .get(key)
                    .is_some_and(|fact| fact.definition.is_some_and(|position| position < provider.position));
                settled |= known;
                !known
            });
        }
        if settled && values.iter().flat_map(|v| &v.reads).all(|r| r.guard.is_none()) {
            let wanted: FxHashSet<_> = state
                .providers
                .iter()
                .flat_map(|provider| {
                    std::iter::once(provider.key).chain(provider.operands.iter().map(|operand| operand.key))
                })
                .collect();
            state.facts.retain(|key| wanted.contains(&key));
            state.names.retain(|_, key| wanted.contains(key));
        }
        Some(Box::new(state))
    }
    #[inline]
    pub fn extracted(&mut self, visit: Visit, symbols: &[LazySym<'_>], entries: &[Option<EntryRef<'_>>]) {
        if let FactTable::One(key, fact) = &mut self.facts {
            for (index, entry) in entries.iter().take(symbols.len()).enumerate() {
                let matched = match (entry, &*key) {
                    (Some(entry), Key::Table(key)) => entry.key() == *key,
                    (Some(_), Key::Missing(_)) => false,
                    (None, key) => self.names.get(symbols[index].name()) == Some(key),
                };
                if matched {
                    fact.extracted(visit, &symbols[index]);
                }
            }
            return;
        }
        for (index, entry) in entries.iter().take(symbols.len()).enumerate() {
            let key =
                entry.map(|entry| Key::Table(entry.key())).or_else(|| self.names.get(symbols[index].name()).copied());
            if let Some(fact) = key.and_then(|key| self.facts.get_mut(&key)) {
                fact.extracted(visit, &symbols[index]);
            }
        }
    }
    pub fn seeds<'table>(&mut self, keys: &NameHashKeys, lazy: &'table LazyTable) -> Vec<Seed<'table>> {
        let mut seeds = Vec::new();
        for (command, provider) in self.providers.iter_mut().enumerate() {
            let Some(name) = &provider.external else {
                continue;
            };
            let Some(entry) = lazy.entry_by_name(keys, name.as_bytes()) else {
                continue;
            };
            if provider.expression && entry.definition_state(lazy).is_defined() {
                continue;
            }
            let position = provider.scan_position.min(lazy.order().inputs().saturating_sub(1));
            let mut queued = QueueEntry::reference_from(lazy, entry, position);
            if provider.expression
                && self
                    .facts
                    .get(&provider.key)
                    .is_some_and(|fact| fact.definition.is_some_and(|at| at < queued.target()))
            {
                continue;
            }
            queued.expression = provider.expression;
            queued.after_provider = provider.position > queued.target();
            queued.in_group = queued.after_provider
                && provider.group
                && lazy.order().read(queued.target()).group_pass().0 == lazy.order().read(position).group_pass().0;
            queued.blocked =
                queued.after_provider && !queued.in_group && !lazy.order().rescanned_at_end(queued.target());
            seeds.push(Seed { entry: queued, name: name.clone(), position, command, external: !provider.expression });
        }
        seeds
    }
    fn process(&mut self, _order: &ScanOrder, final_pass: bool, visit: Visit) {
        while let Some(provider) = self.providers.get_mut(self.next) {
            let at = provider.at;
            if !final_pass && at > visit {
                break;
            }
            let fact = self.facts.get(&provider.key).unwrap();
            let strong = fact.reference.is_some_and(|p| p < provider.position)
                || fact.member_reference.is_some_and(|read| read < at)
                || fact.external_reference.is_some_and(|p| p <= provider.position);
            let weak = fact.weak_reference.is_some_and(|p| p < provider.position)
                || fact.member_weak_reference.is_some_and(|read| read < at);
            let defined = fact.definition.is_some_and(|p| p < provider.position)
                || fact.member_definition.is_some_and(|read| read < at)
                || self.active.get(&provider.key).is_some_and(|&p| p <= provider.position);
            provider.accepted |= provider.provide && (strong || weak) && !defined;
            let mut ready = true;
            if provider.accepted || !provider.provide {
                for operand in &provider.operands {
                    let known = operand.ready(&self.names, |key| {
                        let fact = self.facts.get(&key).unwrap();
                        fact.definition.is_some_and(|p| p < provider.position)
                            || fact.member_definition.is_some_and(|read| read < at)
                            || self.active.get(&key).is_some_and(|&p| p <= provider.position)
                    });
                    ready &= known;
                    if provider.accepted && !known {
                        earlier(&mut self.facts.get_mut(&operand.key).unwrap().external_reference, provider.position);
                    }
                }
            }
            if let Some(name) = &provider.external {
                if if provider.expression { defined || weak && !strong } else { strong || weak || defined } {
                    if let Some(cause) = provider.cause {
                        self.suppressed.insert(cause);
                    }
                } else {
                    if provider.group {
                        self.changed.insert(at.group_pass());
                    }
                    earlier(&mut self.facts.get_mut(&provider.key).unwrap().external_reference, provider.position);
                }
                if !provider.expression && (strong || defined || !weak) && !self.undefined.contains(name) {
                    self.undefined.push(name.clone());
                }
            } else if (!provider.provide || (strong || weak) && !defined) && ready {
                self.active.entry(provider.key).or_insert(provider.position);
            } else if provider.provide && provider.group && (strong || weak) && !defined {
                self.pending.insert(self.next);
            }
            self.next += 1;
        }
        self.settle_pending();
    }
    fn settle_pending(&mut self) {
        let ready: Vec<_> = self
            .pending
            .iter()
            .copied()
            .filter(|&index| {
                let provider = &self.providers[index];
                provider.operands.iter().all(|operand| {
                    operand.ready(&self.names, |key| {
                        let fact = self.facts.get(&key).unwrap();
                        fact.definition.is_some_and(|position| position < provider.group_end)
                            || fact
                                .member_definition
                                .is_some_and(|read| read.group_pass().0 <= provider.at.group_pass().0)
                            || self.active.get(&key).is_some_and(|&position| position <= provider.group_end)
                    })
                })
            })
            .collect();
        for index in ready {
            let provider = &self.providers[index];
            self.active.entry(provider.key).or_insert(provider.group_end);
            self.pending.remove(&index);
        }
    }
    pub fn group_allows(&self, visit: Visit) -> bool {
        let (rank, pass) = visit.group_pass();
        pass != 0 && self.changed.contains(&(rank, pass - 1))
    }
    pub fn retention(&mut self, order: &ScanOrder) -> Vec<(&[u8], usize, bool)> {
        self.process(order, true, Visit::default());
        let mut events = Vec::new();
        for (name, key) in &self.names {
            if let Some(&at) = self.active.get(key).filter(|_| !self.facts.get(key).is_some_and(|f| f.late_common)) {
                events.push((name.as_slice(), at, true));
            }
            if let Some(at) = self.facts.get(key).and_then(|f| f.external_reference)
                && self.providers.iter().any(|p| p.key == *key && p.provide && p.accepted)
            {
                events.push((name.as_slice(), at, false));
            }
        }
        events
    }
    pub fn libraries(&self) -> &[(usize, Option<usize>)] {
        &self.libraries
    }
    #[inline]
    pub fn advance(&mut self, order: &ScanOrder, visit: Visit) {
        if visit.group_pass().1 != 0 {
            for provider in self.providers.iter().filter(|p| p.group && visit.group_pass() > p.at.group_pass()) {
                if let Some(position) = self.active.get_mut(&provider.key)
                    && *position == provider.group_end
                {
                    *position = provider.position;
                }
            }
        }
        if self.providers.get(self.next).is_some_and(|provider| provider.at <= visit) {
            self.process(order, false, visit);
        } else if !self.pending.is_empty() {
            self.settle_pending();
        }
    }
    pub fn note_cause(&mut self, command: usize, cause: usize) {
        let provider = &mut self.providers[command];
        provider.cause = Some(cause);
        self.sources.insert(cause, (provider.position, provider.group.then_some(provider.scan_position)));
    }
    pub fn source(&self, order: &ScanOrder, cause: &[u8]) -> Option<Visit> {
        self.sources.get(&(cause.as_ptr() as usize)).map(|&(position, group)| order.boundary(position, group))
    }
    #[inline]
    pub fn allows(&mut self, order: &ScanOrder, entry: &QueueEntry<'_>, cause: Option<&[u8]>) -> bool {
        if entry.after_provider && !entry.in_group {
            self.process(order, true, Visit::default());
            let key = Key::Table(entry.entry.key());
            if let Some(&index) = self.defaults.get(&key) {
                let provider = &self.providers[index];
                let fact = self.facts.get(&key).unwrap();
                if fact.definition.is_none()
                    && fact.member_definition.is_none()
                    && provider.operands.iter().all(|operand| {
                        operand.ready(&self.names, |key| {
                            let fact = self.facts.get(&key).unwrap();
                            fact.definition.is_some()
                                || fact.member_definition.is_some()
                                || self.active.contains_key(&key)
                        })
                    })
                {
                    self.providers[index].accepted = true;
                    self.active.entry(key).or_insert(self.end);
                }
            }
        }
        if self.active.is_empty() && self.suppressed.is_empty() {
            return true;
        }
        !cause.is_some_and(|cause| self.suppressed.contains(&(cause.as_ptr() as usize)))
            && !self.active.get(&Key::Table(entry.entry.key())).is_some_and(|&position| {
                (position <= entry.target() || entry.after_provider)
                    && !(entry.upgrade_common
                        && self.facts.get(&Key::Table(entry.entry.key())).is_some_and(|f| f.late_common))
            })
    }
    pub fn finish(&mut self, order: &ScanOrder) -> Option<Vec<Name>> {
        self.process(order, true, Visit::default());
        self.providers
            .iter()
            .any(|p| p.external.is_some() && !p.expression)
            .then(|| std::mem::take(&mut self.undefined))
    }
    pub fn is_ready(&self, name: &[u8]) -> bool {
        self.names.get(name).is_some_and(|key| self.active.contains_key(key))
    }
    pub fn provided(&self) -> Option<Vec<(Vec<u8>, usize)>> {
        let mut accepted = FxHashMap::default();
        for provider in self.providers.iter().filter(|p| p.accepted) {
            accepted.entry(provider.key).or_insert(provider.position);
        }
        if self.providers.iter().all(|p| !p.provide) {
            return None;
        }
        let mut provided = Vec::with_capacity(accepted.len());
        for (name, key) in &self.names {
            if let Some(&position) = accepted.get(key) {
                provided.push((name.clone(), position));
            }
        }
        Some(provided)
    }
}
pub(crate) fn weak_reads<'link, T: ExtractionInput<'link>>(files: &[T], reads: &[Read]) -> Vec<Read> {
    if reads.is_empty() {
        return Vec::new();
    }
    let wanted: FxHashSet<_> = reads.iter().map(|read| read.name.as_bytes()).collect();
    let mut weak = FxHashMap::default();
    for (index, file) in files.iter().enumerate() {
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    let name = object.sym_name(symbol);
                    if symbol.is_undef() && symbol.binding() == bald_elf_types::STB_WEAK && wanted.contains(name) {
                        weak.entry(name).or_insert(index);
                    }
                }
            }
            ExtractionView::Summary { syms, .. } => {
                for symbol in syms {
                    if let LazySym::WeakUndef(name) = symbol
                        && wanted.contains(name)
                    {
                        weak.entry(*name).or_insert(index);
                    }
                }
            }
            ExtractionView::Dso(dso) => {
                for reference in &dso.refs {
                    if matches!(reference.kind, bald_dynamic::DsoRefKind::Weak) && wanted.contains(reference.name) {
                        weak.entry(reference.name).or_insert(index);
                    }
                }
            }
        }
    }
    // Only preceding weak declarations affect a script read; groups still track rescans.
    reads
        .iter()
        .filter(|r| r.scan_position != r.position || weak.get(r.name.as_bytes()).is_some_and(|&at| at < r.position))
        .cloned()
        .collect()
}
pub struct Reads<'a> {
    pub ordinary: std::borrow::Cow<'a, [Read]>,
    pub tracked: Vec<Read>,
}
impl<'a> Reads<'a> {
    pub fn new<'link, T: ExtractionInput<'link>>(files: &[T], reads: &'a [Read], lld: bool) -> Self {
        let tracked = if lld { Vec::new() } else { weak_reads(files, reads) };
        let ordinary = if tracked.is_empty() {
            std::borrow::Cow::Borrowed(reads)
        } else {
            let wanted: FxHashSet<_> = tracked.iter().collect();
            std::borrow::Cow::Owned(reads.iter().filter(|read| !wanted.contains(read)).cloned().collect())
        };
        Self { ordinary, tracked }
    }
}
#[cfg(test)]
mod tests;
