//! GNU provider preference follows references forward through the input scan.
use anyhow::{Result, ensure};
use bald_pe_extract_types::names::ArchiveNames;
use bald_pe_extract_types::{ArchiveSymbols, CachedArchive};
use rustc_hash::FxHashMap;
use std::{cell::RefCell, path::PathBuf, sync::Arc};
type Member = (usize, u64);
pub struct Providers {
    candidates: FxHashMap<usize, Vec<Member>>,
    auto_imports: FxHashMap<usize, usize>,
    // Scan events retain the existing eight bytes per referenced name.
    references: RefCell<Vec<u64>>,
    ranks: Vec<usize>,
    group_ends: Option<Vec<usize>>,
    events: RefCell<Vec<u64>>,
}
impl Providers {
    pub fn new(
        paths: &[PathBuf],
        groups: &FxHashMap<usize, u32>,
        archives: &FxHashMap<usize, CachedArchive<'_>>,
        names: &ArchiveNames<'_>,
        summaries: &[Arc<ArchiveSymbols>],
        slots: &[usize],
        fallback: &[Option<Member>],
    ) -> Result<Self> {
        ensure!(paths.len() <= 0x3fff_ffff, "too many PE inputs for arrival-order metadata");
        let mut first = FxHashMap::default();
        let ranks: Vec<_> = paths
            .iter()
            .enumerate()
            .map(|(slot, _)| match groups.get(&slot).copied().unwrap_or(0) {
                0 => slot,
                group => *first.entry(group).or_insert(slot),
            })
            .collect();
        let group_ends = (!first.is_empty()).then(|| {
            let mut ends = vec![0; paths.len()];
            for (slot, &rank) in ranks.iter().enumerate() {
                ends[rank] = slot;
            }
            ends
        });
        let mut candidates: FxHashMap<usize, Vec<Member>> = FxHashMap::default();
        let mut ordered: Vec<_> = archives.iter().collect();
        ordered.sort_unstable_by_key(|&(slot, _)| *slot);
        for (&slot, archive) in ordered {
            for &(name, offset) in &archive.index {
                if let Some(id) = names.lookup(name) {
                    if fallback.get(id).copied().flatten().is_some_and(|m| m.0 == slot) {
                        continue;
                    }
                    let entries = candidates.entry(id).or_default();
                    if entries.last().is_none_or(|m: &Member| m.0 != slot) {
                        entries.push((slot, offset));
                    }
                }
            }
        }
        let this = Self {
            candidates,
            auto_imports: FxHashMap::default(),
            references: RefCell::new(vec![u64::MAX; names.symbol_count()]),
            ranks,
            group_ends,
            events: RefCell::new(Vec::new()),
        };
        for (symbols, &slot) in summaries.iter().zip(slots) {
            this.references(symbols, slot);
        }
        Ok(this)
    }
    pub fn auto_imports(&mut self, aliases: FxHashMap<usize, usize>, fallback: &[Option<Member>]) {
        // A code-import member defines both spellings. Only distinct IAT
        // providers need the chronological alternative to a public provider.
        self.auto_imports = aliases
            .into_iter()
            .filter(|&(public, indirect)| {
                let direct = fallback.get(public).copied().flatten();
                direct.is_none() || direct != fallback.get(indirect).copied().flatten()
            })
            .collect();
    }
    pub fn references(&self, symbols: &ArchiveSymbols, slot: usize) {
        self.references_at(symbols, slot, self.event(slot));
    }
    pub fn references_at(&self, symbols: &ArchiveSymbols, _slot: usize, arrival: u64) {
        let mut references = self.references.borrow_mut();
        for &id in &symbols.undefined {
            if references.len() <= id {
                references.resize(id + 1, u64::MAX);
            }
            references[id] = references[id].min(arrival);
        }
    }
    pub fn reference_at(&self, id: usize, event: u64) {
        let mut references = self.references.borrow_mut();
        if references.len() <= id {
            references.resize(id + 1, u64::MAX);
        }
        references[id] = references[id].min(event);
    }
    pub fn event(&self, slot: usize) -> u64 {
        ((self.ranks[slot] as u64) << 32) | (slot - self.ranks[slot]) as u64
    }
    pub fn reference(&self, id: usize) -> u64 {
        self.references.borrow().get(id).copied().filter(|&event| event != u64::MAX).unwrap_or(0)
    }
    pub fn arrival(&self, id: usize, slot: usize) -> u64 {
        let reference = self.references.borrow().get(id).copied().unwrap_or(u64::MAX);
        let natural = self.event(slot);
        if reference == u64::MAX || reference <= natural {
            return natural;
        }
        let start = self.ranks[slot];
        let end = self.group_ends.as_ref().map_or(slot, |ends| ends[start]);
        if start == end {
            return u64::MAX;
        }
        let width = (end - start + 1) as u64;
        if reference >> 32 != start as u64 {
            return u64::MAX;
        }
        let pass = (reference as u32 as u64) / width;
        let candidate = ((start as u64) << 32) | (pass * width + (slot - start) as u64);
        if candidate < reference { candidate + width } else { candidate }
    }
    pub fn restore_events(&self, events: &mut Vec<u64>) {
        std::mem::swap(&mut *self.events.borrow_mut(), events);
    }
    pub fn loaded(&self, event: u64) -> u32 {
        let mut events = self.events.borrow_mut();
        events.push(event);
        events.len() as u32
    }
    pub fn key(&self, slot: usize, arrival: u32) -> (u64, u32) {
        (if arrival == 0 { self.event(slot) } else { self.events.borrow()[arrival as usize - 1] }, arrival)
    }
    pub fn resolve(&self, id: usize, fallback: &[Option<Member>]) -> Option<Member> {
        let direct = self.resolve_provider(id, id, fallback);
        if self.auto_imports.is_empty() {
            return direct;
        }
        let Some(&indirect) = self.auto_imports.get(&id) else {
            return direct;
        };
        let imported = self.resolve_provider(id, indirect, fallback);
        match (direct, imported) {
            (Some(direct), Some(imported)) => {
                Some(if self.arrival(id, imported.0) < self.arrival(id, direct.0) { imported } else { direct })
            }
            (direct, imported) => direct.or(imported),
        }
    }
    fn resolve_provider(&self, reference: usize, provider: usize, fallback: &[Option<Member>]) -> Option<Member> {
        let first = fallback.get(provider).copied().flatten();
        if first.is_some_and(|member| self.arrival(reference, member.0) == self.event(member.0)) {
            return first;
        }
        first
            .into_iter()
            .chain(self.candidates.get(&provider).into_iter().flatten().copied())
            .filter_map(|member| {
                let event = self.arrival(reference, member.0);
                (event != u64::MAX).then_some((event, member))
            })
            .min_by_key(|&(event, member)| (event, member))
            .map(|(_, member)| member)
    }
    pub fn initial(&self, fallback: &[Option<Member>]) -> Vec<Option<Member>> {
        (0..fallback.len()).map(|id| self.resolve(id, fallback)).collect()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn references_choose_forward_provider_and_group_rescans() {
        let mut names = ArchiveNames::default();
        let id = names.intern(b"answer");
        let archives = [0, 2]
            .into_iter()
            .map(|slot| {
                (
                    slot,
                    CachedArchive {
                        members: vec![],
                        names: vec![],
                        lazy_object: false,
                        index: vec![(b"answer".as_slice(), 42)],
                        sorted_index: false,
                    },
                )
            })
            .collect();
        let paths: Vec<PathBuf> = ["a.a", "main.o", "b.a"].into_iter().map(Into::into).collect();
        let summaries = [Arc::new(ArchiveSymbols { undefined: vec![id], ..Default::default() })];
        let fallback = [Some((0, 42))];
        let forward =
            Providers::new(&paths, &FxHashMap::default(), &archives, &names, &summaries, &[1], &fallback).unwrap();
        assert_eq!(forward.resolve(id, &fallback), Some((2, 42)));
        let groups = [(0, 1), (1, 1)].into_iter().collect();
        let grouped = Providers::new(&paths, &groups, &archives, &names, &summaries, &[1], &fallback).unwrap();
        assert_eq!(grouped.resolve(id, &fallback), Some((0, 42)));
        assert_eq!(grouped.arrival(id, 0), 2, "a backward group member follows its referencing input");
        let selected = Providers::new(&paths, &FxHashMap::default(), &archives, &names, &[], &[], &fallback).unwrap();
        selected.references(&summaries[0], 1);
        assert_eq!(selected.resolve(id, &fallback), Some((2, 42)));
    }
    #[test]
    fn arrivals_interleave_direct_inputs_and_post_group_rescans() {
        let mut names = ArchiveNames::default();
        let initial = names.intern(b"initial");
        let backward = names.intern(b"backward");
        let paths: Vec<PathBuf> = ["main.o", "a.a", "b.a", "inside.o", "c.a"].into_iter().map(Into::into).collect();
        let groups = (1..paths.len()).map(|slot| (slot, 1)).collect();
        let summaries = [Arc::new(ArchiveSymbols { undefined: vec![initial], ..Default::default() })];
        let providers = Providers::new(&paths, &groups, &FxHashMap::default(), &names, &summaries, &[0], &[]).unwrap();
        assert_eq!(providers.arrival(initial, 1), 1 << 32, "initial archive load precedes later direct inputs");
        let b = providers.arrival(initial, 2);
        providers.references_at(&ArchiveSymbols { undefined: vec![backward], ..Default::default() }, 2, b);
        assert_eq!(providers.arrival(backward, 1), (1 << 32) + 4, "a rescan follows every first-scan group input");
        assert!(providers.arrival(initial, 4) < providers.arrival(backward, 1));
    }
    #[test]
    fn auto_import_and_native_providers_compete_at_their_scan_positions() {
        let mut names = ArchiveNames::default();
        let public = names.intern(b"value");
        let indirect = names.intern(b"__imp_value");
        let read = [Arc::new(ArchiveSymbols { undefined: vec![public], ..Default::default() })];
        for (inputs, reference, native, import, expected) in [
            (["main.o", "import.a", "native.a"], 0, 2, 1, 1),
            (["native.a", "main.o", "import.a"], 1, 0, 2, 2),
            (["main.o", "native.a", "import.a"], 0, 1, 2, 1),
        ] {
            let paths: Vec<PathBuf> = inputs.into_iter().map(Into::into).collect();
            let fallback = [Some((native, 42)), Some((import, 84))];
            let mut providers = Providers::new(
                &paths,
                &FxHashMap::default(),
                &FxHashMap::default(),
                &names,
                &read,
                &[reference],
                &fallback,
            )
            .unwrap();
            providers.auto_imports([(public, indirect)].into_iter().collect(), &fallback);
            assert_eq!(providers.resolve(public, &fallback).unwrap().0, expected, "{paths:?}");
        }
    }

    #[test]
    fn a_repeated_archive_joins_only_its_later_group_occurrence() {
        let paths: Vec<PathBuf> = ["p.a", "user.o", "p.a"].into_iter().map(Into::into).collect();
        let groups = [(2, 1)].into_iter().collect();
        let mut names = ArchiveNames::default();
        let id = names.intern(b"f");
        let archive = || CachedArchive {
            members: vec![],
            names: vec![],
            lazy_object: false,
            index: vec![(b"f".as_slice(), 42)],
            sorted_index: false,
        };
        let archives = [(0, archive()), (2, archive())].into_iter().collect();
        let summaries = [Arc::new(ArchiveSymbols { undefined: vec![id], ..Default::default() })];
        let fallback = [Some((0, 42))];
        let providers = Providers::new(&paths, &groups, &archives, &names, &summaries, &[1], &fallback).unwrap();
        assert_eq!(providers.event(0), 0);
        assert_eq!(providers.event(2), 2 << 32);
        assert_eq!(providers.resolve(id, &fallback), Some((2, 42)));
    }
}
