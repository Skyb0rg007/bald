//! GNU provider preference follows references forward through the input scan.
use bald_pe_extract_types::names::ArchiveNames;
use bald_pe_extract_types::{ArchiveSymbols, CachedArchive};
use rustc_hash::FxHashMap;
use std::{cell::RefCell, path::PathBuf, sync::Arc};
type Member = (usize, u64);
pub struct Providers {
    candidates: FxHashMap<usize, Vec<Member>>,
    references: RefCell<Vec<usize>>,
    ranks: Vec<usize>,
}
impl Providers {
    pub fn new(
        paths: &[PathBuf],
        groups: &FxHashMap<PathBuf, u32>,
        archives: &FxHashMap<usize, CachedArchive<'_>>,
        names: &ArchiveNames<'_>,
        summaries: &[Arc<ArchiveSymbols>],
        slots: &[usize],
        fallback: &[Option<Member>],
    ) -> Self {
        let mut first = FxHashMap::default();
        let ranks: Vec<_> = paths
            .iter()
            .enumerate()
            .map(
                |(slot, path)| match groups.get(path).copied().unwrap_or(0) {
                    0 => slot,
                    group => *first.entry(group).or_insert(slot),
                },
            )
            .collect();
        let mut candidates: FxHashMap<usize, Vec<Member>> = FxHashMap::default();
        let mut ordered: Vec<_> = archives.iter().collect();
        ordered.sort_unstable_by_key(|&(slot, _)| *slot);
        for (&slot, archive) in ordered {
            for &(name, offset) in &archive.index {
                if let Some(id) = names.lookup(name) {
                    if fallback
                        .get(id)
                        .copied()
                        .flatten()
                        .is_some_and(|m| m.0 == slot)
                    {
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
            references: RefCell::new(vec![usize::MAX; names.symbol_count()]),
            ranks,
        };
        for (symbols, &slot) in summaries.iter().zip(slots) {
            this.references(symbols, slot);
        }
        this
    }
    pub fn references(&self, symbols: &ArchiveSymbols, slot: usize) {
        let mut references = self.references.borrow_mut();
        for &id in &symbols.undefined {
            if references.len() <= id {
                references.resize(id + 1, usize::MAX);
            }
            references[id] = references[id].min(self.ranks[slot]);
        }
    }
    pub fn resolve(&self, id: usize, fallback: &[Option<Member>]) -> Option<Member> {
        let references = self.references.borrow();
        let rank = references.get(id).copied().unwrap_or(usize::MAX);
        let first = fallback.get(id).copied().flatten();
        if first.is_some_and(|(slot, _)| self.ranks[slot] >= rank) {
            return first;
        }
        self.candidates
            .get(&id)
            .and_then(|candidates| {
                candidates
                    .iter()
                    .copied()
                    .find(|&(slot, _)| self.ranks[slot] >= rank)
            })
            .or(first)
    }
    pub fn initial(&self, fallback: &[Option<Member>]) -> Vec<Option<Member>> {
        (0..fallback.len())
            .map(|id| self.resolve(id, fallback))
            .collect()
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
        let paths: Vec<PathBuf> = ["a.a", "main.o", "b.a"]
            .into_iter()
            .map(Into::into)
            .collect();
        let summaries = [Arc::new(ArchiveSymbols {
            undefined: vec![id],
            ..Default::default()
        })];
        let fallback = [Some((0, 42))];
        let forward = Providers::new(
            &paths,
            &FxHashMap::default(),
            &archives,
            &names,
            &summaries,
            &[1],
            &fallback,
        );
        assert_eq!(forward.resolve(id, &fallback), Some((2, 42)));
        let groups = [(paths[0].clone(), 1), (paths[1].clone(), 1)]
            .into_iter()
            .collect();
        let grouped = Providers::new(
            &paths,
            &groups,
            &archives,
            &names,
            &summaries,
            &[1],
            &fallback,
        );
        assert_eq!(grouped.resolve(id, &fallback), Some((0, 42)));
        let selected = Providers::new(
            &paths,
            &FxHashMap::default(),
            &archives,
            &names,
            &[],
            &[],
            &fallback,
        );
        selected.references(&summaries[0], 1);
        assert_eq!(selected.resolve(id, &fallback), Some((2, 42)));
    }
}
