//! Names that can grow the undefined list while an archive group is visited.
use bald_input_name::{NameHashKeys, name_bytes_hash, name_confirm};
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::LazyTable;
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

#[cfg(test)]
mod tests;

pub type QueryNames<'link> = HashTable<(&'link [u8], u64)>;

pub fn collect<'link, T, R>(files: &[T], lazy: &LazyTable, keys: &NameHashKeys, rename: &R) -> QueryNames<'link>
where
    T: ExtractionInput<'link> + Sync,
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    collect_with::<T, R, true>(files, lazy, keys, rename)
}
fn collect_with<'link, T, R, const BATCH: bool>(
    files: &[T],
    lazy: &LazyTable,
    keys: &NameHashKeys,
    rename: &R,
) -> QueryNames<'link>
where
    T: ExtractionInput<'link> + Sync,
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    let order = lazy.order();
    let mut first = FxHashMap::default();
    let mut repeated = FxHashSet::default();
    for index in 0..files.len() {
        let rank = order.read(index).group_pass().0;
        let archive = order.archive_start(index);
        if first.insert(rank, archive).is_some_and(|prior| prior != archive) {
            repeated.insert(rank);
        }
    }
    let mut queued = vec![false; files.len()];
    let mut pending = Vec::new();
    for (index, queued) in queued.iter_mut().enumerate() {
        if repeated.contains(&order.read(index).group_pass().0) {
            *queued = true;
            pending.push(index);
        }
    }
    let mut queries = QueryNames::new();
    let mut wrapped = Vec::new();
    let mut seen = Seen::default();
    if BATCH {
        while !pending.is_empty() {
            let mut lookups = Vec::new();
            // Name hashing reads each file alone; the table takes the names
            // in the serial order, so first occurrences are unchanged.
            let batch = std::mem::take(&mut pending);
            let named = |&index: &usize| {
                let mut names = Vec::new();
                references(files[index].extraction_view(), keys, |name, meta| names.push(hashed(keys, name, meta)));
                names
            };
            let parallel = batch.len() >= 64 && rayon::current_num_threads() > 1;
            let named: Vec<Vec<_>> = if parallel {
                batch.par_iter().with_min_len(16).map(named).collect()
            } else {
                batch.iter().map(named).collect()
            };
            let firsts = if parallel { seen.first_occurrences(named) } else { named.into_iter().flatten().collect() };
            for (name, confirm, hash) in firsts {
                insert(keys, rename, (&mut queries, &mut wrapped), (name, confirm, hash), |hash, confirm, len| {
                    lookups.push((hash, confirm, len));
                });
            }
            let resolve = |mut reached: Vec<usize>, &(hash, confirm, len): &(u64, u64, usize)| {
                if let Some(entry) = lazy.entry(hash, confirm, len) {
                    lazy.for_each_provider(entry, |provider| reached.push(order.archive_start(provider)));
                }
                reached
            };
            let reached = if lookups.len() >= 4096 && rayon::current_num_threads() > 1 {
                lookups.par_iter().with_min_len(1024).fold(Vec::new, resolve).reduce(Vec::new, |mut a, mut b| {
                    a.append(&mut b);
                    a
                })
            } else {
                lookups.iter().fold(Vec::new(), resolve)
            };
            for start in reached {
                queue_archive(lazy, &mut queued, &mut pending, start);
            }
        }
        return finish(queries, wrapped);
    }
    while let Some(index) = pending.pop() {
        discover(files[index].extraction_view(), keys, rename, &mut queries, &mut wrapped, |hash, confirm, len| {
            if let Some(entry) = lazy.entry(hash, confirm, len) {
                lazy.for_each_provider(entry, |provider| {
                    queue_archive(lazy, &mut queued, &mut pending, order.archive_start(provider));
                });
            }
        });
    }
    finish(queries, wrapped)
}

fn finish<'link>(mut queries: QueryNames<'link>, wrapped: Vec<(&'link [u8], u64)>) -> QueryNames<'link> {
    // Keep traversal's visited names separate from renamed tracking names:
    // a renamed spelling may itself be wrapped by another input reference.
    for (name, confirm) in wrapped {
        if queries.find(confirm, |&(prior, _)| prior == name).is_none() {
            queries.insert_unique(confirm, (name, confirm), |&(_, hash)| hash);
        }
    }
    queries
}

fn references<'link>(
    view: ExtractionView<'_, 'link>,
    keys: &NameHashKeys,
    mut add: impl FnMut(&'link [u8], Option<&GsymMeta>),
) {
    match view {
        ExtractionView::Object(object) => {
            let metadata = object.gsym_meta_all();
            for (index, symbol) in object.symbols[object.first_global..].iter().enumerate() {
                if symbol.is_common() || (symbol.is_undef() && symbol.binding() != bald_elf_types::STB_WEAK) {
                    let (name, _, _) = object.sym_name_hashed2_at(keys, object.first_global + index);
                    add(name, metadata.get(index));
                }
            }
        }
        ExtractionView::Summary { syms, meta, .. } => {
            for (index, symbol) in syms.iter().enumerate() {
                if let LazySym::StrongUndef(name) | LazySym::Common(name) = symbol {
                    add(name, meta.get(index));
                }
            }
        }
        ExtractionView::Dso(dso) => {
            for reference in &dso.refs {
                add(reference.name, None);
            }
        }
    }
}

fn queue_archive(lazy: &LazyTable, queued: &mut [bool], pending: &mut Vec<usize>, start: usize) {
    if queued[start] {
        return;
    }
    for (member, is_queued) in queued.iter_mut().enumerate().skip(start) {
        if lazy.order().archive_start(member) != start {
            break;
        }
        if !*is_queued {
            *is_queued = true;
            pending.push(member);
        }
    }
}
type Named<'link> = (&'link [u8], u64, u64);
const SEEN_SHARDS: usize = 64;
/// Names every earlier batch offered, sharded by hash, so a large batch
/// drops repeats in parallel and keeps only first occurrences.
#[derive(Default)]
struct Seen<'link> {
    shards: Vec<HashTable<(&'link [u8], u64)>>,
}
impl<'link> Seen<'link> {
    /// The names no earlier position offered, in batch order; the table
    /// then receives exactly the names a serial walk would insert.
    fn first_occurrences(&mut self, named: Vec<Vec<Named<'link>>>) -> Vec<Named<'link>> {
        if self.shards.is_empty() {
            self.shards = (0..SEEN_SHARDS).map(|_| HashTable::new()).collect();
        }
        let shard = |confirm: u64| (confirm >> 58) as usize % SEEN_SHARDS;
        let chunk = named.len().div_ceil(rayon::current_num_threads() * 4).max(1);
        let buckets: Vec<Vec<Vec<(u64, Named<'link>)>>> = named
            .par_chunks(chunk)
            .enumerate()
            .map(|(index, files)| {
                let mut buckets = vec![Vec::new(); SEEN_SHARDS];
                for (offset, names) in files.iter().enumerate() {
                    let file = (index * chunk + offset) as u64;
                    for (position, &name) in names.iter().enumerate() {
                        buckets[shard(name.1)].push((file << 32 | position as u64, name));
                    }
                }
                buckets
            })
            .collect();
        let mut firsts: Vec<(u64, Named<'link>)> = self
            .shards
            .par_iter_mut()
            .enumerate()
            .flat_map_iter(|(index, seen)| {
                let mut firsts = Vec::new();
                for (position, name) in buckets.iter().flat_map(|buckets| &buckets[index]) {
                    if seen.find(name.1, |&(prior, _)| prior == name.0).is_none() {
                        seen.insert_unique(name.1, (name.0, name.1), |&(_, hash)| hash);
                        firsts.push((*position, *name));
                    }
                }
                firsts
            })
            .collect();
        firsts.par_sort_unstable_by_key(|&(position, _)| position);
        firsts.into_iter().map(|(_, name)| name).collect()
    }
}
fn hashed<'link>(keys: &NameHashKeys, name: &'link [u8], meta: Option<&GsymMeta>) -> (&'link [u8], u64, u64) {
    let confirm = meta.map_or_else(|| name_confirm(keys, name), |meta| meta.c);
    (name, confirm, meta.map_or_else(|| name_bytes_hash(name), |meta| meta.h))
}
fn discover<'link, R: Fn(&[u8]) -> Option<&'link [u8]>>(
    view: ExtractionView<'_, 'link>,
    keys: &NameHashKeys,
    rename: &R,
    queries: &mut QueryNames<'link>,
    wrapped: &mut Vec<(&'link [u8], u64)>,
    mut add: impl FnMut(u64, u64, usize),
) {
    references(view, keys, |name, meta| insert(keys, rename, (queries, wrapped), hashed(keys, name, meta), &mut add));
}
fn insert<'link, R: Fn(&[u8]) -> Option<&'link [u8]>>(
    keys: &NameHashKeys,
    rename: &R,
    (queries, wrapped): (&mut QueryNames<'link>, &mut Vec<(&'link [u8], u64)>),
    (name, confirm, hash): (&'link [u8], u64, u64),
    mut add: impl FnMut(u64, u64, usize),
) {
    if queries.find(confirm, |&(prior, _)| prior == name).is_some() {
        return;
    }
    queries.insert_unique(confirm, (name, confirm), |&(_, hash)| hash);
    // Both spellings are needed for conservative COMMON and --wrap closure.
    add(hash, confirm, name.len());
    if let Some(renamed) = rename(name) {
        let confirm = name_confirm(keys, renamed);
        wrapped.push((renamed, confirm));
        add(name_bytes_hash(renamed), confirm, renamed.len());
    }
}
