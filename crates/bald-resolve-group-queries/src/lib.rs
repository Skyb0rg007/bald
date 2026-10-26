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

pub fn collect<'link, T, R>(
    files: &[T],
    lazy: &LazyTable,
    keys: &NameHashKeys,
    rename: &R,
) -> QueryNames<'link>
where
    T: ExtractionInput<'link>,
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
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    let order = lazy.order();
    let mut first = FxHashMap::default();
    let mut repeated = FxHashSet::default();
    for index in 0..files.len() {
        let rank = order.read(index).group_pass().0;
        let archive = order.archive_start(index);
        if first
            .insert(rank, archive)
            .is_some_and(|prior| prior != archive)
        {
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
    if BATCH {
        while !pending.is_empty() {
            let mut lookups = Vec::new();
            for index in std::mem::take(&mut pending) {
                discover(
                    files[index].extraction_view(),
                    keys,
                    rename,
                    &mut queries,
                    &mut wrapped,
                    |hash, confirm, len| lookups.push((hash, confirm, len)),
                );
            }
            let resolve = |mut reached: Vec<usize>, &(hash, confirm, len): &(u64, u64, usize)| {
                if let Some(entry) = lazy.entry(hash, confirm, len) {
                    lazy.for_each_provider(entry, |provider| {
                        reached.push(order.archive_start(provider))
                    });
                }
                reached
            };
            let reached = if lookups.len() >= 4096 && rayon::current_num_threads() > 1 {
                lookups
                    .par_iter()
                    .with_min_len(1024)
                    .fold(Vec::new, resolve)
                    .reduce(Vec::new, |mut a, mut b| {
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
        discover(
            files[index].extraction_view(),
            keys,
            rename,
            &mut queries,
            &mut wrapped,
            |hash, confirm, len| {
                if let Some(entry) = lazy.entry(hash, confirm, len) {
                    lazy.for_each_provider(entry, |provider| {
                        queue_archive(
                            lazy,
                            &mut queued,
                            &mut pending,
                            order.archive_start(provider),
                        );
                    });
                }
            },
        );
    }
    finish(queries, wrapped)
}

fn finish<'link>(
    mut queries: QueryNames<'link>,
    wrapped: Vec<(&'link [u8], u64)>,
) -> QueryNames<'link> {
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
                if symbol.is_common()
                    || (symbol.is_undef() && symbol.binding() != bald_elf_types::STB_WEAK)
                {
                    let (name, _, _) =
                        object.sym_name_hashed2_at(keys, object.first_global + index);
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
fn discover<'link, R: Fn(&[u8]) -> Option<&'link [u8]>>(
    view: ExtractionView<'_, 'link>,
    keys: &NameHashKeys,
    rename: &R,
    queries: &mut QueryNames<'link>,
    wrapped: &mut Vec<(&'link [u8], u64)>,
    mut add: impl FnMut(u64, u64, usize),
) {
    references(view, keys, |name, meta| {
        let confirm = meta.map_or_else(|| name_confirm(keys, name), |meta| meta.c);
        if queries.find(confirm, |&(prior, _)| prior == name).is_some() {
            return;
        }
        queries.insert_unique(confirm, (name, confirm), |&(_, hash)| hash);
        // Both spellings are needed for conservative COMMON and --wrap closure.
        add(
            meta.map_or_else(|| name_bytes_hash(name), |meta| meta.h),
            confirm,
            name.len(),
        );
        if let Some(renamed) = rename(name) {
            let confirm = name_confirm(keys, renamed);
            wrapped.push((renamed, confirm));
            add(name_bytes_hash(renamed), confirm, renamed.len());
        }
    });
}
