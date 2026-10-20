//! Names that can grow the undefined list while an archive group is visited.
use bald_input_name::{NameHashKeys, name_bytes_hash, name_confirm};
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::LazyTable;
use rustc_hash::{FxHashMap, FxHashSet};

#[cfg(test)]
mod tests;

pub(super) fn collect<'link, T, R>(
    files: &[T],
    lazy: &LazyTable,
    keys: &NameHashKeys,
    rename: &R,
) -> FxHashSet<&'link [u8]>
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
    let mut queries = FxHashSet::default();
    while let Some(index) = pending.pop() {
        references(files[index].extraction_view(), |name| {
            if !queries.insert(name) {
                return;
            }
            // Conservatively follow both spellings. COMMON and DSO rules
            // can differ from ordinary --wrap references; extra providers
            // only enlarge this domain.
            for name in std::iter::once(name).chain(rename(name)) {
                if let Some(entry) =
                    lazy.entry(name_bytes_hash(name), name_confirm(keys, name), name.len())
                {
                    lazy.for_each_provider(entry, |provider| {
                        let start = order.archive_start(provider);
                        if queued[start] {
                            return;
                        }
                        // Any member of a reached archive may supply another
                        // duplicate definition during an archive-map sweep.
                        for (member, is_queued) in queued.iter_mut().enumerate().skip(start) {
                            if order.archive_start(member) != start {
                                break;
                            }
                            if !*is_queued {
                                *is_queued = true;
                                pending.push(member);
                            }
                        }
                    });
                }
            }
        });
    }
    queries
}

fn references<'link>(view: ExtractionView<'_, 'link>, mut add: impl FnMut(&'link [u8])) {
    match view {
        ExtractionView::Object(object) => {
            for symbol in &object.symbols[object.first_global..] {
                if symbol.is_common()
                    || (symbol.is_undef() && symbol.binding() != bald_elf_types::STB_WEAK)
                {
                    add(object.sym_name(symbol));
                }
            }
        }
        ExtractionView::Summary { syms, .. } => {
            for symbol in syms {
                if let LazySym::StrongUndef(name) | LazySym::Common(name) = symbol {
                    add(name);
                }
            }
        }
        ExtractionView::Dso(dso) => {
            for reference in &dso.refs {
                add(reference.name);
            }
        }
    }
}
