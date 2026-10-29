//! Exact observations for a certified ordinary archive's unique strong owners.
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_load_order::eligibility::{plain_member, plain_object};
use bald_script_name::Name;
use rustc_hash::FxHashMap;

/// A single strong-owner cohort needs membership, rather than extraction-order
/// bookkeeping. The actual extraction still runs through the ordinary engine.
pub fn observations<'link, T: ExtractionInput<'link>>(
    files: &[T],
    undefined: &[Name],
    forced: &[Name],
    wanted: &[u8],
) -> Option<(bool, bool)> {
    const EAGER: usize = usize::MAX;
    let mut owners = FxHashMap::with_capacity_and_hasher(files.len(), Default::default());
    let mut queue: Vec<_> = undefined.iter().chain(forced).map(Name::as_bytes).collect();
    let mut live = vec![false; files.len()];
    let (mut archive, mut eager_rank, mut reference) = (None, 0, false);
    for (index, file) in files.iter().enumerate() {
        let rank = file.rank();
        if rank == 0 || !file.extraction_queries_complete() {
            return None;
        }
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                if archive.is_some()
                    || object.section_features.has_excluded(false)
                    || !plain_object(object)
                {
                    return None;
                }
                eager_rank = eager_rank.max(rank);
                live[index] = true;
                for symbol in &object.symbols[object.first_global..] {
                    let name = object.sym_name(symbol);
                    if symbol.is_undef() {
                        reference |= name == wanted;
                        queue.push(name);
                    } else if owners.insert(name, EAGER).is_some() {
                        return None;
                    }
                }
            }
            ExtractionView::Summary {
                name,
                data,
                syms,
                meta,
                lazy: true,
            } => {
                let name = name
                    .get(..file.archive_name_len() as usize)
                    .filter(|s| !s.is_empty())?;
                let cohort = (name, rank);
                // Eager inputs precede the sole archive with lower ranks, so
                // no neighboring input can give it a group/rescan frontier.
                if rank <= eager_rank
                    || file.read_until() != rank
                    || archive.is_some_and(|old| old != cohort)
                    || !plain_member(data, syms, meta)
                {
                    return None;
                }
                archive = Some(cohort);
                for symbol in syms {
                    if let LazySym::StrongDef(name) = symbol
                        && owners.insert(*name, index).is_some()
                    {
                        return None;
                    }
                }
            }
            ExtractionView::Summary { lazy: false, .. } | ExtractionView::Dso(_) => return None,
        }
    }
    archive?;
    while let Some(name) = queue.pop() {
        if name.starts_with(b"__start_") || name.starts_with(b"__stop_") {
            return None;
        }
        let Some(&member) = owners.get(name) else {
            continue;
        };
        if member == EAGER || live[member] {
            continue;
        }
        live[member] = true;
        let ExtractionView::Summary { syms, .. } = files[member].extraction_view() else {
            return None;
        };
        for symbol in syms {
            if let LazySym::StrongUndef(name) = symbol {
                reference |= *name == wanted;
                queue.push(*name);
            }
        }
    }
    let defined = owners
        .get(wanted)
        .is_some_and(|&owner| owner == EAGER || live[owner]);
    Some((reference, defined))
}
