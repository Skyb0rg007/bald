//! Exact load ranks only for native ownership shapes crossing eager inputs.
use bald_input_types::{FileRef, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_scan_order::Visit;

/// Standard object-then-library links retain speculative extraction. A lazy
/// input preceding an eager weak/common/COMDAT/linkonce definition can change
/// equal-rank ownership across that eager input and needs its exact frontier.
pub fn needed<'link>(
    files: &[impl ExtractionInput<'link>],
    seeds: &[bald_resolve_extract_seeds::FileSeed<'_, '_>],
    gnu: bool,
) -> bool {
    let mut archive = false;
    let mut commons = None;
    for file in files {
        match file.extraction_view() {
            ExtractionView::Summary { lazy: true, .. } => archive = true,
            ExtractionView::Object(object) if archive => {
                if !object.comdat_groups.is_empty()
                    || object.section_features.has_linkonce()
                    || object.symbols[object.first_global..].iter().any(|symbol| {
                        symbol.is_common()
                            || !symbol.is_undef() && symbol.binding() == bald_elf_types::STB_WEAK
                    })
                {
                    return true;
                }
            }
            ExtractionView::Summary {
                syms, lazy: false, ..
            } if archive => {
                if syms
                    .iter()
                    .any(|symbol| matches!(symbol, LazySym::Def(_) | LazySym::Common(_)))
                {
                    return true;
                }
            }
            ExtractionView::Dso(_) if gnu && archive => {
                // A later DSO can turn COMMON into a dynamic definition before a
                // rescan extracts an earlier archive's weak definition. Use the
                // existing COMMON query metadata, not another symbol scan.
                if *commons.get_or_insert_with(|| {
                    seeds
                        .iter()
                        .any(|seed| seed.queue.iter().any(|entry| entry.upgrade_common))
                }) {
                    return true;
                }
            }
            ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => {
            }
        }
    }
    false
}

pub fn ranks(
    live: &[bool],
    extracted: &[usize],
    gnu: Option<&[Visit]>,
    lld: Option<&[usize]>,
) -> anyhow::Result<Vec<u32>> {
    anyhow::ensure!(
        live.len() < 0x8000_0000,
        "too many inputs for native load ranks"
    );
    let mut ordinal = vec![0u32; live.len()];
    for (index, &file) in extracted.iter().enumerate() {
        ordinal[file] = index as u32 + 1;
    }
    let mut order: Vec<usize> = (0..live.len()).filter(|&file| live[file]).collect();
    order.sort_unstable_by_key(|&file| match lld {
        Some(frontiers) => {
            (frontiers[file] as u128) << 64
                | (u128::from(ordinal[file] != 0) << 63)
                | u128::from(ordinal[file])
        }
        None => gnu.unwrap()[file].sweep_key(ordinal[file]),
    });
    let mut ranks = vec![0; live.len()];
    for (index, file) in order.into_iter().enumerate() {
        ranks[file] = index as u32 + 1;
    }
    Ok(ranks)
}

/// Reorder only the ownership walk, retaining physical section concatenation.
/// Without exact eager frontiers, only the archive slots change order: any
/// eager ownership-sensitive input after them would have requested frontiers.
pub fn group_files(files: &[FileRef<'_>]) -> Option<Vec<usize>> {
    let exact = files
        .iter()
        .any(|file| file.origin.extraction_order() == 0 && file.origin.load_order() != 0);
    let sensitive = |file: usize| {
        !files[file].comdat_groups.is_empty() || files[file].section_features.has_linkonce()
    };
    let key = |file: usize| {
        if exact {
            files[file].origin.load_order()
        } else {
            files[file].origin.extraction_order()
        }
    };
    let selected =
        |file: usize| sensitive(file) && (exact || files[file].origin.extraction_order() != 0);
    let mut previous = 0;
    if (0..files.len()).filter(|&file| selected(file)).all(|file| {
        let rank = key(file);
        let forward = rank > previous;
        previous = rank;
        forward
    }) {
        return None;
    }
    let slots: Vec<usize> = (0..files.len()).filter(|&file| selected(file)).collect();
    let mut members = slots.clone();
    members.sort_unstable_by_key(|&file| key(file));
    let mut order: Vec<usize> = (0..files.len()).collect();
    for (slot, member) in slots.into_iter().zip(members) {
        order[slot] = member;
    }
    Some(order)
}

/// Dynamic dependency selection needs the same native load moments as binding.
/// Convert the existing per-link position vectors; physical layout stays put.
pub fn positions(ranks: Option<Vec<u32>>, files: &mut [usize], dsos: &mut [usize]) {
    if let Some(ranks) = ranks {
        for position in files.iter_mut().chain(dsos) {
            *position = ranks
                .get(*position)
                .map_or(ranks.len() + *position, |&rank| rank as usize);
        }
    }
}
