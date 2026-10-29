//! Activate complete shared definitions once eager inputs prove a DSO needed.
use super::FileSeed;
use bald_input_name::NameHashKeys;
use bald_resolve_extract_demand::{DemandScan, as_needed_libraries_demanded};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
pub fn eager<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    seeds: &[FileSeed<'link, '_>],
    live: &[bool],
    scan: &mut Option<DemandScan>,
) -> Vec<bool> {
    let libraries: Vec<_> = seeds
        .iter()
        .enumerate()
        .filter_map(|(i, seed)| (seed.as_needed && !seed.codegen_shadows.is_empty()).then_some(i))
        .collect();
    if libraries.is_empty() {
        return Vec::new();
    }
    let mut active = vec![false; files.len()];
    for (index, needed) in libraries.iter().zip(as_needed_libraries_demanded(
        keys, files, &libraries, live, scan,
    )) {
        active[*index] = needed;
    }
    active
}

/// Grow activation monotonically after a member exposes a new strong demand.
pub fn update<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    seeds: &[FileSeed<'link, '_>],
    live: &[bool],
    (active, shadows, scan): (
        &mut [bool],
        &mut bald_resolve_extract_shadows::DsoShadows,
        &mut Option<DemandScan>,
    ),
) -> bool {
    let next = eager(keys, files, seeds, live, scan);
    let Some(input) = next
        .iter()
        .zip(active.iter())
        .position(|(&new, &old)| new && !old)
    else {
        return false;
    };
    apply_input(files, seeds, input, shadows);
    active[input] = true;
    true
}

fn apply_input<'link, T: ExtractionInput<'link>>(
    files: &[T],
    seeds: &[FileSeed<'link, '_>],
    input: usize,
    shadows: &mut bald_resolve_extract_shadows::DsoShadows,
) {
    let entries = seeds[input].codegen_shadows.iter().map(|entry| entry.key());
    if matches!(files[input].extraction_view(), ExtractionView::Dso(dso) if dso.grouped) {
        let boundary = files
            .iter()
            .rposition(|file| file.rank() == files[input].rank())
            .unwrap_or(input);
        shadows.activate_after_group(boundary, entries);
    } else {
        shadows.record_active(input);
        shadows.activate(input, entries);
    }
}

pub fn pending(seeds: &[FileSeed<'_, '_>], active: &[bool]) -> bool {
    seeds
        .iter()
        .zip(active)
        .any(|(seed, &active)| !active && seed.as_needed && !seed.codegen_shadows.is_empty())
}

/// Activation waits until preceding archive definitions have settled.
pub fn initial(seeds: &[FileSeed<'_, '_>]) -> Vec<bool> {
    if seeds
        .iter()
        .any(|seed| seed.as_needed && !seed.codegen_shadows.is_empty())
    {
        vec![false; seeds.len()]
    } else {
        Vec::new()
    }
}
