//! Native demand that precedes a command-line root's first archive provider.
use crate::FileSeed;
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_lazy_table::LazyTable;

/// A later native read cannot undo extraction already caused by a command root.
pub fn needed_names(
    file_seeds: &[FileSeed<'_, '_>],
    shadows: &DsoShadows,
    lazy: &LazyTable,
    roots: &[QueueEntry<'_>],
) -> Vec<usize> {
    // Rare: a root an --as-needed library may define. Only then are the
    // objects' references searched for one that needs the library.
    let candidates: Vec<usize> =
        (roots.iter()).map(|entry| entry.entry.key()).filter(|&key| shadows.as_needed_definer(key)).collect();
    if candidates.is_empty() {
        Vec::new()
    } else {
        (file_seeds.iter().enumerate())
            .flat_map(|(file, seed)| seed.queue.iter().map(move |entry| (file, entry)))
            .filter(|(file, entry)| {
                !file_seeds[*file].dso
                    && candidates.contains(&entry.entry.key())
                    && (lazy.order().is_lld()
                        || roots.iter().any(|root| root.entry.key() == entry.entry.key() && *file <= root.target()))
                    && shadows.needed_by_object(entry, *file, lazy.order())
            })
            .map(|(_, entry)| entry.entry.key())
            .collect()
    }
}
