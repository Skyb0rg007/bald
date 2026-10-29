//! Concrete archive-extraction worklist setup and ordered seed merging.
pub mod conditional;
use bald_input_name::NameHashKeys;
use bald_input_types::FileId;
use bald_performance_policy::extraction::PRODUCTION as EXTRACTION;
use bald_resolve_extract_chosen::Chosen;
use bald_resolve_extract_demand::{DemandScan, as_needed_libraries_demanded};
use bald_resolve_extract_drain::ReadDefinition;
use bald_resolve_extract_queue::{Cause, NO_DEF, QueueEntry, REAL_DEF, WEAK_DEF};
use bald_resolve_extract_seeds::FileSeed;
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_extract_types::{ExtractionInput, WhyReferrer};
use bald_resolve_lazy_table::LazyTable;
use bald_resolve_types::{name_confirm, name_hash};
use rayon::prelude::*;

#[derive(Default)]
pub struct CodegenSeeds<'link, 'table> {
    pub queue: Vec<QueueEntry<'table>>,
    pub causes: Vec<Cause<'link>>,
}

pub struct Worklist<'link, 'table> {
    pub lazy: &'table LazyTable,
    /// Draining in lld's order, the definitions inputs make after their
    /// name's first provider, by input.
    pub read_definitions: Vec<ReadDefinition<'table>>,
    pub queue: Vec<QueueEntry<'table>>,
    pub causes: Vec<Cause<'link>>,
    pub live: Vec<bool>,
    pub order: Vec<usize>,
}

// Ordered LLD drains finish as-needed activation even if COMMON tracking contests them.
pub fn initial_choice<'link>(ld_lld: bool, compact: bool) -> Chosen<'link> {
    let mut chosen = Chosen::default();
    chosen.lld_order = ld_lld && compact;
    chosen.lld_watch = ld_lld && !chosen.lld_order;
    chosen.restart_on_conflict = compact && !chosen.lld_order;
    chosen
}
pub fn seed_definitions(
    chosen: &mut Chosen<'_>,
    file_seeds: &[FileSeed<'_, '_>],
    shadows: &DsoShadows,
) {
    for (file, seed) in file_seeds.iter().enumerate() {
        for &entry in &seed.strong_shadows {
            if seed.dso {
                chosen.shared_commons.define(
                    entry.key(),
                    file,
                    seed.as_needed && !shadows.is_active(file),
                );
            } else {
                chosen.note_strong_definer(entry, file);
            }
        }
        if chosen.lld_watch {
            (chosen.lld_shadowed).extend(seed.shadows.iter().map(|entry| entry.key()));
        }
    }
}
/// The definitions each input makes after its name's first provider, in
/// input order: shared libraries' (not --as-needed ones') raise the state
/// shared libraries give, objects' the regular one.
pub fn read_definitions<'table>(
    lazy: &'table LazyTable,
    file_seeds: &[FileSeed<'_, 'table>],
) -> Vec<ReadDefinition<'table>> {
    let mut definitions = Vec::new();
    for (input, seed) in file_seeds.iter().enumerate() {
        for &entry in &seed.shadows {
            definitions.push(if seed.dso {
                (
                    input,
                    entry.shared_state(lazy),
                    if seed
                        .common_preserving
                        .as_ref()
                        .is_some_and(|keys| keys.contains(&entry.key()))
                    {
                        WEAK_DEF
                    } else {
                        REAL_DEF
                    },
                )
            } else {
                (input, entry.state(lazy), WEAK_DEF)
            });
        }
        if !seed.dso {
            for &entry in &seed.strong_shadows {
                definitions.push((input, entry.state(lazy), REAL_DEF));
            }
        }
    }
    definitions
}

/// The references of --as-needed libraries, by library: GNU ld drops one
/// nothing before it needs with its references, so they extract nothing
/// until a drain shows that something does. A member extracted before the
/// library may define what it would provide, so none is asked yet.
pub struct HeldReferences<'a, 'link, 'table> {
    pub library: usize,
    pub seed: &'a FileSeed<'link, 'table>,
}
pub fn hold_as_needed_libraries<'a, 'link, 'table>(
    (shadows, lazy): (&DsoShadows, &LazyTable),
    file_seeds: &'a [FileSeed<'link, 'table>],
) -> Vec<HeldReferences<'a, 'link, 'table>> {
    let order = lazy.order();
    if order.is_lld() {
        return Vec::new();
    }
    // Only a library a reference of which would still extract something is
    // held: every definition is applied, so the rest extract nothing.
    file_seeds
        .iter()
        .enumerate()
        .filter(|(library, seed)| {
            seed.as_needed
                && seed
                    .queue
                    .iter()
                    .any(|entry| keeps_seed(lazy, entry) && !shadows.hides(entry, *library, order))
        })
        .map(|(library, seed)| HeldReferences { library, seed })
        .collect()
}

pub fn seed_command_line<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    name_hash_keys: &NameHashKeys,
    (undefined, forced): (&[bald_script_name::Name], &[bald_script_name::Name]),
    want_why: bool,
    worklist: &mut Worklist<'link, '_>,
) {
    // GNU does not apply --wrap to option-level -u names.
    for name in undefined {
        let name: &'link [u8] = storage.retain(name.clone().into_bytes());
        let Some(entry) = worklist.lazy.entry(
            name_hash(name),
            name_confirm(name_hash_keys, name),
            name.len(),
        ) else {
            continue;
        };
        let mut queued = QueueEntry::new(worklist.lazy, entry, false);
        queued.early = forced.iter().any(|forced| forced.as_bytes() == name);
        worklist.queue.push(queued);
        if want_why {
            worklist.causes.push((name, WhyReferrer::CommandLine));
        }
    }
}

/// Drop command-line roots that an input defines. The drain extracts for
/// every queued plain reference, so a root needs a provider only if no
/// input defines its name, as for an object's references. An --as-needed
/// library's definition counts once an object's reference needs it before
/// the archive (GNU ld); the root alone does not make it needed.
pub fn drop_defined_command_line_seeds(
    (file_seeds, shadows): (&[FileSeed<'_, '_>], &DsoShadows),
    worklist: &mut Worklist<'_, '_>,
    count: usize,
    want_why: bool,
) {
    let lazy = worklist.lazy;
    let roots = &worklist.queue[..count];
    // Rare: a root an --as-needed library may define. Only then are the
    // objects' references searched for one that needs the library.
    let candidates: Vec<usize> = (roots.iter())
        .map(|entry| entry.entry.key())
        .filter(|&key| shadows.as_needed_definer(key))
        .collect();
    let needed: Vec<usize> = if candidates.is_empty() {
        Vec::new()
    } else {
        (file_seeds.iter().enumerate())
            .flat_map(|(file, seed)| seed.queue.iter().map(move |entry| (file, entry)))
            .filter(|(file, entry)| {
                candidates.contains(&entry.entry.key())
                    && shadows.needed_by_object(entry, *file, lazy.order())
            })
            .map(|(_, entry)| entry.entry.key())
            .collect()
    };
    let keep: Vec<bool> = roots
        .iter()
        .map(|entry| {
            entry.entry.definition_state(lazy) == NO_DEF
                && !needed.contains(&entry.entry.key())
                && !shadows.hides(entry, 0, lazy.order())
        })
        .collect();
    if keep.iter().all(|&kept| kept) {
        return;
    }
    let mut index = 0;
    worklist.queue.retain(|_| {
        index += 1;
        keep.get(index - 1).copied().unwrap_or(true)
    });
    if want_why {
        let mut index = 0;
        worklist.causes.retain(|_| {
            index += 1;
            keep.get(index - 1).copied().unwrap_or(true)
        });
    }
}

fn seed_merge_is_parallel(file_seeds: &[FileSeed<'_, '_>]) -> bool {
    let seeds: usize = file_seeds
        .iter()
        .map(|file| file.definitions.len() + file.queue.len())
        .sum();
    EXTRACTION.parallel_seed_merge(seeds)
}

pub fn apply_definitions(file_seeds: &[FileSeed<'_, '_>]) {
    // Definition states form a monotone max lattice, so this fold is order
    // independent and runs per file in parallel.
    let apply_file = |file: &FileSeed<'_, '_>| {
        for definition in &file.definitions {
            definition.apply();
        }
    };
    if seed_merge_is_parallel(file_seeds) {
        file_seeds.par_iter().for_each(apply_file);
    } else {
        file_seeds.iter().for_each(apply_file);
    }
}

pub fn queue_file_seeds<'link, 'table>(
    file_seeds: &[FileSeed<'link, 'table>],
    shadows: &DsoShadows,
    lazy: &LazyTable,
    want_why: bool,
    held: &[HeldReferences<'_, 'link, 'table>],
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
) {
    let order = lazy.order();
    let queued = file_seeds
        .iter()
        .map(|file| file.definitions.len() + file.queue.len())
        .sum::<usize>();
    let held_seeds = held
        .iter()
        .map(|library| library.seed.queue.len())
        .sum::<usize>();
    let parallel = EXTRACTION.parallel_seed_merge(queued - held_seeds);
    // Queue seeds remain in file/symbol order: each file filters its own
    // after every definition.
    let filter = |file_index: usize, file: &FileSeed<'link, 'table>| {
        if held
            .binary_search_by_key(&file_index, |library| library.library)
            .is_ok()
        {
            return (Vec::new(), Vec::new());
        }
        let referrer = WhyReferrer::File(FileId::from_usize_unchecked(file_index));
        let mut entries = Vec::new();
        let mut file_causes = Vec::new();
        for (symbol_index, entry) in file.queue.iter().enumerate() {
            let keep = keeps_seed(lazy, entry) && !shadows.hides(entry, file_index, order);
            if keep {
                entries.push(*entry);
                if want_why {
                    // Internal replay needs the file ID; names are retained
                    // only when --why-extract will actually report them.
                    file_causes.push((
                        file.names.get(symbol_index).copied().unwrap_or_default(),
                        referrer,
                    ));
                }
            }
        }
        (entries, file_causes)
    };
    if !parallel {
        for (file_index, file) in file_seeds.iter().enumerate() {
            let (entries, file_causes) = filter(file_index, file);
            queue.extend(entries);
            causes.extend(file_causes);
        }
        return;
    }
    let kept: Vec<(Vec<QueueEntry<'table>>, Vec<Cause<'link>>)> = file_seeds
        .par_iter()
        .enumerate()
        .map(|(file_index, file)| filter(file_index, file))
        .collect();
    let (entries, file_causes): (Vec<_>, Vec<_>) = kept.into_iter().unzip();
    queue.extend(bald_parallel_write::par_flatten(entries));
    causes.extend(bald_parallel_write::par_flatten(file_causes));
}

/// Whether a seed reference still needs a provider once every definition is
/// applied. A hidden or protected one needs a definition in the output, as
/// in GNU ld and lld, so a shared library's does not count.
#[inline]
pub fn keeps_seed(lazy: &LazyTable, entry: &QueueEntry<'_>) -> bool {
    if entry.local {
        return entry.entry.regular_state(lazy) == NO_DEF;
    }
    let state = entry.entry.definition_state(lazy);
    if entry.upgrade_common {
        state != REAL_DEF
    } else {
        state == NO_DEF
    }
}

/// Queue the held references of each library a member extracted since now
/// needs. Returns whether there is more to drain.
pub fn release_needed_libraries<'link, 'table, T: ExtractionInput<'link>>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    shadows: &DsoShadows,
    want_why: bool,
    held: &mut Vec<HeldReferences<'_, 'link, 'table>>,
    scan: &mut Option<DemandScan>,
    worklist: &mut Worklist<'link, 'table>,
) -> bool {
    // A library whose references the drain has since settled extracts
    // nothing either way.
    let lazy = worklist.lazy;
    let order = lazy.order();
    held.retain(|library| {
        library
            .seed
            .queue
            .iter()
            .any(|entry| keeps_seed(lazy, entry) && !shadows.hides(entry, library.library, order))
    });
    if held.is_empty() {
        return false;
    }
    let libraries: Vec<usize> = held.iter().map(|library| library.library).collect();
    let demanded =
        as_needed_libraries_demanded(name_hash_keys, files, &libraries, &worklist.live, scan);
    let mut demanded = demanded.into_iter();
    worklist.queue.clear();
    worklist.causes.clear();
    held.retain(|library| {
        if demanded.next() != Some(true) {
            return true;
        }
        let referrer = WhyReferrer::File(FileId::from_usize_unchecked(library.library));
        for (index, entry) in library.seed.queue.iter().enumerate() {
            if keeps_seed(lazy, entry)
                && !shadows.hides(entry, library.library, worklist.lazy.order())
            {
                worklist.queue.push(*entry);
                if want_why {
                    worklist.causes.push((
                        library.seed.names.get(index).copied().unwrap_or_default(),
                        referrer,
                    ));
                }
            }
        }
        false
    });
    !worklist.queue.is_empty()
}
