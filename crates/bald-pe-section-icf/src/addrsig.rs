//! Address-significance constraints for safe COMDAT folding.
use anyhow::{Context, Result, ensure};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL};
use bstr::ByteSlice;
use rayon::iter::{
    IndexedParallelIterator as _, IntoParallelIterator as _, IntoParallelRefIterator as _,
    IntoParallelRefMutIterator as _, ParallelIterator as _,
};
use rustc_hash::{FxHashMap, FxHashSet};

use super::IcfOptions;

/// Definitions are merged in this many shards, by name hash, in parallel.
const SHARDS: usize = 64;
/// A definition's (object, section).
type At = (usize, usize);

/// Each section's external names, flat: section `si`'s are
/// `names[starts[si]..starts[si + 1]]` (one vector per section of
/// Chromium's objects cost millions of allocations).
#[derive(Default)]
struct SectionNames<'a> {
    starts: Vec<u32>,
    names: Vec<&'a [u8]>,
}

impl<'a> SectionNames<'a> {
    fn new(sections: usize, mut pairs: Vec<(u32, &'a [u8])>) -> Self {
        pairs.sort_by_key(|&(section, _)| section);
        let mut starts = vec![0; sections + 1];
        for &(section, _) in &pairs {
            starts[section as usize + 1] += 1;
        }
        for index in 0..sections {
            starts[index + 1] += starts[index];
        }
        Self { starts, names: pairs.into_iter().map(|(_, name)| name).collect() }
    }

    fn of(&self, section: usize) -> &[&'a [u8]] {
        &self.names[self.starts[section] as usize..self.starts[section + 1] as usize]
    }
}

/// One shard's definitions: each name's first, and any further ones.
#[derive(Default)]
struct Definitions<'a> {
    first: FxHashMap<&'a [u8], At>,
    more: FxHashMap<&'a [u8], Vec<At>>,
}

fn shard(name: &[u8]) -> usize {
    use std::hash::{Hash, Hasher};
    let mut hasher = rustc_hash::FxHasher::default();
    name.hash(&mut hasher);
    (hasher.finish() >> 58) as usize
}

struct Scan<'a> {
    unique: Vec<bool>,
    significant: [Vec<&'a [u8]>; SHARDS],
    definitions: [Vec<(&'a [u8], At)>; SHARDS],
    section_names: SectionNames<'a>,
    aliases: Vec<(&'a [u8], &'a [u8])>,
}

/// One object's share of [`keep_unique`].
fn scan<'a>(oi: usize, object: &'a CoffObject<'a>, options: IcfOptions<'_>) -> Result<Scan<'a>> {
    ensure!(
        object.symbols.iter().all(|symbol| symbol.section_number as i64 <= object.sections.len() as i64),
        "{}: COFF symbol names a missing section during safe ICF",
        object.name
    );
    let mut out = Scan {
        unique: vec![false; object.sections.len()],
        significant: std::array::from_fn(|_| Vec::new()),
        definitions: std::array::from_fn(|_| Vec::new()),
        section_names: SectionNames::default(),
        aliases: Vec::new(),
    };
    let mut section_names = Vec::new();
    let mark = |out: &mut Scan<'a>, index: usize| {
        let symbol = &object.symbols[index];
        if symbol.section_number > 0 {
            out.unique[symbol.section_number as usize - 1] = true;
        }
        if matches!(symbol.storage_class, IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_WEAK_EXTERNAL) {
            let name = object.symbol_name(symbol);
            out.significant[shard(name)].push(name);
        }
    };
    let mut has_table = false;
    for (si, section) in object.sections.iter().enumerate() {
        if object.section_name_at(si) != b".llvm_addrsig" {
            continue;
        }
        has_table = true;
        let data = object.section_data(section);
        let mut position = 0;
        while position < data.len() {
            let index = bald_binary_read::leb128::read_uleb128(data, &mut position)
                .map_err(|error| anyhow::anyhow!("{}: invalid .llvm_addrsig: {error:?}", object.name))?;
            ensure!(
                index < object.symbols.len() as u64,
                "{}: invalid symbol index {index} in .llvm_addrsig",
                object.name
            );
            mark(&mut out, index as usize);
        }
    }
    if !has_table {
        // Without compiler evidence, references in this object can observe
        // addresses of definitions in any other object as well as its own.
        for index in 0..object.symbols.len() {
            mark(&mut out, index);
        }
    }
    for (index, symbol) in object.symbols.iter().enumerate() {
        let name = object.symbol_name(symbol);
        if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0 {
            let si = symbol.section_number as usize - 1;
            out.definitions[shard(name)].push((name, (oi, si)));
            section_names.push((si as u32, name));
            if (options.export_all && options.filter.allows(&object.name, name)) || out.unique[si] {
                out.significant[shard(name)].push(name);
            }
        }
        if let Some(fallback) = object.weak_fallback_index(bald_coff_types::SymbolId::from_usize_unchecked(index)) {
            let fallback = object.symbols.get(fallback.index()).context("COFF weak alias names a missing symbol")?;
            let target = object.symbol_name(fallback);
            out.aliases.push((name, target));
            if fallback.section_number > 0 && fallback.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                out.definitions[shard(target)].push((target, (oi, fallback.section_number as usize - 1)));
            }
        }
    }
    out.section_names = SectionNames::new(object.sections.len(), section_names);
    Ok(out)
}

pub(crate) fn keep_unique(objects: &[CoffObject<'_>], options: IcfOptions<'_>) -> Result<Vec<Vec<bool>>> {
    let mut unique = Vec::with_capacity(objects.len());
    let mut section_names = Vec::with_capacity(objects.len());
    let mut aliases: FxHashMap<_, Vec<_>> = FxHashMap::default();
    for (from, to) in bald_coff::alternate_names(objects)? {
        aliases.entry(from).or_default().push(to);
    }
    // Each object's marks, significant names, definitions and aliases are
    // its own: scan them in parallel (Godot: 4.2M symbols took 170 ms
    // serially) and merge in object order. The fixed point below does not
    // depend on the merge order.
    let scans =
        (objects.par_iter().enumerate()).map(|(oi, object)| scan(oi, object, options)).collect::<Result<Vec<_>>>()?;
    // Merging 450k definitions into one map serially cost Godot 67 ms.
    let definitions: Vec<Definitions<'_>> = (0..SHARDS)
        .into_par_iter()
        .map(|index| {
            // Sized up front: growing Chromium's shards rehashed millions of names.
            let count = scans.iter().map(|scan| scan.definitions[index].len()).sum();
            let mut shard = Definitions {
                first: FxHashMap::with_capacity_and_hasher(count, Default::default()),
                more: FxHashMap::default(),
            };
            for scan in &scans {
                for &(name, at) in &scan.definitions[index] {
                    if let Some(&first) = shard.first.get(name) {
                        shard.more.entry(name).or_insert_with(|| vec![first]).push(at);
                    } else {
                        shard.first.insert(name, at);
                    }
                }
            }
            shard
        })
        .collect();
    // Significant names are sharded the same way: objects without an
    // address-significance table make every one of their names significant.
    let mut significant: Vec<FxHashSet<&[u8]>> = (0..SHARDS)
        .into_par_iter()
        .map(|index| scans.iter().flat_map(|scan| scan.significant[index].iter().copied()).collect())
        .collect();
    aliases.reserve(scans.iter().map(|scan| scan.aliases.len()).sum());
    for scan in scans {
        unique.push(scan.unique);
        section_names.push(scan.section_names);
        for (from, to) in scan.aliases {
            aliases.entry(from).or_default().push(to);
        }
    }
    for export in options.exports {
        if !export.forwarder {
            let name = export.target.as_bytes();
            significant[shard(name)].insert(name);
        }
    }
    // The closure in rounds: each round's names are looked up in parallel,
    // the sections they define are marked, and the names new to the set are
    // the next round. A serial worklist cost Blender 55 ms.
    let mut frontier: Vec<&[u8]> = significant.iter().flat_map(|set| set.iter().copied()).collect();
    while !frontier.is_empty() {
        let (mut names, sections) = (frontier.par_iter())
            .fold(
                || (Vec::new(), Vec::new()),
                |(mut names, mut sections): (Vec<&[u8]>, Vec<At>), &name| {
                    if let Some(targets) = aliases.get(name) {
                        // Protect all fallback candidates conservatively, including
                        // those hidden by a strong definition or another weak alias.
                        names.extend(targets.iter().copied());
                    }
                    let shard = &definitions[shard(name)];
                    if let Some(defined) = shard.more.get(name) {
                        sections.extend(defined.iter().copied());
                    } else if let Some(&first) = shard.first.get(name) {
                        sections.push(first);
                    }
                    (names, sections)
                },
            )
            .reduce(
                || (Vec::new(), Vec::new()),
                |(mut names, mut sections), (more_names, more_sections)| {
                    names.extend(more_names);
                    sections.extend(more_sections);
                    (names, sections)
                },
            );
        for (oi, si) in sections {
            if !unique[oi][si] {
                unique[oi][si] = true;
                // Local aliases inside a discarded COMDAT must also keep the
                // selected definition's address distinct.
                names.extend(section_names[oi].of(si).iter().copied());
            }
        }
        let shards: Vec<u8> = names.par_iter().map(|name| shard(name) as u8).collect();
        frontier = (significant.par_iter_mut().enumerate())
            .flat_map_iter(|(index, set)| {
                (names.iter().zip(&shards))
                    .filter(|&(_, &at)| usize::from(at) == index)
                    .filter_map(|(&name, _)| set.insert(name).then_some(name))
                    .collect::<Vec<_>>()
            })
            .collect();
    }
    Ok(unique)
}

/// Safe ICF protects every significant address; All additionally folds code and vtables.
pub fn constraints(
    objects: &[CoffObject<'_>],
    roles: &[Vec<Option<bald_pe_comdat::Comdat<'_>>>],
    kept: &[Vec<bool>],
    options: IcfOptions<'_>,
) -> Result<Option<Vec<Vec<bool>>>> {
    let safe = options.mode == bald_pe_write_plan::IcfMode::Safe;
    if !safe
        && !objects.iter().enumerate().any(|(oi, object)| {
            roles[oi].iter().enumerate().any(|(si, role)| {
                kept[oi][si]
                    && bald_pe_icf_candidates::eligible(object, si, role)
                    && !bald_pe_icf_candidates::ignores_significance(object, si, role)
            })
        })
    {
        return Ok(None);
    }
    let mut unique = keep_unique(objects, options)?;
    if !safe {
        unique.par_iter_mut().zip(objects).zip(roles).for_each(|((unique, object), roles)| {
            for (si, role) in roles.iter().enumerate() {
                if bald_pe_icf_candidates::ignores_significance(object, si, role) {
                    unique[si] = false;
                }
            }
        });
    }
    Ok(Some(unique))
}
