//! Input-section placement and traditional import contribution planning.

mod addrsig;
mod call_graph;
pub use call_graph::CallGraphOptions;
mod gc;
mod icf;
mod merge;
pub use gc::GcOptions;

#[derive(Clone, Copy, Default)]
pub struct IcfOptions<'a> {
    pub mode: bald_pe_write_plan::IcfMode,
    pub exports: &'a [String],
    pub export_all: bool,
    pub filter: bald_pe_write_plan::AutoExportFilter<'a>,
}

use anyhow::{Context, Result, bail};
use bald_arithmetic::align_up_pow2 as align_up;
use bald_coff::{
    CoffObject, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SYM_CLASS_EXTERNAL, align_of_characteristics,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_pe_write_plan::{
    OutSec, Placement, TraditionalImportPlan, canonical, comdat_info, is_droppable, select_comdats,
};
use bald_pe_write_types::{InputSectionRef, OutputSectionId};

const LARGE_SORT_MIN_CONTRIBUTIONS: usize = 32 * 1024;
const PARALLEL_COMDAT_MIN_SECTIONS: usize = 32 * 1024;
const IDATA_2_KEY: u64 = u64::from_be_bytes(*b".idata$2");
const IDATA_4_KEY: u64 = u64::from_be_bytes(*b".idata$4");
const IDATA_5_KEY: u64 = u64::from_be_bytes(*b".idata$5");

type Contribution = (InputSectionRef, OutputSectionId, u64);

fn stable_radix_sort(contributions: &mut Vec<Contribution>) {
    if contributions.len() < 2 {
        return;
    }
    // One variability pass is cheaper than counting every invariant high byte
    // in the section-name and output-section keys.
    let first = contributions[0];
    let mut output_diff = 0u32;
    let mut key_diff = 0u64;
    for &(_, output, key) in &contributions[1..] {
        output_diff |= output.get() ^ first.1.get();
        key_diff |= key ^ first.2;
    }
    let mut scratch = vec![contributions[0]; contributions.len()];
    for shift in (0..64).step_by(8) {
        if (key_diff >> shift) as u8 == 0 {
            continue;
        }
        radix_pass(contributions, &mut scratch, |contribution| {
            (contribution.2 >> shift) as u8
        });
        std::mem::swap(contributions, &mut scratch);
    }
    for shift in (0..32).step_by(8) {
        if (output_diff >> shift) as u8 == 0 {
            continue;
        }
        radix_pass(contributions, &mut scratch, |contribution| {
            (contribution.1.get() >> shift) as u8
        });
        std::mem::swap(contributions, &mut scratch);
    }
}

fn radix_pass(
    source: &[Contribution],
    destination: &mut [Contribution],
    byte: impl Fn(&Contribution) -> u8 + Sync,
) {
    if source.len() >= LARGE_SORT_MIN_CONTRIBUTIONS && rayon::current_num_threads() > 1 {
        const CHUNK: usize = 16384;
        let counts: Vec<_> = source
            .par_chunks(CHUNK)
            .map(|chunk| {
                let mut counts = [0usize; 256];
                for value in chunk {
                    counts[usize::from(byte(value))] += 1;
                }
                counts
            })
            .collect();
        let mut positions = vec![[0usize; 256]; counts.len()];
        let mut offset = 0;
        for bucket in 0..256 {
            for (position, count) in positions.iter_mut().zip(&counts) {
                position[bucket] = offset;
                offset += count[bucket];
            }
        }
        let writer = bald_parallel_write::SharedMut::new(destination);
        source
            .par_chunks(CHUNK)
            .zip(positions)
            .for_each(|(chunk, mut positions)| {
                for &value in chunk {
                    let bucket = usize::from(byte(&value));
                    // SAFETY: ordered bucket/chunk prefix sums assign each input
                    // a unique output slot, preserving input order within a key.
                    unsafe {
                        writer.write(positions[bucket], value);
                    }
                    positions[bucket] += 1;
                }
            });
        return;
    }
    let mut positions = [0usize; 256];
    for contribution in source {
        let bucket = byte(contribution);
        positions[usize::from(bucket)] += 1;
    }
    let mut next = 0;
    for position in &mut positions {
        let count = *position;
        *position = next;
        next += count;
    }
    for &contribution in source {
        let bucket = usize::from(byte(&contribution));
        destination[positions[bucket]] = contribution;
        positions[bucket] += 1;
    }
}

pub struct SectionPlan<'a> {
    pub comdats: Vec<Vec<Option<bald_pe_write_plan::Comdat<'a>>>>,
    pub outsecs: Vec<OutSec>,
    pub out_index: FxHashMap<&'a [u8], OutputSectionId>,
    pub placements: Vec<Vec<Placement>>,
    pub traditional_import: Option<TraditionalImportPlan>,
}

pub fn plan<'a>(objects: &'a [CoffObject<'a>]) -> Result<SectionPlan<'a>> {
    plan_with_gc(objects, None)
}

pub fn plan_with_gc<'a>(
    objects: &'a [CoffObject<'a>],
    gc: Option<GcOptions<'_>>,
) -> Result<SectionPlan<'a>> {
    plan_with_optimizations(objects, gc, IcfOptions::default())
}

pub fn plan_with_optimizations<'a>(
    objects: &'a [CoffObject<'a>],
    gc: Option<GcOptions<'_>>,
    icf: IcfOptions<'_>,
) -> Result<SectionPlan<'a>> {
    plan_with_security(objects, gc, icf, false)
}

pub fn plan_with_security<'a>(
    objects: &'a [CoffObject<'a>],
    gc: Option<GcOptions<'_>>,
    icf: IcfOptions<'_>,
    guard_cf: bool,
) -> Result<SectionPlan<'a>> {
    plan_with_security_timed(
        objects,
        gc,
        icf,
        guard_cf,
        false,
        CallGraphOptions::default(),
        &mut |_| {},
    )
}

pub fn plan_with_security_timed<'a>(
    objects: &'a [CoffObject<'a>],
    gc: Option<GcOptions<'_>>,
    icf: IcfOptions<'_>,
    guard_cf: bool,
    incremental: bool,
    call_graph: CallGraphOptions<'_>,
    phase: &mut dyn FnMut(&str),
) -> Result<SectionPlan<'a>> {
    // --- 1. Assign every input section to an output section, tracking each
    // contribution's offset so symbol RVAs and relocation sites can be found.
    let mut outsecs: Vec<OutSec> = Vec::new();
    // Section/symbol names are borrowed from the objects (which outlive this
    // function), so the lookup maps key on those slices directly rather than
    // owning a copy of every key.
    let mut out_index: FxHashMap<&'a [u8], OutputSectionId> = FxHashMap::default();
    // placements[obj][sec] = where input section landed.
    let mut placements: Vec<Vec<Placement>> = Vec::with_capacity(objects.len());
    let total_sections: usize = objects.iter().map(|object| object.sections.len()).sum();
    let comdat_info: Vec<_> =
        if total_sections >= PARALLEL_COMDAT_MIN_SECTIONS && rayon::current_num_threads() > 1 {
            let classified: Vec<Result<_>> = objects.par_iter().map(comdat_info).collect();
            classified.into_iter().collect::<Result<_>>()?
        } else {
            objects.iter().map(comdat_info).collect::<Result<_>>()?
        };
    phase("pe-comdat-info");
    let mut comdat_kept = select_comdats(objects, &comdat_info)?;
    phase("pe-comdat-select");
    let definitions = if let Some(options) = gc {
        Some(gc::retain_reachable(
            objects,
            &comdat_info,
            &mut comdat_kept,
            options,
            phase,
        )?)
    } else {
        None
    };
    phase("pe-gc");
    let folds = if icf.mode.enabled() {
        let unique = if icf.mode == bald_pe_write_plan::IcfMode::Safe {
            Some(addrsig::keep_unique(objects, icf)?)
        } else {
            None
        };
        icf::fold(
            objects,
            &comdat_info,
            &comdat_kept,
            definitions,
            unique.as_deref(),
            phase,
        )
    } else {
        drop(definitions);
        FxHashMap::default()
    };
    phase("pe-icf");
    // Classify contributions locally. Only the handful of output-section
    // names per object need an ordered merge; the full section walk and
    // placement initialization remain on independent workers.
    let discovered: Vec<_> = objects
        .par_iter()
        .enumerate()
        .map(|(oi, o)| {
            let mut outsecs: Vec<OutSec> = Vec::new();
            let mut out_index: FxHashMap<&'a [u8], OutputSectionId> = FxHashMap::default();
            let mut names = Vec::new();
            let mut contributions = Vec::new();
            let mut pl = vec![Placement::default(); o.sections.len()];
            for (si, sh) in o.sections.iter().enumerate() {
                if is_droppable(o, si) || !comdat_kept[oi][si] {
                    pl[si].dropped = true;
                    continue;
                }
                // Every COMDAT/`.text$xx` section canonicalizes to one of a handful
                // of output sections, so this is almost always a lookup. Borrow the
                // canonical name to probe the map; only allocate an owned key on the
                // first occurrence of each output section.
                let cn = canonical(o.section_name_at(si));
                let idx = match out_index.get(cn) {
                    Some(&idx) => idx,
                    None => {
                        outsecs.push(OutSec {
                            name: cn.to_vec(),
                            chars: sh.characteristics & 0xFF00_0000, // memory perms only
                            align: 1,
                            size: 0,
                            rva: 0,
                            file_off: 0,
                            has_raw: false,
                        });
                        let output = OutputSectionId::from_usize_unchecked(outsecs.len() - 1);
                        out_index.insert(cn, output);
                        names.push(cn);
                        output
                    }
                };
                let os = &mut outsecs[idx.index()];
                os.chars |= sh.characteristics & 0xFF00_0000;
                // Content flags: code / initialized / uninitialized.
                os.chars |= sh.characteristics
                    & (IMAGE_SCN_CNT_CODE
                        | IMAGE_SCN_CNT_INITIALIZED_DATA
                        | IMAGE_SCN_CNT_UNINITIALIZED_DATA);
                let a = align_of_characteristics(sh.characteristics).max(
                    if guard_cf && sh.characteristics & bald_coff::IMAGE_SCN_MEM_EXECUTE != 0 {
                        16
                    } else {
                        1
                    },
                );
                os.align = os.align.max(a);
                pl[si] = Placement {
                    out: idx,
                    off: 0,
                    dropped: false,
                    folded: false,
                };
                if folds.contains_key(&InputSectionRef::from_indices_unchecked(oi, si)) {
                    continue;
                }
                contributions.push((
                    InputSectionRef::from_indices_unchecked(oi, si),
                    idx,
                    u64::from_be_bytes(sh.name),
                ));
            }
            (outsecs, names, pl, contributions)
        })
        .collect();
    let mut remaps = Vec::with_capacity(discovered.len());
    for (sections, names, _, _) in &discovered {
        let mut remap = Vec::with_capacity(names.len());
        for (section, &name) in sections.iter().zip(names) {
            let index = *out_index.entry(name).or_insert_with(|| {
                let index = OutputSectionId::from_usize_unchecked(outsecs.len());
                outsecs.push(OutSec {
                    name: name.to_vec(),
                    chars: 0,
                    align: 1,
                    size: 0,
                    rva: 0,
                    file_off: 0,
                    has_raw: false,
                });
                index
            });
            let output = &mut outsecs[index.index()];
            output.chars |= section.chars;
            output.align = output.align.max(section.align);
            remap.push(index);
        }
        remaps.push(remap);
    }
    let remapped: Vec<_> = discovered
        .into_par_iter()
        .zip(remaps)
        .map(|((_, _, mut pl, mut contributions), remap)| {
            for placement in &mut pl {
                if !placement.dropped {
                    placement.out = remap[placement.out.index()];
                }
            }
            for (_, out, _) in &mut contributions {
                *out = remap[out.index()];
            }
            (pl, contributions)
        })
        .collect();
    let mut contributions = Vec::with_capacity(remapped.iter().map(|(_, c)| c.len()).sum());
    for (pl, local) in remapped {
        placements.push(pl);
        contributions.extend(local);
    }

    phase("pe-section-discovery");
    // Traditional GNU import libraries use zero-length `.idata$4`/`$5`
    // sections in a DLL's header object as position markers, import entries in
    // the symbol members, and zero terminators in a tail object. Lazy archive
    // extraction necessarily discovers those as member, header, tail, but the
    // required layout is header, members, tail for each DLL. Recover the group
    // through the `.idata$7` member-to-header relocation and the descriptor's
    // header-to-tail relocation before sorting equal-name contributions.
    let mut import_group: Vec<Option<Vec<u8>>> = vec![None; objects.len()];
    let mut import_role = vec![1u8; objects.len()]; // 0 header, 1 member, 2 tail
    let mut import_heads: FxHashSet<Vec<u8>> = FxHashSet::default();
    let mut tail_group: FxHashMap<Vec<u8>, Vec<u8>> = FxHashMap::default();
    for (oi, object) in objects.iter().enumerate() {
        for (si, section) in object.sections.iter().enumerate() {
            if object.section_name_at(si) != b".idata$2" || section.size_of_raw_data == 0 {
                continue;
            }
            let group = object
                .symbols
                .iter()
                .find(|symbol| {
                    symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && symbol.section_number as usize == si + 1
                })
                .map(|symbol| object.symbol_name(symbol).to_vec())
                .with_context(|| {
                    format!(
                        "{}: traditional import descriptor has no external header symbol",
                        object.name
                    )
                })?;
            import_heads.insert(group.clone());
            import_group[oi] = Some(group.clone());
            import_role[oi] = 0;
            for relocation in object.relocs(si) {
                if relocation.virtual_address != 12 {
                    continue;
                }
                let symbol = &object.symbols[relocation.symbol.index()];
                tail_group.insert(object.symbol_name(symbol).to_vec(), group.clone());
            }
        }
    }
    for (oi, object) in objects.iter().enumerate() {
        if import_heads.is_empty() {
            break;
        }
        if import_group[oi].is_some() {
            continue;
        }
        let mut group = None;
        for (section_index, _) in object.sections.iter().enumerate() {
            if object.section_name_at(section_index) != b".idata$7" {
                continue;
            }
            for relocation in object.relocs(section_index) {
                let symbol = &object.symbols[relocation.symbol.index()];
                let name = object.symbol_name(symbol);
                if import_heads.contains(name) {
                    group = Some(name.to_vec());
                    break;
                }
            }
        }
        if let Some(group) = group {
            import_group[oi] = Some(group);
            continue;
        }
        for symbol in &object.symbols {
            if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number <= 0 {
                continue;
            }
            if let Some(group) = tail_group.get(object.symbol_name(symbol)) {
                import_group[oi] = Some(group.clone());
                import_role[oi] = 2;
                break;
            }
        }
    }

    phase("pe-section-import-groups");
    // A `$` suffix controls contribution order even when the objects arrived
    // in the opposite command-line order. Use a stable sort so every block of
    // identical full section names remains contiguous while retaining input
    // order within that block, except for the GNU import groups above. Parallel
    // sorting only pays off for large contribution sets.
    let compare =
        |&(a_input, a_out, a_key): &(InputSectionRef, OutputSectionId, u64),
         &(b_input, b_out, b_key): &(InputSectionRef, OutputSectionId, u64)| {
            let a_object = a_input.object().index();
            let b_object = b_input.object().index();
            let out_order = a_out.cmp(&b_out);
            if out_order != std::cmp::Ordering::Equal {
                return out_order;
            }
            let (name_order, grouped_import) = if (a_key >> 56) as u8 != b'/'
                && (b_key >> 56) as u8 != b'/'
            {
                (
                    a_key.cmp(&b_key),
                    a_key == b_key && matches!(a_key, IDATA_2_KEY | IDATA_4_KEY | IDATA_5_KEY),
                )
            } else {
                let a_section = a_input.section().index();
                let b_section = b_input.section().index();
                let a_name = objects[a_object].section_name_at(a_section);
                let b_name = objects[b_object].section_name_at(b_section);
                (
                    a_name.cmp(b_name),
                    a_name == b_name && matches!(a_name, b".idata$2" | b".idata$4" | b".idata$5"),
                )
            };
            if name_order != std::cmp::Ordering::Equal || !grouped_import {
                return name_order;
            }
            import_group[a_object]
                .cmp(&import_group[b_object])
                .then_with(|| import_role[a_object].cmp(&import_role[b_object]))
        };
    let fixed_width_order = contributions.len() >= LARGE_SORT_MIN_CONTRIBUTIONS
        && contributions.iter().all(|&(_, _, key)| {
            (key >> 56) as u8 != b'/' && !matches!(key, IDATA_2_KEY | IDATA_4_KEY | IDATA_5_KEY)
        });
    if fixed_width_order {
        // Numeric order of the big-endian name key is bytewise COFF name
        // order. A stable LSD radix sort retains input order for equal names
        // and avoids repeatedly invoking the comparison closure on the large
        // fixed-width contribution sets emitted by C++ and debug builds.
        stable_radix_sort(&mut contributions);
    } else if contributions.len() >= LARGE_SORT_MIN_CONTRIBUTIONS {
        contributions.par_sort_by(compare);
    } else {
        contributions.sort_by(compare);
    }
    if call_graph.enabled {
        call_graph::order(
            objects,
            &placements,
            &folds,
            &mut contributions,
            call_graph.named,
        )?;
    }
    phase("pe-section-sort");
    for (input, out, _) in contributions {
        let object = input.object().index();
        let section = input.section().index();
        let sh = &objects[object].sections[section];
        let os = &mut outsecs[out.index()];
        let align = align_of_characteristics(sh.characteristics).max(
            if guard_cf && sh.characteristics & bald_coff::IMAGE_SCN_MEM_EXECUTE != 0 {
                16
            } else {
                1
            },
        );
        let off = align_up(os.size, align);
        let size = if sh.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            sh.size_of_raw_data.max(sh.virtual_size) as u64
        } else {
            sh.size_of_raw_data as u64
        };
        if sh.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0 && size > 0 {
            os.has_raw = true;
        }
        let reserved = if incremental {
            bald_pe_write_plan::incremental_slot(&objects[object], section)
        } else {
            size
        };
        os.size = off + reserved;
        placements[object][section].off = off;
    }

    for (input, representative) in folds {
        let mut placement =
            placements[representative.object().index()][representative.section().index()];
        placement.folded = true;
        placements[input.object().index()][input.section().index()] = placement;
    }

    // GNU/MinGW import libraries encode the import directory as ordinary
    // grouped COFF contributions. The `$2` descriptors must be followed by a
    // null descriptor before the `$4` lookup table. GNU dlltool leaves that
    // terminator for the linker to synthesize, so reserve a zero-filled slot
    // and shift every later contribution. Also retain the descriptor and IAT
    // ranges for the PE data directories written below.
    let traditional_import = if let Some(&idata_out) = out_index.get(b".idata".as_slice()) {
        let mut dir_start: Option<u64> = None;
        let mut descriptors_end = 0u64;
        let mut null_start: Option<u64> = None;
        let mut null_end = 0u64;
        for (oi, object) in objects.iter().enumerate() {
            for (si, section) in object.sections.iter().enumerate() {
                let placement = placements[oi][si];
                if placement.dropped || placement.out != idata_out {
                    continue;
                }
                let name = object.section_name_at(si);
                let size = section.size_of_raw_data as u64;
                if name == b".idata$2" && size > 0 {
                    if !size.is_multiple_of(20) {
                        bail!(
                            "{}: traditional import descriptor section has size {}, not a multiple of 20",
                            object.name,
                            size
                        );
                    }
                    dir_start =
                        Some(dir_start.map_or(placement.off, |start| start.min(placement.off)));
                    descriptors_end = descriptors_end.max(placement.off + size);
                } else if name == b".idata$3" && size > 0 {
                    if object.section_data(section).iter().any(|&byte| byte != 0) {
                        bail!(
                            "{}: traditional import terminator section is not zero-filled",
                            object.name
                        );
                    }
                    null_start =
                        Some(null_start.map_or(placement.off, |start| start.min(placement.off)));
                    null_end = null_end.max(placement.off + size);
                }
            }
        }

        if let Some(dir_start) = dir_start {
            if null_start.is_none() {
                for (oi, object) in objects.iter().enumerate() {
                    for (si, _) in object.sections.iter().enumerate() {
                        let placement = &mut placements[oi][si];
                        if !placement.dropped
                            && placement.out == idata_out
                            && placement.off >= descriptors_end
                            && object.section_name_at(si) != b".idata$2"
                        {
                            placement.off = placement
                                .off
                                .checked_add(20)
                                .context("traditional import layout exceeds 64 bits")?;
                        }
                    }
                }
                outsecs[idata_out.index()].size =
                    outsecs[idata_out.index()]
                        .size
                        .checked_add(20)
                        .context("traditional import layout exceeds 64 bits")?;
            } else if null_start
                .is_some_and(|start| start < descriptors_end || null_end - start < 20)
            {
                bail!("traditional import table has an invalid null-descriptor contribution");
            }

            let mut iat_start: Option<u64> = None;
            let mut iat_end = 0u64;
            for (oi, object) in objects.iter().enumerate() {
                for (si, section) in object.sections.iter().enumerate() {
                    let placement = placements[oi][si];
                    let size = section.size_of_raw_data as u64;
                    if !placement.dropped
                        && placement.out == idata_out
                        && object.section_name_at(si) == b".idata$5"
                        && size > 0
                    {
                        iat_start =
                            Some(iat_start.map_or(placement.off, |start| start.min(placement.off)));
                        iat_end = iat_end.max(placement.off + size);
                    }
                }
            }
            let iat_start = iat_start
                .context("traditional import table has descriptors but no IAT contributions")?;
            Some(TraditionalImportPlan {
                out: idata_out,
                dir_off: dir_start,
                // Only the first null descriptor terminates this directory.
                // An oversized `$3` contribution may contain more zeros, but
                // those bytes are not part of the advertised table.
                dir_size: descriptors_end + 20 - dir_start,
                iat_off: iat_start,
                iat_size: iat_end - iat_start,
            })
        } else {
            None
        }
    } else {
        None
    };
    let mut plan = SectionPlan {
        comdats: comdat_info,
        outsecs,
        out_index,
        placements,
        traditional_import,
    };
    merge::apply(objects, &mut plan)?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radix_order_matches_stable_comparison_sort() {
        let keys = [
            0,
            1,
            0x100,
            0x1_0000,
            0x1_0000_0000,
            u64::from_be_bytes(*b".debug$S"),
            u64::from_be_bytes(*b".text\0\0\0"),
            u64::MAX,
        ];
        let outputs = [0, 1, 255, 256, 65_535];
        let mut actual = Vec::new();
        for original in (0..1000).rev() {
            for &key in keys.iter().rev() {
                for &output in outputs.iter().rev() {
                    actual.push((
                        InputSectionRef::from_indices_unchecked(original, actual.len()),
                        OutputSectionId::from_u32(output),
                        key,
                    ));
                }
            }
        }
        let mut expected = actual.clone();
        expected.sort_by_key(|&(_, output, key)| (output, key));

        for threads in [1, 4] {
            let mut sorted = actual.clone();
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap()
                .install(|| stable_radix_sort(&mut sorted));
            assert_eq!(sorted, expected);
        }
    }
}
