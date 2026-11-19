use anyhow::{Context, Result, bail};
use bald_arithmetic::align_up_pow2 as align_up;
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE, align_of_characteristics};
use bald_pe_section_plan::{DefaultMerges, Discovered, SectionPlan};
use bald_pe_write_plan::{OutSec, Placement, TraditionalImportPlan};
use bald_pe_write_types::{InputSectionRef, OutputSectionId};
use rustc_hash::FxHashMap;
pub mod guard;
mod merge;
pub mod output_order;
pub fn place<'a>(
    objects: &'a [CoffObject<'a>],
    discovered: Discovered<'a>,
    comdat_info: Vec<Vec<Option<bald_pe_comdat::Comdat<'a>>>>,
    folds: FxHashMap<InputSectionRef, InputSectionRef>,
    guard_cf: bool,
    default_merges: DefaultMerges,
    slotted: Option<&rustc_hash::FxHashSet<String>>,
) -> Result<SectionPlan<'a>> {
    place_with_roots(objects, discovered, comdat_info, folds, (guard_cf, &[]), default_merges, slotted)
}
/// Place executable chunks with the additional entry and export CFG roots.
pub fn place_with_roots<'a>(
    objects: &'a [CoffObject<'a>],
    discovered: Discovered<'a>,
    comdat_info: Vec<Vec<Option<bald_pe_comdat::Comdat<'a>>>>,
    folds: FxHashMap<InputSectionRef, InputSectionRef>,
    (guard_cf, roots): (bool, &[&[u8]]),
    default_merges: DefaultMerges,
    slotted: Option<&rustc_hash::FxHashSet<String>>,
) -> Result<SectionPlan<'a>> {
    let aligned = if guard_cf {
        guard::placement(objects, &discovered.placements, &comdat_info, &folds, roots)
    } else {
        Default::default()
    };
    let slotted: Vec<bool> =
        objects.iter().map(|object| slotted.is_some_and(|names| names.contains(&object.name))).collect();
    let Discovered { outsecs, out_index, placements, contributions } = discovered;
    let mut plan = SectionPlan {
        script_outputs: Vec::new(),
        contribution_order: contributions,
        comdats: comdat_info,
        outsecs,
        out_index,
        placements,
        traditional_import: None,
        warnings: Vec::new(),
        deferred_merges: Vec::new(),
    };
    // Merge chunk ownership before choosing offsets: the destination's current
    // cursor, rather than the largest source alignment, governs each chunk.
    if merge::apply(objects, &mut plan, default_merges)? {
        plan.contribution_order.sort_by_key(|&(input, previous, _)| {
            let out = plan.placements[input.object().index()][input.section().index()].out;
            (out, previous != out)
        });
        for (input, out, _) in &mut plan.contribution_order {
            *out = plan.placements[input.object().index()][input.section().index()].out;
        }
    }
    // GNU's default PE scripts align the lookup table to the target word
    // after the descriptor terminator, even when dlltool declares ALIGN(4).
    // MSVC contributions retain their declared alignment.
    let gnu_idata =
        (default_merges == DefaultMerges::None).then(|| plan.out_index.get(b".idata".as_slice()).copied()).flatten();
    let mut aligned_import_groups = 0u8;
    let import_word = if objects.first().is_some_and(|object| object.header.machine == 0x14c) { 4 } else { 8 };
    let SectionPlan { outsecs, placements, contribution_order: contributions, .. } = &mut plan;
    for &(input, out, _) in contributions.iter() {
        let object = input.object().index();
        let section = input.section().index();
        let sh = &objects[object].sections[section];
        let os = &mut outsecs[out.index()];
        let mut align = align_of_characteristics(sh.characteristics).max(
            if guard_cf && aligned[object][section] && sh.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
                16
            } else {
                1
            },
        );
        if gnu_idata == Some(out) {
            let group = match objects[object].section_name_at(section) {
                b".idata$4" => 1,
                b".idata$5" => 2,
                _ => 0,
            };
            // The script aligns each table group, not each native fragment:
            // an eight-byte entry may span two four-byte contributions.
            if group != 0 && aligned_import_groups & group == 0 {
                aligned_import_groups |= group;
                align = align.max(import_word);
                os.align = os.align.max(align);
            }
        }
        // `/FUNCTIONPADMIN`: room for a hot patch's jump ahead of the code.
        let padding = if sh.characteristics & bald_coff_types::IMAGE_SCN_CNT_CODE != 0 {
            u64::from(objects[object].hotpatch_padding)
        } else {
            0
        };
        let off = align_up(os.size + padding, align);
        let size = if sh.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            sh.size_of_raw_data.max(sh.virtual_size) as u64
        } else {
            os.has_raw |= sh.size_of_raw_data > 0;
            sh.size_of_raw_data as u64
        };
        let reserved =
            if slotted[object] { bald_pe_write_plan::incremental_slot(&objects[object], section) } else { size };
        // Early merges cap the initialized range before chunks have offsets.
        // Advance that cap for file-backed chunks; trailing BSS stays virtual.
        if let Some(initialized) = &mut os.initialized_size
            && sh.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
            && sh.size_of_raw_data != 0
        {
            *initialized = (*initialized).max(off + reserved);
        }
        os.size = off + reserved;
        placements[object][section].off = off;
    }

    for (input, representative) in folds {
        let mut placement = placements[representative.object().index()][representative.section().index()];
        placement.folded = true;
        placements[input.object().index()][input.section().index()] = placement;
    }

    let word = gnu_idata.is_some().then_some(import_word);
    plan.traditional_import =
        traditional_import(objects, &plan.out_index, &mut plan.outsecs, &mut plan.placements, word)?;
    Ok(plan)
}

// GNU/MinGW import libraries encode the import directory as ordinary grouped
// COFF contributions. The `$2` descriptors must be followed by a null
// descriptor before the `$4` lookup table. GNU dlltool leaves that terminator
// for the linker to synthesize, so reserve a zero-filled slot and shift every
// later contribution. Also retain the descriptor and IAT ranges for the PE
// data directories.
pub fn traditional_import(
    objects: &[CoffObject<'_>],
    out_index: &FxHashMap<&[u8], OutputSectionId>,
    outsecs: &mut [OutSec],
    placements: &mut [Vec<Placement>],
    gnu_word: Option<u64>,
) -> Result<Option<TraditionalImportPlan>> {
    let Some(&idata_out) = out_index.get(b".idata".as_slice()) else {
        return Ok(None);
    };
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
                dir_start = Some(dir_start.map_or(placement.off, |start| start.min(placement.off)));
                descriptors_end = descriptors_end.max(placement.off + size);
            } else if name == b".idata$3" && size > 0 {
                if object.section_data(section).iter().any(|&byte| byte != 0) {
                    bail!("{}: traditional import terminator section is not zero-filled", object.name);
                }
                null_start = Some(null_start.map_or(placement.off, |start| start.min(placement.off)));
                null_end = null_end.max(placement.off + size);
            }
        }
    }
    let Some(dir_start) = dir_start else {
        return Ok(None);
    };
    match null_start {
        None => {
            // Shift by an aligned amount, rather than aligning the end of
            // the new descriptor: every following chunk was already aligned.
            // Only twenty of these bytes belong to the import directory.
            let align = outsecs[idata_out.index()].align;
            // GNU's script aligns the lookup table once, after its LONG(0)s:
            // the move is from the word boundary already taken to that one.
            let inserted = match gnu_word {
                Some(word) => {
                    let moved = align_up(descriptors_end + 20, word) - align_up(descriptors_end, word);
                    if moved.is_multiple_of(align) { moved } else { align_up(moved, align) }
                }
                None => align_up(20, align),
            };
            for (oi, object) in objects.iter().enumerate() {
                for (si, _) in object.sections.iter().enumerate() {
                    let placement = &mut placements[oi][si];
                    if !placement.dropped
                        && placement.out == idata_out
                        && placement.off >= descriptors_end
                        && object.section_name_at(si) != b".idata$2"
                    {
                        placement.off =
                            placement.off.checked_add(inserted).context("traditional import layout exceeds 64 bits")?;
                    }
                }
            }
            let idata = &mut outsecs[idata_out.index()];
            idata.size = idata.size.checked_add(inserted).context("traditional import layout exceeds 64 bits")?;
        }
        Some(start) if start < descriptors_end || null_end - start < 20 => {
            bail!("traditional import table has an invalid null-descriptor contribution");
        }
        Some(_) => {}
    }

    let mut iat_start: Option<u64> = None;
    let mut iat_end = 0u64;
    for (oi, object) in objects.iter().enumerate() {
        for (si, section) in object.sections.iter().enumerate() {
            let placement = placements[oi][si];
            let size = section.size_of_raw_data as u64;
            if !placement.dropped && placement.out == idata_out && object.section_name_at(si) == b".idata$5" && size > 0
            {
                iat_start = Some(iat_start.map_or(placement.off, |start| start.min(placement.off)));
                iat_end = iat_end.max(placement.off + size);
            }
        }
    }
    let iat_start = iat_start.context("traditional import table has descriptors but no IAT contributions")?;
    Ok(Some(TraditionalImportPlan {
        out: idata_out,
        dir_off: dir_start,
        // Only the first null descriptor terminates this directory. An
        // oversized `$3` contribution may contain more zeros, but those bytes
        // are not part of the advertised table.
        dir_size: descriptors_end + 20 - dir_start,
        iat_off: iat_start,
        iat_size: iat_end - iat_start,
    }))
}
