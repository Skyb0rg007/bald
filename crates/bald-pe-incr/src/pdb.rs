//! Bring the PDB along with a re-placing patch: rebuild the changed
//! modules from their new layout, replace their section contributions and
//! procedure references, and move the image and PDB to a new GUID.
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::headers::{DIRECTORY_DEBUG, Headers};
use bald_pe_write_plan::{Def, OutSec, Placement};
use bald_pe_write_types::OutputSectionId;

pub struct PdbWrites {
    pub writes: Vec<(usize, Vec<u8>)>,
    pub len: usize,
    /// Each changed object's next PDB type state.
    pub states: Vec<(usize, Vec<u8>)>,
}

/// The file offset of the image's CodeView GUID (in its RSDS record).
fn guid_offset(image: &[u8], headers: &Headers) -> Option<usize> {
    let (rva, size) = headers.directory(image, DIRECTORY_DEBUG)?;
    let base = headers.file_offset(u64::from(rva))? as usize;
    (0..size as usize / 28).find_map(|i| {
        let entry = image.get(base + i * 28..base + i * 28 + 28)?;
        let kind = u32::from_le_bytes(entry[12..16].try_into().ok()?);
        let at = u32::from_le_bytes(entry[24..28].try_into().ok()?) as usize;
        (kind == 2 && image.get(at..at + 4)? == b"RSDS").then_some(at + 4)
    })
}

#[expect(clippy::too_many_arguments)]
pub fn update(
    state: &State,
    headers: &Headers,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    image: &mut bald_pe_incr_image::image::Image<'_>,
    pdb: &[u8],
    page_size: Option<u32>,
    phase: &mut dyn FnMut(&str),
) -> Result<PdbWrites, String> {
    let guid_at = guid_offset(image.base(), headers).ok_or("the image has no CodeView record")?;
    let old_guid: [u8; 16] = image.base()[guid_at..guid_at + 16].try_into().unwrap();
    let reader = bald_pe_pdb::PatchReader::new(pdb).ok_or("the PDB is unreadable")?;
    let pdb_guid = reader.guid_offset().ok_or("the PDB is unreadable")?;
    if pdb.get(pdb_guid..pdb_guid + 16) != Some(&old_guid[..]) {
        return Err("the PDB does not match the image".into());
    }
    // Output sections in header order give the PDB's section numbers.
    let numbers: Vec<u16> = state
        .outputs
        .iter()
        .map(|o| {
            headers
                .sections
                .iter()
                .position(|s| u64::from(s.rva) == o.rva)
                .map_or(0, |i| i as u16 + 1)
        })
        .collect();
    let outsecs: Vec<OutSec> = state
        .outputs
        .iter()
        .map(|o| OutSec {
            name: o.name.clone(),
            chars: o.chars,
            align: 1,
            size: o.size,
            rva: o.rva,
            file_off: o.file_off,
            has_raw: o.chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0,
        })
        .collect();
    let mut modules = Vec::with_capacity(objects.len());
    for ((index, object), layout) in objects.iter().zip(layouts) {
        let mut placements = vec![
            Placement {
                dropped: true,
                ..Default::default()
            };
            object.sections.len()
        ];
        let mut contributions = Vec::new();
        for p in &layout.placed {
            placements[p.section] = Placement {
                out: OutputSectionId::from_u32(p.out),
                off: p.off,
                dropped: false,
                folded: false,
            };
            let header = &object.sections[p.section];
            let size = if header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                header.size_of_raw_data.max(header.virtual_size)
            } else {
                header.size_of_raw_data
            };
            let number = numbers[p.out as usize];
            if size == 0 || number == 0 {
                continue;
            }
            contributions.push(bald_pdb_model::Contribution {
                module: u16::try_from(*index).map_err(|_| "too many PDB modules")?,
                section: number,
                offset: u32::try_from(p.off).map_err(|_| "a contribution is past 4 GiB")?,
                size,
                characteristics: header.characteristics,
            });
        }
        // The object's own definitions, at their new addresses.
        let defs: Vec<(&[u8], Def)> = object
            .symbols
            .iter()
            .enumerate()
            .filter(|(i, s)| {
                s.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                    && layout.actual[*i] != bald_pe_write_plan::NO_RVA
            })
            .filter_map(|(i, s)| {
                let out = layout
                    .outs
                    .get(s.section_number as usize - 1)
                    .copied()
                    .flatten()?;
                Some((
                    object.symbol_name(s),
                    Def::synthetic(layout.actual[i], OutputSectionId::from_u32(out)),
                ))
            })
            .collect();
        let defs = bald_pe_names::names::NameMap::from_groups(&[defs], |_, _| {});
        let input = bald_pe_write_debug::collect_pdb_modules_with_metadata(
            std::slice::from_ref(object),
            &[placements],
            &defs,
            std::slice::from_ref(&layout.actual),
            &outsecs,
            &numbers,
            bald_pe_write_debug::ModuleMetadata {
                record_patches: false,
                patch_inputs: None,
                comdats: None,
                public_sources: Some(&[Vec::new()]),
            },
        )
        .map_err(|e| format!("{}: {e:#}", object.name))?
        .pop()
        .ok_or("no PDB module was built")?;
        modules.push((*index, input, contributions));
    }
    phase("pe-replace-pdb-modules");
    let detail_state = |index: usize| -> &[u8] {
        state.objects[index]
            .detail
            .as_ref()
            .map_or(&[], |d| d.pdb_state.as_slice())
    };
    if modules
        .iter()
        .any(|(index, ..)| detail_state(*index).is_empty())
    {
        return Err("a changed module has no recorded PDB type state".into());
    }
    let mut guid_input = old_guid.to_vec();
    for (index, _) in objects {
        guid_input.extend_from_slice(&state.objects[*index].digest);
    }
    let guid = twox_hash::XxHash3_128::oneshot(&guid_input).to_le_bytes();
    let changes: Vec<_> = modules
        .into_iter()
        .map(
            |(index, input, contributions)| bald_pdb_incremental::incremental::Change {
                module: index,
                input,
                state: detail_state(index),
                sizes: Vec::new(),
                contributions: Some(contributions),
            },
        )
        .collect();
    let update = bald_pdb_incremental::incremental::prepare(pdb, guid, &changes, page_size, phase)
        .map_err(|e| format!("the PDB update is outside the recorded proof: {e}"))?;
    // When a type graph changed, other recorded modules' type proofs follow:
    // renumbered with it, or retired.
    let graph_changed = !update.states.is_empty();
    let mut new_states: rustc_hash::FxHashMap<usize, Vec<u8>> = update.states.into_iter().collect();
    let mut others = Vec::new();
    if graph_changed {
        for (index, object) in state.objects.iter().enumerate() {
            let Some(detail) = &object.detail else {
                continue;
            };
            if detail.pdb_state.is_empty() || objects.iter().any(|(changed, _)| *changed == index) {
                continue;
            }
            let next = match &update.reindex {
                Some(repair) => bald_pdb_incremental::incremental::reindex::rewrite_state(
                    &detail.pdb_state,
                    repair,
                ),
                None => bald_pdb_incremental::incremental::retire_ownership(&detail.pdb_state),
            }
            .ok_or("unreadable PDB type state")?;
            others.push((index, next));
        }
    }
    let advanced: Vec<(usize, Vec<u8>)> = objects
        .iter()
        .map(|(index, object)| {
            let types = (0..object.sections.len())
                .find(|&i| bald_coff_types::is_codeview_type_section(object.section_name_at(i)))
                .map_or(&[][..], |i| object.section_data(&object.sections[i]));
            let next = match new_states.remove(index) {
                Some(next) => next,
                None => {
                    bald_pdb_incremental::incremental::advance_state(detail_state(*index), types)
                        .ok_or("unreadable PDB type state")?
                }
            };
            Ok((*index, next))
        })
        .collect::<Result<_, String>>()?;
    let mut advanced = advanced;
    advanced.extend(others);
    image.write(guid_at, &guid)?;
    Ok(PdbWrites {
        writes: update.writes,
        len: update.len,
        states: advanced,
    })
}
