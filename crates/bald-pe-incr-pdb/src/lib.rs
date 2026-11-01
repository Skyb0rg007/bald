//! Bring the PDB along with a re-placing patch: rebuild the changed
//! modules from their new layout, replace their section contributions and
//! procedure references, and move the image and PDB to a new GUID.
mod linker;
mod pdata;
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::{State, name_key};
use bald_pe_incr_tables::headers::Headers;
use bald_pe_write_plan::{Def, OutSec, Placement};
use bald_pe_write_types::OutputSectionId;

/// The PDB a patch updates with the image: its bytes and page size.
#[derive(Clone, Copy)]
pub struct PdbInput<'p> {
    pub bytes: &'p [u8],
    pub page_size: Option<u32>,
    /// GNU ld's rule for public functions (`ModuleMetadata::code_publics`).
    pub code_publics: bool,
    /// The use-count tables (`bald_pdb_uses`) of the full link and patches.
    pub uses: Option<[&'p [u8]; 2]>,
    /// `/PDBSOURCEPATH`.
    pub source_path: Option<&'p str>,
    /// A GUID GNU `--build-id` fixed, which the patch keeps.
    pub fixed_guid: bool,
}

/// Each output section's 1-based number in the section headers, or 0 if the
/// headers no longer list it.
pub fn section_numbers(state: &State, headers: &Headers) -> Vec<u16> {
    state
        .outputs
        .iter()
        .map(|o| {
            headers
                .sections
                .iter()
                .position(|s| u64::from(s.rva) == o.rva)
                .map_or(0, |i| i as u16 + 1)
        })
        .collect()
}

pub struct PdbWrites {
    pub writes: Vec<(usize, Vec<u8>)>,
    pub len: usize,
    /// Each changed object's next PDB type state.
    pub states: Vec<(usize, Vec<u8>)>,
    /// Writes to the use-count tables: at offsets, and new lengths.
    pub uses: Option<[bald_pdb_uses::uses::FileWrites; 2]>,
}

pub struct Bindings<'a> {
    pub publics: &'a [(Vec<u8>, u64, u32)],
    pub common: &'a [bald_pe_incr_common::Change],
}
#[expect(clippy::too_many_arguments)]
pub fn update(
    state: &State,
    headers: &Headers,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    image: &mut bald_pe_incr_image::image::Image<'_>,
    pdb_input: &PdbInput<'_>,
    sections: Option<&[u8]>,
    retired: &rustc_hash::FxHashSet<u128>,
    bindings: Bindings<'_>,
    phase: &mut dyn FnMut(&str),
) -> Result<PdbWrites, String> {
    let imported = bindings.publics;
    let pdb = pdb_input.bytes;
    let guid_at = bald_pe_incr_directories::guid::offset(image.base(), headers)
        .ok_or("the image has no CodeView record")?;
    let old_guid: [u8; 16] = image.base()[guid_at..guid_at + 16].try_into().unwrap();
    let reader = bald_pe_pdb::PatchReader::new(pdb).ok_or("the PDB is unreadable")?;
    let pdb_guid = reader.guid_offset().ok_or("the PDB is unreadable")?;
    if pdb.get(pdb_guid..pdb_guid + 16) != Some(&old_guid[..]) {
        return Err("the PDB does not match the image".into());
    }
    // Output sections in header order give the PDB's section numbers.
    let numbers = section_numbers(state, headers);
    let outsecs: Vec<OutSec> = state
        .outputs
        .iter()
        .zip(&numbers)
        .map(|(o, &number)| {
            let raw = headers
                .sections
                .get(usize::from(number.wrapping_sub(1)))
                .map_or(0, |h| u64::from(h.raw_size));
            OutSec {
                name: o.name.clone(),
                chars: o.chars,
                align: 1,
                size: o.size,
                rva: o.rva,
                file_off: o.file_off,
                has_raw: raw != 0,
                initialized_size: Some(raw),
            }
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
                collected: false,
                folded: false,
                local_only: false,
                script_sequence: 0,
            };
            let header = &object.sections[p.section];
            let size = if header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                header.size_of_raw_data.max(header.virtual_size)
            } else {
                header.size_of_raw_data
            };
            let number = numbers[p.out as usize];
            if number == 0 {
                continue;
            }
            contributions.push(bald_pdb_model::Contribution {
                module: u16::try_from(*index).map_err(|_| "too many PDB modules")?,
                section: number,
                offset: u32::try_from(p.off).map_err(|_| "a contribution is past 4 GiB")?,
                size,
                characteristics: header.characteristics,
                data_crc: bald_pdb_model::data_crc(
                    object.data,
                    header.pointer_to_raw_data,
                    header.size_of_raw_data,
                ),
            });
        }
        let module = u16::try_from(*index).map_err(|_| "too many PDB modules")?;
        contributions.extend(pdata::contributions(
            state, image, object, layout, &numbers, module,
        ));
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
        let mut input = bald_pe_write_debug::collect_pdb_modules_with_metadata(
            std::slice::from_ref(object),
            &[placements],
            &defs,
            std::slice::from_ref(&layout.actual),
            &outsecs,
            &numbers,
            bald_pe_write_debug::ModuleMetadata {
                record_patches: false,
                relocation_target: &|_, reloc| {
                    bald_pe_incr_emit::debug_target(state, object, layout, reloc.symbol.index())
                },
                image_base: state.image_base,
                patch_inputs: None,
                comdats: None,
                public_sources: Some(&[Vec::new()]),
                code_publics: false,
            },
        )
        .map_err(|e| format!("{}: {e:#}", object.name))?
        .pop()
        .ok_or("no PDB module was built")?;
        let archives = state.archives.iter().map(|(path, _)| path.as_str());
        bald_pe_write_types::name_as_full_link(&mut input, archives, pdb_input.source_path);
        // Names the patch defines anew get public symbols, and the first
        // module takes the imports it bound, as the full link names them: a
        // jump in code is a function, an address slot is data.
        let imported = if modules.is_empty() { imported } else { &[] };
        // GNU ld's `--pdb` takes a public's section rather than its type.
        let code = |out: u32| {
            (state.outputs.get(out as usize))
                .is_some_and(|o| o.chars & bald_coff_types::IMAGE_SCN_CNT_CODE != 0)
        };
        let imported = imported.iter().map(|(name, rva, out)| {
            let key = name_key(name);
            // COMMONs and IAT slots remain data when merged into code. Only
            // an actual imported function thunk receives a function public.
            let function = matches!(state.resolve_key(key), Some(Resolved::Address(_)))
                && state
                    .importable
                    .names
                    .binary_search_by_key(&key, |entry| entry.0)
                    .ok()
                    .is_some_and(|at| state.importable.names[at].1 & 1 != 0);
            (name, *rva, *out, function)
        });
        let publics: Vec<bald_pdb_model::PublicSymbol<'_>> = (layout.new_names.iter())
            .map(|(name, rva, out, function)| {
                let function = if pdb_input.code_publics {
                    code(*out)
                } else {
                    *function
                };
                (name, *rva, *out, function)
            })
            .chain(imported)
            .filter_map(|(name, rva, out, function)| {
                let number = *numbers.get(out as usize)?;
                let o = &state.outputs[out as usize];
                (number != 0).then(|| bald_pdb_model::PublicSymbol {
                    name: name.as_slice(),
                    section: number,
                    offset: (rva - o.rva) as u32,
                    function,
                })
            })
            .collect();
        modules.push((*index, input, contributions, publics));
    }
    phase("pe-replace-pdb-modules");
    let detail_state = |index: usize| -> &[u8] {
        state.objects[index]
            .detail
            .as_ref()
            .map_or(&[], |d| d.pdb_state.as_slice())
    };
    let mut guid_input = old_guid.to_vec();
    for (index, _) in objects {
        guid_input.extend_from_slice(&state.objects[*index].digest);
    }
    let guid = if pdb_input.fixed_guid {
        old_guid
    } else {
        twox_hash::XxHash3_128::oneshot(&guid_input).to_le_bytes()
    };
    // Names the changed objects stopped defining lose their public symbols.
    let retire = |name: &[u8]| retired.contains(&bald_pe_incr_state::state::name_key(name));
    let retire = (!retired.is_empty()).then_some(&retire as bald_pdb_globals::globals::Retired<'_>);
    // Object `index`'s PDB module is the object module `index - hidden`.
    let hidden =
        bald_pe_write_types::pdb_hidden_objects(state.objects.iter().map(|o| o.name.as_str()));
    if objects.iter().any(|(index, _)| *index < hidden) {
        return Err("a patch changed one of the linker's own objects".into());
    }
    let changes: Vec<_> = modules
        .into_iter()
        .map(
            |(index, input, contributions, publics)| bald_pdb_incremental::incremental::Change {
                module: index - hidden,
                input,
                state: detail_state(index),
                sizes: Vec::new(),
                data_crcs: Vec::new(),
                contributions: Some(contributions),
                publics,
                retired: retire,
            },
        )
        .collect();
    let library = |path: &str| match pdb_input.source_path {
        Some(base) => bald_pe_write_types::pdb_absolute_path(base, path),
        None => std::path::absolute(path)
            .map_or_else(|_| path.to_owned(), |path| path.display().to_string()),
    };
    let mut linker = linker::edits(
        state,
        &numbers,
        objects,
        layouts,
        image,
        imported,
        &library,
        !pdb_input.code_publics,
    );
    linker::common(
        state,
        &numbers,
        bindings.common,
        &mut linker,
        !pdb_input.code_publics,
    )?;
    phase("pe-replace-pdb-linker");
    let replacing = bald_pdb_incremental::incremental::Replacing {
        uses: pdb_input.uses,
        linker,
        moved: pdata::moved(state, headers, image, &numbers),
    };
    let section_names: Vec<_> = if sections.is_some() {
        state
            .outputs
            .iter()
            .zip(&numbers)
            .map(|(output, &number)| (number, output.name.as_slice()))
            .collect()
    } else {
        Vec::new()
    };
    let sections = sections.map(|headers| bald_pdb_incremental_edits::sections::Sections {
        headers,
        names: &section_names,
    });
    let update = bald_pdb_incremental::incremental::prepare(
        pdb,
        guid,
        &changes,
        sections,
        pdb_input.page_size,
        replacing,
        phase,
    )
    .map_err(|e| format!("the PDB update is outside the recorded proof: {e}"))?;
    // Changed type graphs only append records, so no other module's type
    // proof moves.
    let mut new_states: rustc_hash::FxHashMap<usize, Vec<u8>> = update.states.into_iter().collect();
    let advanced: Vec<(usize, Vec<u8>)> = objects
        .iter()
        .map(|(index, object)| {
            let types = (0..object.sections.len())
                .find(|&i| bald_coff_types::is_codeview_type_section(object.section_name_at(i)))
                .map_or(&[][..], |i| object.section_data(&object.sections[i]));
            let next = match new_states.remove(&(index - hidden)) {
                Some(next) => next,
                None if detail_state(*index).is_empty() => Vec::new(),
                None => bald_pdb_incremental_state::state::advance_state(
                    detail_state(*index),
                    &bald_pdb_incremental_edits::edits::type_digest(types),
                )
                .ok_or("unreadable PDB type state")?,
            };
            Ok((*index, next))
        })
        .collect::<Result<_, String>>()?;
    image.write(guid_at, &guid)?;
    Ok(PdbWrites {
        writes: update.writes,
        len: update.len,
        states: advanced,
        uses: update.uses,
    })
}
