use anyhow::{Context, Result, bail, ensure};
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_coff_types::{IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE};
use bald_error::implementation::integer_context as int_context;
use bald_pe_export as export;
use bald_pe_pdb as pdb;
use bald_pe_resolve_target::{RelocTargetContext, resolve_name};
use bald_pe_write_debug::{ModuleMetadata, collect_pdb_modules_with_metadata};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::ExportSymbol;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_pe_image_layout::symbols::{ImportAddresses, Symbols};

/// Write the export table. A target resolves as an undefined reference to
/// it would: to a definition, the image base (RVA 0), or an import's thunk
/// or `__imp_` slot, as lld-link exports them. An absolute target exports
/// its value less `image_base`, which must fit an unsigned RVA on PE32+.
/// PE32 keeps native address wrapping; forced unresolved exports are inspection output.
/// The other target of a duplicate export lld-link ignored must resolve too.
pub fn write_exports(
    file: &mut [u8],
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    image_base: u64,
    export_timestamp: Option<u32>,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Result<[u64; 2]> {
    let (Some(section_index), Some(plan)) = (prepared.edata_idx, &prepared.edata_plan) else {
        return Ok(input_edata(prepared));
    };
    let context = RelocTargetContext {
        objects: &[],
        absolutes: &symbols.absolutes,
        unresolved: &symbols.unresolved,
        definitions: &symbols.definitions,
        alternate_names: &prepared.alternate_by_source,
        coff_weak: &prepared.coff_weak_by_source,
        local_rvas: &[],
        placements: &[],
        import_slot_rvas: &imports.slots,
        thunk_rvas: &imports.thunks,
    };
    let mut rvas = FxHashMap::default();
    for request in &prepared.export_requests {
        if request.forwarder {
            continue;
        }
        let which = if request.target == request.name {
            format!("exported symbol `{}`", request.name)
        } else {
            format!("exported symbol `{}` targets symbol `{}`, which", request.name, request.target)
        };
        match resolve_name(request.target.as_slice(), &context, || None) {
            Ok(target) if target.absolute => {
                let rva = if prepared.i386 || target.unresolved {
                    target.rva.wrapping_sub(image_base) & u64::from(u32::MAX)
                } else {
                    target.rva.checked_sub(image_base).and_then(|rva| u32::try_from(rva).ok()).map(u64::from)
                        .with_context(|| format!(
                            "{which}: absolute address {:#x} cannot be represented as a 32-bit RVA relative to image base {image_base:#x}",
                            target.rva,
                        ))?
                };
                rvas.insert(request.target.clone(), rva);
            }
            Ok(target) => {
                rvas.insert(request.target.clone(), target.rva);
            }
            Err(_) => bail!("{which} is undefined"),
        }
    }
    for (name, target) in &prepared.dropped_exports {
        if resolve_name(target.as_slice(), &context, || None).is_err() {
            bail!(
                "exported symbol `{name}` targets symbol `{target}` in an ignored duplicate \
                 export, which is undefined"
            );
        }
    }
    let section = &prepared.outsecs[section_index.index()];
    let bytes = if let Some(session) = reuse {
        let mut key = bald_relink_reuse::Key::default();
        key.bytes(b"pe-exports");
        key.bytes(format!("{plan:?}").as_bytes());
        key.word(section.rva + prepared.edata_offset);
        let mut ordered: Vec<_> = rvas.iter().collect();
        ordered.sort_by_key(|(name, _)| *name);
        for (name, rva) in ordered {
            key.bytes(name.as_slice());
            key.word(*rva);
        }
        session.generate(bald_relink_reuse::PlanPhase::ExportMetadata, key.finish(), || {
            export::write(plan, section.rva + prepared.edata_offset, &rvas)
        })?
    } else {
        std::sync::Arc::from(export::write(plan, section.rva + prepared.edata_offset, &rvas)?)
    };
    let at = usize::try_from(section.file_off + prepared.edata_offset)
        .map_err(|e| int_context(e, "PE export file offset exceeds usize"))?;
    let end = at.checked_add(bytes.len()).context("PE export output range overflows usize")?;
    file.get_mut(at..end).context("PE export output range exceeds the image")?.copy_from_slice(&bytes);
    if let Some(timestamp) = export_timestamp {
        file[at + 4..at + 8].copy_from_slice(&timestamp.to_le_bytes());
    }
    Ok([section.rva + prepared.edata_offset, plan.size])
}

/// An input `.edata` section, when no table was synthesized, is the
/// export directory, as lld-link and GNU ld advertise it.
fn input_edata(prepared: &Prepared<'_>) -> [u64; 2] {
    let Some(&index) = prepared.out_index.get(b".edata".as_slice()) else {
        return [0, 0];
    };
    let section = &prepared.outsecs[index.index()];
    let size = prepared.original_size(index);
    if section.name != b".edata" || section.rva == 0 || size == 0 {
        return [0, 0];
    }
    [section.rva, size]
}

pub fn exception_directory(
    file: &mut [u8],
    prepared: &Prepared<'_>,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Result<[u64; 2]> {
    let record_size = if prepared.arm64 { 8usize } else { 12usize };
    let Some(&index) = prepared.out_index.get(b".pdata".as_slice()) else {
        return Ok([0, 0]);
    };
    let section = &prepared.outsecs[index.index()];
    // An incremental link's reserve after the records is not part of the table.
    let size = prepared
        .reserves
        .get(index.index())
        .filter(|reserve| reserve.1 != 0)
        .map_or(prepared.original_size(index), |reserve| reserve.0);
    let section_size = usize::try_from(size).map_err(|e| int_context(e, "PE .pdata size exceeds usize"))?;
    if prepared.i386 {
        // x86 has no x64 RUNTIME_FUNCTION format. Preserve the input table
        // and advertise its range as LLD does, without sorting x64 records.
        return Ok(if section.rva == 0 || size == 0 { [0, 0] } else { [section.rva, size] });
    }
    ensure!(
        section_size.is_multiple_of(record_size),
        "unexpected .pdata size: {section_size} is not a multiple of {record_size}"
    );
    if section.rva == 0 || section_size < record_size {
        return Ok([0, 0]);
    }
    let count = section_size / record_size;
    let base = usize::try_from(section.file_off).map_err(|e| int_context(e, "PE .pdata file offset exceeds usize"))?;
    let end = count.checked_mul(record_size).and_then(|size| base.checked_add(size));
    if end.is_none_or(|end| end > file.len()) {
        bail!(
            ".pdata claims {count} records of {record_size} bytes at {base:#x}, past the {:#x}-byte image",
            file.len()
        );
    }
    let records = &mut file[base..end.unwrap()];
    let key = reuse.map(|_| {
        let mut key = bald_relink_reuse::Key::default();
        key.bytes(b"pe-exception-order");
        key.word(record_size as u64);
        key.bytes(records);
        key.finish()
    });
    if let Some((session, key)) = reuse.zip(key)
        && session.reuse(key, records, false)
    {
        return Ok([section.rva, size]);
    }
    if prepared.arm64 {
        sort_exception_records::<8>(records);
    } else {
        sort_exception_records::<12>(records);
    }
    if let Some((session, key)) = reuse.zip(key) {
        session.record(key, records);
    }
    Ok([section.rva, size])
}

fn sort_exception_records<const N: usize>(bytes: &mut [u8]) {
    let (records, remainder) = bytes.as_chunks_mut::<N>();
    debug_assert!(remainder.is_empty());
    records.par_sort_by_key(|record| u32::from_le_bytes(record[..4].try_into().unwrap()));
}

pub fn import_directories(prepared: &Prepared<'_>, addresses: &ImportAddresses) -> [u64; 4] {
    if let Some(import) = prepared.traditional_import {
        let section = &prepared.outsecs[import.out.index()];
        let rva = section.rva;
        return [
            rva + import.dir_off,
            if prepared.gnu_ld { section.size - import.dir_off } else { import.dir_size },
            rva + import.iat_off,
            import.iat_size,
        ];
    }
    if prepared.idata_section.is_some() {
        return [
            addresses.idata_rva + prepared.idata_plan.dir_off,
            if prepared.gnu_ld { prepared.idata_plan.size } else { prepared.idata_plan.dir_size },
            addresses.idata_rva + prepared.idata_plan.iat_off,
            prepared.idata_plan.iat_size,
        ];
    }
    [0; 4]
}

pub fn type_sources<'a>(
    objects: &'a [CoffObject<'a>],
    omit_lto_summaries: bool,
) -> Result<Vec<bald_pdb_model::TypeSource<'a>>> {
    objects
        .par_iter()
        .filter(|object| !(omit_lto_summaries && object.lto_summary))
        .map(|object| {
            let mut types = &[][..];
            for (index, section) in object.sections.iter().enumerate() {
                if bald_coff_types::is_codeview_type_section(object.section_name_at(index)) {
                    ensure!(types.is_empty(), "{}: multiple CodeView type sections", object.name);
                    types = object.section_data(section);
                }
            }
            Ok(bald_pdb_model::TypeSource { name: &object.name, types })
        })
        .collect()
}

pub struct PdbOutput {
    pub bytes: Option<Vec<u8>>,
    pub patches: Vec<Vec<bald_pdb_model::C13Patch>>,
    pub states: Vec<Vec<u8>>,
    /// The use-count tables an incremental link keeps for re-placing patches.
    pub uses: Option<[Vec<u8>; 2]>,
    /// lld-link's LNK4099 warnings of modules linked without debug info.
    pub warnings: Vec<bald_pe_warning::Warning>,
    /// For an incremental link, per object, each input contribution's
    /// section, data CRC and where the PDB's DBI stream keeps that CRC
    /// (`bald_pdb_dbi::crc_positions`).
    pub crcs: Vec<Vec<(usize, u32, [usize; 2])>>,
}

#[expect(clippy::too_many_arguments)]
pub fn pdb(
    objects: &[CoffObject<'_>],
    options: &bald_pe_write_plan::PeOptions,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    (imports, short_imports): (&ImportAddresses, &[ShortImport]),
    section_numbers: &[u16],
    image: &[u8],
    phase: &mut dyn FnMut(&str),
    writer: Option<&mut bald_pdb_model::OutputWriter<'_>>,
    prepared_types: Option<pdb::PreparedTypes<'_>>,
    data_crcs: Option<&bald_pe_write_prepare::data_crcs::DataCrcs>,
) -> Result<PdbOutput> {
    let Some(debug) = prepared.debug_plan.as_ref().filter(|debug| debug.has_pdb()) else {
        return Ok(PdbOutput {
            bytes: None,
            patches: Vec::new(),
            states: Vec::new(),
            uses: None,
            warnings: Vec::new(),
            crcs: Vec::new(),
        });
    };
    let record_patches = options.incremental && options.incremental_record && !options.icf.enabled();
    let debug_target = |oi: usize, reloc: bald_coff_types::Reloc| {
        let object = &objects[oi];
        bald_pe_resolve_target::resolve_target(
            object,
            object.symbols.get(reloc.symbol.index())?,
            reloc.symbol,
            &RelocTargetContext {
                objects,
                absolutes: &symbols.absolutes,
                unresolved: &symbols.unresolved,
                definitions: &symbols.definitions,
                alternate_names: &prepared.alternate_by_source,
                coff_weak: &prepared.coff_weak_by_source,
                local_rvas: &symbols.local_rvas[oi],
                placements: &prepared.placements[oi],
                import_slot_rvas: &imports.slots,
                thunk_rvas: &imports.thunks,
            },
            bald_pe_resolve_target::DiscardedLocal::Winner,
        )
        .ok()
    };
    let mut modules = collect_pdb_modules_with_metadata(
        objects,
        &prepared.placements,
        &symbols.definitions,
        &symbols.local_rvas,
        &prepared.outsecs,
        section_numbers,
        ModuleMetadata {
            record_patches,
            relocation_target: &debug_target,
            image_base: options.image_base,
            patch_inputs: options.incremental_inputs.as_ref(),
            comdats: Some(&prepared.comdats),
            public_sources: symbols.public_sources.as_deref(),
            code_publics: options.gnu_symbols,
        },
    )?;
    if let Some(base) = &options.pdb_source_path {
        for module in &mut modules {
            for name in &mut module.sources {
                *name = source_path(base, name);
            }
            for (_, name) in &mut module.checksum_names {
                *name = source_path(base, name);
            }
        }
    } else if let Ok(cwd) = std::env::current_dir() {
        // lld-link makes relative source names absolute in the directory it
        // links in; Windows-absolute ones stay as written.
        // Modules share most headers: resolve each name once.
        let cwd = bald_input_file_name::of_path(&cwd).into_owned();
        let mut resolved: FxHashMap<String, String> = FxHashMap::default();
        let mut absolute = |name: &mut String| {
            if bald_pe_write_types::is_absolute_pdb_path(name) {
                return;
            }
            if let Some(path) = resolved.get(name.as_str()) {
                name.clone_from(path);
            } else {
                let path = source_path(&cwd, name);
                resolved.insert(std::mem::replace(name, path.clone()), path);
            }
        };
        for module in &mut modules {
            for name in &mut module.sources {
                absolute(name);
            }
            for (_, name) in &mut module.checksum_names {
                absolute(name);
            }
        }
    }
    if let Some(names) = &options.pdb_names {
        for (module, names) in modules.iter_mut().zip(names) {
            module.dbi_name = Some(names.clone());
        }
    }
    // Directive-only IR views preserve link policy, but are not LLD PDB compilands.
    let hidden = bald_pe_write_types::pdb_hidden_objects(objects.iter().map(|o| o.name.as_str()));
    let omit_lto_summaries = !options.gnu_symbols;
    let pdb_objects: Vec<_> =
        (hidden..objects.len()).filter(|&index| !(omit_lto_summaries && objects[index].lto_summary)).collect();
    let mut modules: Vec<_> = modules
        .into_iter()
        .enumerate()
        .filter_map(|(index, module)| {
            (index >= hidden && !(omit_lto_summaries && objects[index].lto_summary)).then_some(module)
        })
        .collect();
    // Linker-defined publics include import slots/thunks and allocated
    // COMMONs, which have no ordinary input-section symbol record.
    let import_publics = import_publics(objects, prepared, symbols, imports, section_numbers);
    let linker_publics: Vec<_> = import_publics
        .iter()
        .map(|(name, section, offset, function)| bald_pdb_model::PublicSymbol {
            name: name.as_slice(),
            section: *section,
            offset: *offset,
            function: *function,
        })
        .collect();
    phase("pe-pdb-collect-modules");
    // Keep module/input-section order while each object's contribution scan
    // runs independently. The first contribution still identifies its module.
    let contributes = |object: usize, index: usize| {
        let placement = &prepared.placements[object][index];
        !placement.dropped && !placement.folded && section_numbers[placement.out.index()] != 0
    };
    let grouped: Vec<Result<Vec<bald_pdb_model::Contribution>>> = pdb_objects
        .par_iter()
        .enumerate()
        .map(|(module, &object_index)| {
            let object = &objects[object_index];
            let mut contributions = Vec::new();
            for (index, section) in object.sections.iter().enumerate() {
                if !contributes(object_index, index) {
                    continue;
                }
                let placement = &prepared.placements[object_index][index];
                let size = if section.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                    section.size_of_raw_data.max(section.virtual_size)
                } else {
                    section.size_of_raw_data
                };
                let number = section_numbers[placement.out.index()];
                // The relocation pass took the CRC of each section it
                // copied: all but those of sections with no bytes in the
                // file.
                let data_crc = match data_crcs {
                    Some(crcs)
                        if section.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
                            && prepared.outsecs[placement.out.index()].has_raw =>
                    {
                        crcs.get(object_index, index)
                    }
                    _ => bald_pdb_model::data_crc(object.data, section.pointer_to_raw_data, section.size_of_raw_data),
                };
                contributions.push(bald_pdb_model::Contribution {
                    module: u16::try_from(module).map_err(|e| int_context(e, "PDB module index exceeds u16"))?,
                    section: number,
                    offset: u32::try_from(placement.off)
                        .map_err(|error| int_context(error, "PDB contribution offset exceeds u32"))?,
                    size,
                    characteristics: section.characteristics,
                    data_crc,
                });
            }
            Ok(contributions)
        })
        .collect();
    let grouped = grouped.into_iter().collect::<Result<Vec<_>>>()?;
    let mut contributions = Vec::with_capacity(grouped.iter().map(Vec::len).sum());
    for group in grouped {
        contributions.extend(group);
    }
    phase("pe-pdb-collect");
    let library = |path: &str| match &options.pdb_source_path {
        Some(base) => source_path(base, path),
        None => bald_pe_write_types::pdb_working_path(path),
    };
    let synthetic = bald_pe_pdb_synthetic::synthetic(&bald_pe_pdb_synthetic::Inputs {
        objects,
        prepared,
        imports: short_imports,
        thunks: &imports.thunks,
        image,
        section_numbers,
        inputs: &contributions,
        library: &library,
        groups: !options.gnu_symbols,
    });
    phase("pe-pdb-synthetic");
    let build_options = pdb::BuildOptions {
        publics: &linker_publics,
        linker_contributions: &synthetic.contributions,
        groups: &synthetic.groups,
        imports: &synthetic.imports,
        incremental_inputs: record_patches.then_some(options.incremental_inputs.as_ref()).flatten(),
        page_size: options.pdb_page_size,
        type_server_dir: options.type_server_dir.as_deref(),
        type_server_inputs: &options.type_server_inputs,
        injected_sources: &options.natvis,
        named_streams: &options.pdb_streams,
        linker: options.pdb_environment.as_ref().map(|[cwd, exe, pdb, command]| bald_pdb_linker::Environment {
            cwd,
            exe,
            pdb,
            command,
        }),
    };
    // Without a mapped-output writer, the PDB is built in memory.
    let mut bytes = Vec::new();
    let mut into_bytes = |size, populate: &mut dyn FnMut(&mut [u8]) -> Result<()>| {
        bytes.resize(size, 0);
        populate(&mut bytes)
    };
    let buffered = writer.is_none();
    let writer: &mut bald_pdb_model::OutputWriter<'_> = match writer {
        Some(writer) => writer,
        None => &mut into_bytes,
    };
    let written = pdb::write_pdb_with_prepared_types_timed(
        debug.guid,
        options.machine,
        &mut modules,
        image,
        &contributions,
        build_options,
        prepared_types,
        phase,
        writer,
    )?;
    let output = buffered.then_some(bytes);
    // Patches and states remain indexed by input object, including omitted views.
    let mut patches = vec![Vec::new(); objects.len()];
    for ((&object, module), &references) in pdb_objects.iter().zip(&mut modules).zip(&written.reference_bytes) {
        let input_patches = &mut patches[object];
        *input_patches = std::mem::take(&mut module.c13_patches);
        for patch in input_patches {
            // Module streams end with C13 followed by the global-reference list.
            patch.c13 = module.c13.len() + references - patch.c13;
        }
    }
    let mut states = Vec::new();
    if !written.incremental.is_empty() {
        states.resize_with(objects.len(), Vec::new);
        for (&object, state) in pdb_objects.iter().zip(written.incremental) {
            states[object] = state;
        }
    }
    let uses = written.uses;
    // The contributions are by object and section, in order.
    let mut crcs = vec![Vec::new(); objects.len()];
    if !written.crc_positions.is_empty() {
        let mut next = contributions.iter().zip(&written.crc_positions);
        for &object in &pdb_objects {
            let crcs = &mut crcs[object];
            for index in 0..objects[object].sections.len() {
                if contributes(object, index) {
                    let (c, &at) = next.next().context("PDB contributions out of step")?;
                    crcs.push((index, c.data_crc, at));
                }
            }
        }
    }
    // Millions of small allocations: free them on every worker.
    modules.into_par_iter().for_each(drop);
    drop(contributions);
    phase("pe-pdb-free-inputs");
    Ok(PdbOutput { crcs, bytes: output, patches, states, uses, warnings: written.warnings })
}

pub fn exported_symbols(prepared: &Prepared<'_>, symbols: &Symbols<'_>, gnu: bool) -> Vec<ExportSymbol> {
    prepared
        .export_requests
        .iter()
        .map(|request| {
            // Deliberately unlike lld-link and GNU ld, which import such an
            // export as code: a client naming it without dllimport would
            // read its thunk's bytes. As DATA, MinGW auto-imports it and an
            // MSVC-style link reports it undefined.
            let inferred_data = !gnu
                && !request.forwarder
                && symbols.definitions.get(request.target.as_slice()).is_some_and(|definition| {
                    // Code is executable or flagged code; a function in
                    // an executable section lacking CNT_CODE still needs
                    // its thunk.
                    prepared.outsecs[definition.out.index()].chars & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE) == 0
                });
            ExportSymbol {
                name: request.name.clone(),
                symbol: (!request.forwarder).then(|| request.target.clone()),
                ordinal: request.ordinal,
                explicit_ordinal: request.explicit_ordinal,
                is_data: request.data || inferred_data,
                noname: request.noname,
                private: request.private,
                is_constant: request.constant,
                forwarder: request.forwarder.then(|| request.target.clone()),
                renames: request.renames.clone(),
            }
        })
        .collect()
}

/// PDB publics without ordinary input-section records: import slots, thunks,
/// local IAT slots, COMMONs and weak aliases. Rows are (name, section, offset, function).
fn import_publics(
    objects: &[CoffObject<'_>],
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    section_numbers: &[u16],
) -> Vec<(Vec<u8>, u16, u32, bool)> {
    let place = |rva: u64| {
        prepared.order.iter().find_map(|out| {
            let section = &prepared.outsecs[out.index()];
            (section.rva <= rva && rva - section.rva < section.size)
                .then(|| (section_numbers[out.index()], (rva - section.rva) as u32))
        })
    };
    let slots = imports.slots.iter().map(|(name, &rva)| {
        let name = [b"__imp_".as_slice(), name.as_slice()].concat();
        (name, rva, false)
    });
    let thunks = imports.thunks.iter().map(|(name, &rva)| (name.as_slice().to_vec(), rva, true));
    // lld-link's synthetic symbols of the delay-load code, which its PDB
    // lists as publics that are no functions.
    let delay = prepared.delay_layout.map(|layout| {
        let text = prepared.outsecs[layout.text.index()].rva + layout.text_off;
        (prepared.delay_plan.code_symbols().into_iter())
            .map(move |(name, offset)| (name.into_bytes(), text + offset, false))
    });
    let mut publics: Vec<_> = slots
        .chain(thunks)
        .chain(delay.into_iter().flatten())
        .filter(|(name, _, _)| symbols.definitions.get(name.as_slice()).is_none())
        .filter_map(|(name, rva, function)| {
            let (section, offset) = place(rva)?;
            Some((name, section, offset, function))
        })
        .collect();
    if let Some(out) = prepared.common_out {
        let base = prepared.outsecs[out.index()].rva;
        publics.extend(prepared.common_place.iter().filter_map(|(&name, &offset)| {
            let definition = symbols.definitions.get(name)?;
            if definition.source().is_some() || base.checked_add(offset)? != definition.rva {
                return None;
            }
            let (section, offset) = place(definition.rva)?;
            Some((name.to_vec(), section, offset, false))
        }));
    }
    publics.extend(symbols.local_import_publics.iter().filter_map(|&name| {
        let definition = symbols.definitions.get(name)?;
        let (section, offset) = place(definition.rva)?;
        Some((name.to_vec(), section, offset, false))
    }));
    // Weak aliases have no section-backed input public of their own.
    // Resolve them with the same policy as CodeView/runtime references.
    let context = RelocTargetContext {
        objects: &[],
        absolutes: &symbols.absolutes,
        unresolved: &symbols.unresolved,
        definitions: &symbols.definitions,
        alternate_names: &prepared.alternate_by_source,
        coff_weak: &prepared.coff_weak_by_source,
        local_rvas: &[],
        placements: &[],
        import_slot_rvas: &imports.slots,
        thunk_rvas: &imports.thunks,
    };
    let thunk_addresses = std::cell::OnceCell::<rustc_hash::FxHashSet<u64>>::new();
    for &name in prepared.coff_weak_by_source.keys().chain(symbols.alias_publics.iter()) {
        let source = symbols
            .definitions
            .get(name)
            .and_then(|definition| definition.source())
            .map(|(object, symbol)| (&objects[object], &objects[object].symbols[symbol]));
        // Strong definitions already have a module public under this spelling.
        if source.is_some_and(|(object, symbol)| object.symbol_name(symbol) == name) {
            continue;
        }
        let Ok(target) = bald_pe_resolve_target::resolve_name(name, &context, || None) else {
            continue;
        };
        if target.absolute {
            continue;
        }
        let Some((section, offset)) = place(target.rva) else {
            continue;
        };
        let function = source.map_or_else(
            || thunk_addresses.get_or_init(|| imports.thunks.values().copied().collect()).contains(&target.rva),
            |(_, symbol)| bald_coff_types::is_function_type(symbol.sym_type),
        );
        publics.push((name.to_vec(), section, offset, function));
    }
    publics.extend(symbols.definitions.entries().filter_map(|(name, definition)| {
        if definition.source().is_some() {
            return None;
        }
        let section = prepared.outsecs.get(definition.out.index())?;
        let number = *section_numbers.get(definition.out.index())?;
        if number == 0 || definition.rva < section.rva || definition.rva - section.rva > section.size {
            return None;
        }
        Some((
            name.to_vec(),
            number,
            (definition.rva - section.rva) as u32,
            section.chars & bald_coff_types::IMAGE_SCN_CNT_CODE != 0,
        ))
    }));
    publics.sort_unstable();
    publics.dedup_by(|a, b| a.0 == b.0);
    publics
}

/// lld-link's pdbMakeAbsolute() of `path` under `base`.
fn source_path(base: &str, path: &str) -> String {
    bald_pe_write_types::pdb_absolute_path(base, path)
}

type TlsMetadata = ([u64; 2], Vec<(u32, u16)>);

pub fn tls(
    file: &mut [u8],
    objects: &[CoffObject<'_>],
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    i386: bool,
    record: bool,
) -> Result<TlsMetadata> {
    let (name, size): (&[u8], u64) = if i386 { (b"__tls_used", 24) } else { (b"_tls_used", 40) };
    let Some(definition) = symbols.definitions.get(name) else {
        return Ok(([0, 0], Vec::new()));
    };
    let directory = tls_directory(objects, prepared, definition, size)?;
    let alignments =
        if prepared.gnu_ld { Vec::new() } else { set_tls_alignment(file, objects, prepared, definition, i386, record) };
    Ok((directory, alignments))
}

/// A TLS directory must fit initialized storage before its fields are patched
/// or its fixed-size data-directory entry is advertised to the loader.
fn tls_directory(
    objects: &[CoffObject<'_>],
    prepared: &Prepared<'_>,
    definition: &bald_pe_write_plan::Def,
    size: u64,
) -> Result<[u64; 2]> {
    let section = &prepared.outsecs[definition.out.index()];
    ensure!(
        section.has_raw
            && definition
                .rva
                .checked_sub(section.rva)
                .and_then(|offset| offset.checked_add(size))
                .is_some_and(|end| end <= section.raw_size()),
        "TLS directory extends past its initialized output section"
    );
    if let Some((object, symbol)) = definition.source() {
        let object = &objects[object];
        let symbol = &object.symbols[symbol];
        let section = &object.sections[symbol.section_number as usize - 1];
        ensure!(
            section.pointer_to_raw_data != 0
                && section.characteristics & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
                && u64::from(symbol.value) + size <= u64::from(section.size_of_raw_data),
            "TLS directory extends past its containing input section"
        );
    }
    Ok([definition.rva, size])
}

/// The TLS directory's Characteristics carry the largest input TLS alignment.
fn set_tls_alignment(
    file: &mut [u8],
    objects: &[CoffObject<'_>],
    prepared: &Prepared<'_>,
    directory: &bald_pe_write_plan::Def,
    i386: bool,
    record: bool,
) -> Vec<(u32, u16)> {
    let mut providers = Vec::new();
    let Some(_) = prepared.out_index.get(b".tls".as_slice()) else {
        return providers;
    };
    let alignments: Vec<_> = (prepared.placements.par_iter().zip(objects))
        .map(|(placements, object)| {
            placements
                .iter()
                .zip(&object.sections)
                .enumerate()
                .filter(|(index, (placement, _))| {
                    let name = object.section_name_at(*index);
                    !placement.dropped && !placement.folded && bald_coff_types::section_family::is_tls(name)
                })
                .map(|(_, (_, header))| bald_coff_types::align_of_characteristics(header.characteristics))
                .max()
                .unwrap_or(0)
                .min(8192)
        })
        .collect();
    if record {
        let nonzero = alignments.iter().enumerate().filter(|&(_, &alignment)| alignment != 0);
        providers.extend(nonzero.map(|(oi, &alignment)| (oi as u32, alignment as u16)));
    }
    let align = alignments.into_iter().max().unwrap_or(0).min(8192);
    let section = &prepared.outsecs[directory.out.index()];
    // `tls_directory` has already bounded the directory by the section's
    // initialized bytes; never patch beyond them into a neighbour.
    let Some(at) = (directory.rva + if i386 { 20 } else { 36 })
        .checked_sub(section.rva)
        .filter(|&offset| offset + 4 <= section.raw_size())
        .and_then(|offset| usize::try_from(section.file_off + offset).ok())
    else {
        return providers;
    };
    let Some(field) = file.get_mut(at..at + 4) else {
        return providers;
    };
    let bits = if align == 0 { 0 } else { (align.trailing_zeros() + 1) << 20 };
    let value = u32::from_le_bytes(field.try_into().unwrap());
    let value = (value & !bald_coff_types::IMAGE_SCN_ALIGN_MASK) | bits;
    field.copy_from_slice(&value.to_le_bytes());
    providers
}

pub fn write_delay_imports(
    file: &mut [u8],
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    addresses: &ImportAddresses,
    image_base: u64,
) -> Result<Vec<(u64, u16)>> {
    let Some(layout) = prepared.delay_layout else {
        return Ok(Vec::new());
    };
    // The helper is stdcall on x86: `___delayLoadHelper2@8`.
    let helper_name: &[u8] = if prepared.i386 { b"___delayLoadHelper2@8" } else { b"__delayLoadHelper2" };
    let helper = bald_pe_resolve_target::resolve_name(
        helper_name,
        &bald_pe_resolve_target::RelocTargetContext {
            objects: &[],
            absolutes: &symbols.absolutes,
            unresolved: &symbols.unresolved,
            definitions: &symbols.definitions,
            alternate_names: &prepared.alternate_by_source,
            coff_weak: &prepared.coff_weak_by_source,
            local_rvas: &[],
            placements: &[],
            import_slot_rvas: &addresses.slots,
            thunk_rvas: &addresses.thunks,
        },
        || None,
    )
    .with_context(|| format!("undefined delay import helper {}", String::from_utf8_lossy(helper_name)))?;
    let helper_rva = if helper.absolute { helper.rva.wrapping_sub(image_base) } else { helper.rva };
    let rva = |id: bald_pe_write_types::OutputSectionId, offset| prepared.outsecs[id.index()].rva + offset;
    let output = bald_pe_import::delay::write(
        &prepared.delay_plan,
        (rva(layout.data, 0), rva(layout.writable, layout.writable_off)),
        rva(layout.text, layout.text_off),
        rva(layout.xdata, layout.xdata_off),
        image_base,
        helper_rva,
    )?;
    for (id, offset, bytes) in [
        (layout.data, 0, &output.data),
        (layout.writable, layout.writable_off, &output.writable),
        (layout.text, layout.text_off, &output.text),
        (layout.pdata, layout.pdata_off, &output.pdata),
        (layout.xdata, layout.xdata_off, &output.xdata),
    ] {
        let range = bald_pe_write_plan::output_range(
            file.len(),
            prepared.outsecs[id.index()].file_off + offset,
            bytes.len(),
            "delayed imports",
        )?;
        file[range].copy_from_slice(bytes);
    }
    Ok(output.base_relocations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_exception_sort_preserves_equal_rva_order_and_payloads() {
        fn check<const N: usize>() {
            let mut records: Vec<[u8; N]> = (0..32768u32)
                .map(|i| {
                    let mut record = [0xa5; N];
                    record[..4].copy_from_slice(&(i.wrapping_mul(7919) % 8192).to_le_bytes());
                    record[4..8].copy_from_slice(&i.to_le_bytes());
                    record
                })
                .collect();
            let mut expected = records.clone();
            expected.sort_by_key(|record| u32::from_le_bytes(record[..4].try_into().unwrap()));
            rayon::ThreadPoolBuilder::new()
                .num_threads(4)
                .build()
                .unwrap()
                .install(|| sort_exception_records::<N>(records.as_flattened_mut()));
            assert_eq!(records, expected);
        }
        check::<8>();
        check::<12>();
    }
}
