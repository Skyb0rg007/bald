//! A deterministic MSF 7.0/PDB writer.
//!
//! Embedded CodeView types are merged into TPI/IPI and all retained module
//! symbols are remapped into those shared index spaces. The writer also emits
//! C13 lines/checksums, DBI modules, and the global `/names` table.

use bald_pdb_index::index;
use bald_pdb_model::{
    Contribution, Module, ModuleStream, OutputWriter, TypeSource, hash_string_v1, info_stream,
    injected, pad4, push16, push32, put16, put32,
};
use bald_pdb_msf::msf;
use bald_pdb_sections::sections;
use bald_pdb_symbols::{build_module_stream, symbols};
use bald_pdb_type_merge::types;
use bald_pdb_type_server::type_server;

use anyhow::{Context, Result, bail, ensure};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

#[cfg(test)]
use bald_pdb_msf_write::write::build_msf;
#[cfg(test)]
const BLOCK: usize = 4096;

/// Type merging depends on input types and names, not output section addresses.
/// Retain the borrowed inputs so a later writer cannot accidentally apply these
/// maps to different modules or different CodeView storage.
pub struct PreparedTypes<'a> {
    sources: Vec<TypeSource<'a>>,
    type_server_dir: Option<std::path::PathBuf>,
    merged: bald_codeview_types::Merged,
}

pub fn prepare_types<'a>(
    sources: &[TypeSource<'a>],
    type_server_dir: Option<&std::path::Path>,
) -> Result<PreparedTypes<'a>> {
    Ok(PreparedTypes {
        merged: types::merge_sources_timed(sources, type_server_dir, &mut |_| {})?,
        sources: sources.to_vec(),
        type_server_dir: type_server_dir.map(std::path::Path::to_owned),
    })
}

#[derive(Default, Clone, Copy)]
pub struct BuildOptions<'a> {
    pub incremental_inputs: Option<&'a rustc_hash::FxHashSet<String>>,
    pub page_size: Option<u32>,
    /// Final image directory, used after the recorded and object-relative PDB paths.
    pub type_server_dir: Option<&'a std::path::Path>,
    pub injected_sources: &'a [(String, Vec<u8>)],
    /// lld-link's `* Linker *` module, last, when given.
    pub linker: Option<bald_pdb_linker::Environment<'a>>,
}

/// What a PDB write reports beyond the file itself.
pub struct Written {
    /// Incremental-relink state per module.
    pub incremental: Vec<Vec<u8>>,
    /// Per module, the byte length of the global-reference list that ends its
    /// stream after the C13 lines.
    pub reference_bytes: Vec<usize>,
    /// For an incremental link, its use-count tables (`bald_pdb_uses`).
    pub uses: Option<[Vec<u8>; 2]>,
    /// lld-link's LNK4099 warnings: modules linked without their debug
    /// information, whose compiler PDB could not be used.
    pub warnings: Vec<String>,
}

/// Build a PDB in memory with default options.
fn build_pdb(guid: [u8; 16], machine: u16, modules: &mut [Module<'_>]) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    write_pdb_with_prepared_types_timed(
        guid,
        machine,
        modules,
        &[],
        &[],
        BuildOptions::default(),
        None,
        &mut |_| {},
        &mut |size, populate| {
            output.resize(size, 0);
            populate(&mut output)
        },
    )?;
    Ok(output)
}

/// Write with optional types prepared from exactly these immutable modules.
#[expect(clippy::too_many_arguments)]
pub fn write_pdb_with_prepared_types_timed(
    guid: [u8; 16],
    machine: u16,
    modules: &mut [Module<'_>],
    image: &[u8],
    contributions: &[Contribution],
    options: BuildOptions<'_>,
    prepared: Option<PreparedTypes<'_>>,
    phase: &mut dyn FnMut(&str),
    writer: &mut OutputWriter<'_>,
) -> Result<Written> {
    // Thirteen fixed/index/hash streams; 0xffff is the invalid stream-index sentinel.
    if modules.len() > usize::from(u16::MAX) - 13 {
        bail!("too many COFF modules for a PDB DBI stream");
    }

    let merged = if let Some(prepared) = prepared {
        ensure!(
            prepared.type_server_dir.as_deref() == options.type_server_dir
                && prepared.sources.len() == modules.len()
                && prepared
                    .sources
                    .iter()
                    .zip(modules.iter())
                    .all(|(source, module)| {
                        source.name == module.name
                            && source.types.len() == module.types.len()
                            && std::ptr::eq(source.types.as_ptr(), module.types.as_ptr())
                    }),
            "prepared PDB types do not match the module inputs"
        );
        prepared.merged
    } else {
        types::merge_timed(modules, options.type_server_dir, phase)?
    };
    // A module whose compiler PDB is missing, unreadable or of another
    // build keeps its public symbols and contributions, as in lld-link,
    // but none of its debug information, whose indices name that PDB.
    let mut warnings = Vec::new();
    for (index, why) in &merged.unusable {
        let module = &mut modules[*index];
        warnings.push(format!(
            "cannot use debug info for `{}` [LNK4099]: {why}",
            module.name
        ));
        module.drop_debug_info();
    }
    let modules = &*modules;
    let incremental = options.incremental_inputs.map_or_else(Vec::new, |inputs| {
        bald_pdb_incremental_state::state::record(modules, &merged, inputs)
    });
    phase("pe-pdb-types");
    let extra_names: Vec<String> = options
        .injected_sources
        .iter()
        .flat_map(|(name, _)| [name.clone(), injected::virtual_name(name)])
        .collect();
    let (names_stream, name_ids) = build_names_with_extra(modules, &extra_names)?;
    phase("pe-pdb-names");
    let built: Vec<Result<ModuleStream>> = modules
        .par_iter()
        .enumerate()
        .map(|(i, module)| {
            build_module_stream(module, &name_ids, &merged.maps[i], &merged.ids)
                .with_context(|| format!("{}: writing PDB module", module.name))
        })
        .collect();
    // The linker module has no types or lines of its own.
    let linker = options
        .linker
        .map(|environment| -> Result<Module<'_>> {
            Ok(Module {
                name: bald_pdb_linker::NAME.into(),
                dbi_name: Some((bald_pdb_linker::NAME.into(), String::new())),
                symbols: Vec::new(),
                types: &[],
                codeview_symbols: vec![bald_pdb_linker::symbols(machine, &environment, image)?],
                symbol_names: Vec::new(),
                inlinee_indices: Vec::new(),
                frame_data: Vec::new(),
                old_fpo: Vec::new(),
                c13: Vec::new(),
                c13_patches: Vec::new(),
                checksum_names: Vec::new(),
                sources: Vec::new(),
            })
        })
        .transpose()?;
    let linker_stream = linker.as_ref().map(|module| {
        build_module_stream(
            module,
            &name_ids,
            &bald_codeview_types::Map::embedded(Vec::new()),
            &merged.ids,
        )
    });
    let mut module_streams = Vec::with_capacity(built.len() + 1);
    let mut sym_sizes = Vec::with_capacity(built.len() + 1);
    let mut c13_sizes = Vec::with_capacity(built.len() + 1);
    let mut module_globals = Vec::with_capacity(built.len() + 1);
    for stream in built.into_iter().chain(linker_stream) {
        let stream = stream?;
        module_streams.push(stream.bytes);
        sym_sizes.push(stream.symbols_size);
        c13_sizes.push(stream.c13_size);
        module_globals.push(stream.globals);
    }
    phase("pe-pdb-modules");

    // Fixed streams retain the conventional indices. Module streams begin at
    // seven, which keeps the named-stream map in stream 1 stable.
    let hash_index =
        u16::try_from(7 + module_streams.len()).context("too many PDB module streams")?;
    let id_hash_index = hash_index
        .checked_add(1)
        .context("too many PDB module streams")?;
    let indexes = index::build(modules, &module_streams, &sym_sizes, &module_globals, phase)?;
    drop(module_globals);
    let mut reference_bytes = Vec::with_capacity(module_streams.len());
    for (stream, refs) in module_streams.iter_mut().zip(&indexes.module_refs) {
        // Replace the empty list the module stream was built with.
        ensure!(
            stream.len() >= 4 && stream[stream.len() - 4..] == [0; 4],
            "PDB module stream lacks its global-reference list"
        );
        stream.truncate(stream.len() - 4);
        let size = refs
            .len()
            .checked_mul(4)
            .context("PDB global references overflow")?;
        push32(
            stream,
            u32::try_from(size).context("PDB global references overflow")?,
        );
        for &offset in refs {
            push32(stream, offset);
        }
        reference_bytes.push(size + 4);
    }
    phase("pe-pdb-indexes");
    let section_headers = sections::headers(image)?;
    let all_modules: Vec<&Module<'_>> = modules.iter().chain(&linker).collect();
    let section_contributions =
        sections::contributions(contributions, &section_headers, all_modules.len())?;
    let section_map = sections::map(&section_headers)?;
    let (type_stream, type_hashes) = bald_codeview_types::stream(merged.types, hash_index)?;
    let (id_stream, id_hashes) = bald_codeview_types::stream(merged.ids, id_hash_index)?;
    let mut streams = vec![
        Vec::new(),
        Vec::new(), // named streams are assigned after all payloads exist.
        type_stream,
        Vec::new(), // DBI is filled once module stream indices are known.
        id_stream,
        Vec::new(), // /LinkInfo
        names_stream,
    ];
    streams.extend(module_streams);
    streams.push(type_hashes);
    streams.push(id_hashes);
    let global_index = u16::try_from(streams.len())?;
    streams.push(indexes.globals);
    streams.push(indexes.publics);
    streams.push(indexes.records);
    streams.push(section_headers);
    // x86 frame data, as lld-link's New FPO stream: by RVA, each frame
    // program a /names ID.
    let mut frames = Vec::new();
    for (frame, program) in modules.iter().flat_map(|module| &module.frame_data) {
        let id = name_ids
            .get(program.as_str())
            .context("FPO program not in /names")?;
        let mut frame = *frame;
        frame[20..24].copy_from_slice(&id.to_le_bytes());
        frames.push(frame);
    }
    frames.sort_by_key(|frame| u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]));
    let new_fpo = (!frames.is_empty())
        .then(|| u16::try_from(streams.len()))
        .transpose()?;
    if new_fpo.is_some() {
        streams.push(frames.concat());
    }
    // And `.debug$F` FPO records, in input order.
    let old_fpo: Vec<u8> = modules
        .iter()
        .flat_map(|module| module.old_fpo.iter().copied())
        .collect();
    let old_fpo_index = (!old_fpo.is_empty())
        .then(|| u16::try_from(streams.len()))
        .transpose()?;
    if old_fpo_index.is_some() {
        streams.push(old_fpo);
    }
    streams[3] = dbi_stream(
        machine,
        &all_modules,
        &sym_sizes,
        &c13_sizes,
        &DbiExtra {
            global_index,
            section_contributions,
            section_map,
            contributions,
            linker_pdb: options.linker.map(|environment| environment.pdb),
            new_fpo,
            old_fpo: old_fpo_index,
        },
    )?;
    // What re-placing patches retire by: use counts, for every incremental
    // link, even one that records no module's type map (precompiled types,
    // or no object recorded in detail): patches can still re-place them.
    let uses = options.incremental_inputs.is_some().then(|| {
        let end = u32::from_le_bytes([
            streams[2][12],
            streams[2][13],
            streams[2][14],
            streams[2][15],
        ]);
        let types = bald_pdb_uses::uses::count_types(&merged.maps, (end - 0x1000) as usize);
        bald_pdb_uses::uses::encode(guid, &types, &indexes.module_refs)
    });
    phase("pe-pdb-uses");
    let named = injected::add(options.injected_sources, &name_ids, &mut streams)?;
    streams[1] = info_stream(guid, &named)?;
    phase("pe-pdb-streams");
    bald_pdb_msf_write::write::write_msf(
        &streams,
        options.page_size.map(|size| size as usize),
        writer,
    )?;
    phase("pe-pdb-msf");
    drop(streams);
    phase("pe-pdb-free-streams");
    drop(merged.maps);
    drop(name_ids);
    phase("pe-pdb-free-maps");
    Ok(Written {
        incremental,
        reference_bytes,
        uses,
        warnings,
    })
}

struct DbiExtra<'a> {
    global_index: u16,
    section_contributions: Vec<u8>,
    section_map: Vec<u8>,
    contributions: &'a [Contribution],
    /// The PDB path the last module, `* Linker *`, names in the EC table.
    linker_pdb: Option<&'a str>,
    /// The New FPO and FPO streams, for an image with x86 frame data.
    new_fpo: Option<u16>,
    old_fpo: Option<u16>,
}

fn dbi_stream(
    machine: u16,
    modules: &[&Module<'_>],
    sym_sizes: &[u32],
    c13_sizes: &[u32],
    extra: &DbiExtra<'_>,
) -> Result<Vec<u8>> {
    let mut first_contribution = vec![None; modules.len()];
    for c in extra.contributions {
        first_contribution[c.module as usize].get_or_insert(c);
    }
    let mut modi = Vec::new();
    for (i, module) in modules.iter().enumerate() {
        let start = modi.len();
        modi.resize(start + 64, 0);
        if let Some(c) = first_contribution[i] {
            modi[start + 4..start + 32].copy_from_slice(&sections::contribution(c));
        }
        let stream = u16::try_from(
            i.checked_add(7)
                .context("PDB module stream index overflows usize")?,
        )
        .context("PDB module stream index exceeds u16")?;
        put16(&mut modi, start + 34, stream); // module stream
        put32(&mut modi, start + 36, sym_sizes[i]);
        put32(&mut modi, start + 44, c13_sizes[i]);
        put16(
            &mut modi,
            start + 48,
            u16::try_from(module.sources.len())
                .context("too many source files in one PDB module")?,
        );
        if extra.linker_pdb.is_some() && i + 1 == modules.len() {
            // lld-link's: no first contribution, and the PDB's EC name.
            modi[start + 4..start + 32].copy_from_slice(&[
                0xff, 0xff, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0,
            ]);
            put32(&mut modi, start + 60, 1);
        }
        let (module_name, obj_name) = module
            .dbi_name
            .as_ref()
            .map_or((&module.name, &module.name), |(module, obj)| (module, obj));
        modi.extend_from_slice(module_name.as_bytes());
        modi.push(0);
        modi.extend_from_slice(obj_name.as_bytes());
        modi.push(0);
        pad4(&mut modi);
    }

    let file_info = build_file_info(modules)?;
    let mut out = vec![0u8; 64];
    put32(&mut out, 0, u32::MAX); // version signature
    put32(&mut out, 4, 19_990_903); // V70 DBI
    put32(&mut out, 8, 1); // age
    put16(&mut out, 12, extra.global_index); // globals stream
    put16(&mut out, 16, extra.global_index + 1); // publics stream
    put16(&mut out, 20, extra.global_index + 2); // symbol-record stream
    put32(
        &mut out,
        24,
        u32::try_from(modi.len()).context("PDB module table is too large")?,
    );
    put32(
        &mut out,
        36,
        u32::try_from(file_info.len()).context("PDB file table is too large")?,
    );
    put32(
        &mut out,
        28,
        u32::try_from(extra.section_contributions.len())?,
    );
    put32(&mut out, 32, u32::try_from(extra.section_map.len())?);
    put32(&mut out, 48, 22); // eleven optional-debug stream indices
    // The EC name table (module NIs address it): the PDB path for the
    // linker module, else empty.
    let ec_names = extra.linker_pdb.map_or_else(
        || {
            vec![
                0xfe, 0xef, 0xfe, 0xef, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0,
            ]
        },
        bald_pdb_linker::ec_names,
    );
    put32(
        &mut out,
        52,
        u32::try_from(ec_names.len()).context("PDB EC name table is too large")?,
    );
    put16(&mut out, 58, machine);
    out.extend_from_slice(&modi);
    out.extend_from_slice(&extra.section_contributions);
    out.extend_from_slice(&extra.section_map);
    out.extend_from_slice(&file_info);
    out.extend_from_slice(&ec_names);
    for i in 0..11 {
        push16(
            &mut out,
            match i {
                5 if !extra.section_map.is_empty() => extra.global_index + 3,
                0 => extra.old_fpo.unwrap_or(u16::MAX),
                9 => extra.new_fpo.unwrap_or(u16::MAX),
                _ => u16::MAX,
            },
        );
    }
    Ok(out)
}

fn build_file_info(modules: &[&Module<'_>]) -> Result<Vec<u8>> {
    let total = modules.iter().try_fold(0usize, |total, module| {
        total
            .checked_add(module.sources.len())
            .context("PDB source-file count overflows usize")
    })?;
    let mut out = Vec::new();
    push16(
        &mut out,
        u16::try_from(modules.len()).context("PDB module count exceeds u16")?,
    );
    // NumSourceFiles is a legacy, saturated count of unique names. Readers
    // derive the actual offset-array length from the per-module file counts.
    push16(&mut out, 0);
    for index in 0..modules.len() {
        push16(
            &mut out,
            u16::try_from(index).context("PDB module index exceeds u16")?,
        );
    }
    for module in modules {
        push16(
            &mut out,
            u16::try_from(module.sources.len())
                .context("PDB module source-file count exceeds u16")?,
        );
    }
    let offsets_at = out.len();
    let offsets_size = total
        .checked_mul(4)
        .context("PDB source-file offset table overflows usize")?;
    let offsets_end = offsets_at
        .checked_add(offsets_size)
        .context("PDB source-file offset table overflows usize")?;
    out.resize(offsets_end, 0);
    let mut name_bytes = Vec::new();
    let mut names = FxHashMap::default();
    let mut index = 0usize;
    for module in modules {
        for source in &module.sources {
            let offset = match names.get(source.as_str()) {
                Some(&offset) => offset,
                None => {
                    let offset =
                        u32::try_from(name_bytes.len()).context("PDB source names exceed 4 GiB")?;
                    names.insert(source.as_str(), offset);
                    name_bytes.extend_from_slice(source.as_bytes());
                    name_bytes.push(0);
                    offset
                }
            };
            put32(&mut out, offsets_at + index * 4, offset);
            index += 1;
        }
    }
    put16(&mut out, 2, names.len().min(u16::MAX as usize) as u16);
    out.extend_from_slice(&name_bytes);
    pad4(&mut out);
    Ok(out)
}

fn build_names_with_extra<'a>(
    modules: &'a [Module<'_>],
    extra: &'a [String],
) -> Result<(Vec<u8>, FxHashMap<&'a str, u32>)> {
    let mut ids: FxHashMap<&str, u32> = FxHashMap::default();
    let mut buffer = vec![0u8];
    for source in modules
        .iter()
        .flat_map(|module| {
            module
                .sources
                .iter()
                .chain(module.symbol_names.iter().map(|(_, _, name)| name))
                .chain(module.frame_data.iter().map(|(_, program)| program))
        })
        .chain(extra)
    {
        if ids.contains_key(source.as_str()) {
            continue;
        }
        let id = u32::try_from(buffer.len()).context("PDB name table exceeds 4 GiB")?;
        ids.insert(source, id);
        buffer.extend_from_slice(source.as_bytes());
        buffer.push(0);
    }
    let requested_capacity = ids
        .len()
        .checked_mul(2)
        .context("PDB name-bucket count overflows usize")?
        .max(1);
    let capacity = requested_capacity
        .checked_next_power_of_two()
        .context("PDB name-bucket capacity overflows usize")?;
    let mut buckets = vec![0u32; capacity];
    for (&name, &id) in &ids {
        let mut i = usize::try_from(hash_string_v1(name.as_bytes()))
            .context("PDB name hash exceeds usize")?
            & (capacity - 1);
        while buckets[i] != 0 {
            i = (i + 1) & (capacity - 1);
        }
        buckets[i] = id;
    }
    let mut out = Vec::new();
    push32(&mut out, 0xeffe_effe);
    push32(&mut out, 1);
    push32(
        &mut out,
        u32::try_from(buffer.len()).context("PDB name buffer exceeds 4 GiB")?,
    );
    out.extend_from_slice(&buffer);
    push32(
        &mut out,
        u32::try_from(capacity).context("PDB name-bucket count exceeds u32")?,
    );
    for bucket in buckets {
        push32(&mut out, bucket);
    }
    push32(
        &mut out,
        u32::try_from(
            ids.len()
                .checked_add(1)
                .context("PDB name count overflows usize")?,
        )
        .context("PDB name count exceeds u32")?,
    ); // include the empty string
    Ok((out, ids))
}

/// Candidate compiler PDB paths in the exact order used by type merging.
pub fn type_server_search_paths(
    types: &[u8],
    module: &str,
    output_dir: Option<&std::path::Path>,
) -> anyhow::Result<Vec<std::path::PathBuf>> {
    Ok(type_server::Dependency::parse(types)?
        .map_or_else(Vec::new, |d| d.search_paths(module, output_dir)))
}

/// Parser entry point used by the coverage-guided fuzz workspace.
#[doc(hidden)]
pub fn fuzz_decoders(data: &[u8]) {
    bald_codeview_types::fuzz_decoders(data);
    let _ = type_server::Dependency::parse(data);

    let module = Module {
        name: "fuzz.obj".to_owned(),
        dbi_name: None,
        symbols: Vec::new(),
        types: &[],
        codeview_symbols: vec![data.to_vec()],
        symbol_names: Vec::new(),
        inlinee_indices: Vec::new(),
        frame_data: Vec::new(),
        old_fpo: Vec::new(),
        c13: Vec::new(),
        c13_patches: Vec::new(),
        checksum_names: Vec::new(),
        sources: Vec::new(),
    };
    let _ = symbols::append(
        &mut Vec::new(),
        &mut Vec::new(),
        &module,
        &FxHashMap::default(),
        &bald_codeview_types::Map::default(),
        &bald_codeview_types::Records::default(),
    );

    fn exercise_msf(bytes: &[u8]) {
        let Ok(reader) = msf::Reader::new(bytes) else {
            return;
        };
        let _ = reader.info_guid_offset();
        let _ = reader.unaliased();
        for stream in 0..16 {
            let _ = reader.stream(stream);
            let _ = reader.ranges_from_end(stream, 0, bytes.len().min(32));
        }
    }
    exercise_msf(data);

    static MINIMAL: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let mut mutated = MINIMAL
        .get_or_init(|| build_pdb([0x5a; 16], 0x8664, &mut []).expect("empty PDB"))
        .clone();
    for mutation in data.as_chunks::<3>().0 {
        let offset = usize::from(u16::from_le_bytes([mutation[0], mutation[1]])) % mutated.len();
        mutated[offset] ^= mutation[2];
    }
    exercise_msf(&mutated);
}

/// Checked, nonaliasing mapping used only for fixed-size PDB patches.
pub struct PatchReader<'a>(msf::Reader<'a>);
impl<'a> PatchReader<'a> {
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        let reader = msf::Reader::new(bytes).ok()?;
        reader.unaliased()?;
        Some(Self(reader))
    }
    pub fn guid_offset(&self) -> Option<usize> {
        self.0.info_guid_offset()
    }
    pub fn ranges_from_end(
        &self,
        stream: usize,
        from_end: usize,
        len: usize,
    ) -> Option<Vec<(usize, usize)>> {
        self.0.ranges_from_end(stream, from_end, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_pdb_model::PublicSymbol;

    #[test]
    fn prepared_types_preserve_pdb_bytes_and_reject_different_inputs() {
        // Two modules share a pointer type, exercising the per-module index maps.
        let types = [4, 0, 0, 0, 10, 0, 2, 16, 0x74, 0, 0, 0, 12, 0, 1, 0];
        let mut modules: Vec<_> = ["first.obj", "second.obj"]
            .into_iter()
            .map(|name| Module {
                name: name.to_owned(),
                dbi_name: None,
                symbols: vec![],
                types: &types,
                codeview_symbols: vec![vec![10, 0, 8, 17, 0, 16, 0, 0, b'T', 0, 0, 0]],
                symbol_names: vec![],
                inlinee_indices: vec![],
                frame_data: Vec::new(),
                old_fpo: Vec::new(),
                c13: vec![],
                c13_patches: Vec::new(),
                checksum_names: vec![],
                sources: vec![],
            })
            .collect();
        let sources = [
            TypeSource {
                name: "first.obj",
                types: &types,
            },
            TypeSource {
                name: "second.obj",
                types: &types,
            },
        ];
        let write = |modules: &mut [Module<'_>], options: BuildOptions<'_>| {
            let mut bytes = Vec::new();
            write_pdb_with_prepared_types_timed(
                [0x5a; 16],
                0x8664,
                modules,
                &[],
                &[],
                options,
                Some(prepare_types(&sources, None)?),
                &mut |_| {},
                &mut |size, populate| {
                    bytes.resize(size, 0);
                    populate(&mut bytes)
                },
            )?;
            Ok::<_, anyhow::Error>(bytes)
        };
        assert_eq!(
            write(&mut modules, BuildOptions::default()).unwrap(),
            build_pdb([0x5a; 16], 0x8664, &mut modules).unwrap(),
        );
        assert!(write(&mut modules[..1], BuildOptions::default()).is_err());
        modules.swap(0, 1);
        assert!(write(&mut modules, BuildOptions::default()).is_err());
        modules.swap(0, 1);
        let other_storage = types.to_vec();
        modules[0].types = &other_storage;
        assert!(write(&mut modules, BuildOptions::default()).is_err());
        modules[0].types = &types;
        assert!(
            write(
                &mut modules,
                BuildOptions {
                    type_server_dir: Some(std::path::Path::new("different")),
                    ..BuildOptions::default()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn source_file_table_supports_more_than_u16_total_references() {
        let modules: Vec<_> = (0..2)
            .map(|i| Module {
                name: format!("{i}.obj"),
                dbi_name: None,
                symbols: vec![],
                types: &[],
                codeview_symbols: vec![],
                symbol_names: vec![],
                inlinee_indices: vec![],
                frame_data: Vec::new(),
                old_fpo: Vec::new(),
                c13: vec![],
                c13_patches: Vec::new(),
                checksum_names: vec![],
                sources: (0..40_000).map(|n| format!("{n}.h")).collect(),
            })
            .collect();
        let table = build_file_info(&modules.iter().collect::<Vec<_>>()).unwrap();
        let read16 = |at| u16::from_le_bytes(table[at..at + 2].try_into().unwrap());
        assert_eq!(read16(0), 2);
        assert_eq!(read16(2), 40_000);
        assert_eq!((read16(4), read16(6)), (0, 1));
        assert_eq!((read16(8), read16(10)), (40_000, 40_000));
        let names_at = 12 + 80_000 * 4;
        for i in 0..40_000 {
            let at = 12 + i * 4;
            let offset = u32::from_le_bytes(table[at..at + 4].try_into().unwrap()) as usize;
            assert_eq!(&table[at..at + 4], &table[at + 160_000..at + 160_004]);
            assert!(table[names_at + offset..].starts_with(format!("{i}.h\0").as_bytes()));
        }
    }

    #[test]
    fn large_msf_preserves_streams_and_free_page_maps() {
        // Cross both the first reserved FPM interval (16 MiB) and the
        // capacity of one FPM page (128 MiB). Every payload page is distinct.
        let mut stream = vec![0xa5; 129 * 1024 * 1024 + 17];
        for (i, page) in stream.chunks_mut(BLOCK).enumerate() {
            page[..4].copy_from_slice(&(i as u32).to_le_bytes());
        }
        let pdb = build_msf(&[stream.clone()]).unwrap();
        let read = |at| u32::from_le_bytes(pdb[at..at + 4].try_into().unwrap()) as usize;
        let count = read(40);
        let directory_size = read(44);
        let mut directory = Vec::new();
        for i in 0..directory_size.div_ceil(BLOCK) {
            let block = read(read(52) * BLOCK + i * 4);
            assert!(!matches!(block % BLOCK, 1 | 2));
            directory.extend_from_slice(&pdb[block * BLOCK..(block + 1) * BLOCK]);
        }
        let dir = |at| u32::from_le_bytes(directory[at..at + 4].try_into().unwrap()) as usize;
        assert_eq!(dir(0), 1);
        assert_eq!(dir(4), stream.len());
        for (i, expected) in stream.chunks(BLOCK).enumerate() {
            let block = dir(8 + 4 * i);
            assert!(!matches!(block % BLOCK, 1 | 2));
            assert_eq!(
                &pdb[block * BLOCK..block * BLOCK + expected.len()],
                expected
            );
        }
        // Read each FPM as a discontiguous bit stream, like an MSF reader.
        for slot in [1, 2] {
            for bit in 0..count.next_multiple_of(BLOCK * 8) {
                let page = slot + (bit / (BLOCK * 8)) * BLOCK;
                let value = pdb[page * BLOCK + (bit % (BLOCK * 8)) / 8] & (1 << (bit % 8));
                assert_eq!(value == 0, bit < count, "allocation bit {bit}");
            }
        }
    }

    #[test]
    fn empty_pdb_is_a_block_aligned_msf_file() {
        let pdb = build_pdb([0x5a; 16], 0x8664, &mut []).expect("empty PDB");
        assert!(pdb.starts_with(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"));
        assert!(pdb.len().is_multiple_of(BLOCK));
        assert_eq!(
            u32::from_le_bytes(pdb[32..36].try_into().unwrap()),
            u32::try_from(BLOCK).unwrap()
        );
    }

    #[test]
    fn truncates_public_names_past_the_record_limit() {
        let name = vec![b'x'; usize::from(u16::MAX)];
        let module = Module {
            name: "object.o".to_string(),
            dbi_name: None,
            symbols: vec![PublicSymbol {
                name: &name,
                section: 1,
                offset: 0,
                function: true,
            }],
            types: &[],
            codeview_symbols: Vec::new(),
            symbol_names: Vec::new(),
            inlinee_indices: Vec::new(),
            frame_data: Vec::new(),
            old_fpo: Vec::new(),
            c13: Vec::new(),
            c13_patches: Vec::new(),
            checksum_names: Vec::new(),
            sources: Vec::new(),
        };
        // lld-link's S_PUB32 holds the name's first 65265 bytes: a record of
        // 0xFF00 bytes, its length field 0xFEFE.
        let pdb = build_pdb([0; 16], 0x8664, &mut [module]).unwrap();
        let record = [0xfe, 0xfe, 0x0e, 0x11, 2, 0, 0, 0, 0, 0, 0, 0, 1, 0];
        let at = pdb.windows(14).position(|w| w == record).unwrap();
        assert!(pdb[at + 14..at + 14 + 65265].iter().all(|&b| b == b'x'));
        assert_eq!(pdb[at + 14 + 65265], 0);
    }

    #[test]
    fn rejects_checksum_patches_outside_the_module_stream() {
        let module = Module {
            name: "object.o".to_string(),
            dbi_name: None,
            symbols: Vec::new(),
            types: &[],
            codeview_symbols: Vec::new(),
            symbol_names: Vec::new(),
            inlinee_indices: Vec::new(),
            frame_data: Vec::new(),
            old_fpo: Vec::new(),
            c13: vec![0; 3],
            c13_patches: Vec::new(),
            checksum_names: vec![(1, "source.c".to_string())],
            sources: vec!["source.c".to_string()],
        };
        let error = build_pdb([0; 16], 0x8664, &mut [module]).unwrap_err();
        assert!(
            format!("{error:#}").contains("bad checksum-name patch"),
            "{error}"
        );
    }

    #[test]
    fn rejects_overflowing_checksum_patch_offsets() {
        let module = Module {
            name: "object.o".to_string(),
            dbi_name: None,
            symbols: Vec::new(),
            types: &[],
            codeview_symbols: Vec::new(),
            symbol_names: Vec::new(),
            inlinee_indices: Vec::new(),
            frame_data: Vec::new(),
            old_fpo: Vec::new(),
            c13: vec![0; 4],
            c13_patches: Vec::new(),
            checksum_names: vec![(usize::MAX, "source.c".to_string())],
            sources: vec!["source.c".to_string()],
        };
        let error = build_pdb([0; 16], 0x8664, &mut [module]).unwrap_err();
        assert!(
            format!("{error:#}").contains("bad checksum-name patch"),
            "{error}"
        );
    }
}
