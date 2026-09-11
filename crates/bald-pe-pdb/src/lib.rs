//! A deterministic MSF 7.0/PDB writer.
//!
//! Embedded CodeView types are merged into TPI/IPI and all retained module
//! symbols are remapped into those shared index spaces. The writer also emits
//! C13 lines/checksums, DBI modules, and the global `/names` table.

pub mod incremental;
mod index;
mod injected;
mod msf;
mod sections;
mod symbols;
mod type_server;
mod types;

use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

#[cfg(test)]
use msf::build_msf;
#[cfg(test)]
const BLOCK: usize = 4096;

#[derive(Clone)]
pub struct PublicSymbol<'a> {
    pub name: &'a [u8],
    pub section: u16,
    pub offset: u32,
    pub function: bool,
}

#[derive(Clone, Copy)]
pub struct Contribution {
    /// Zero-based DBI module index (unlike the one-based S_PROCREF module).
    pub module: u16,
    pub section: u16,
    pub offset: u32,
    pub size: u32,
    pub characteristics: u32,
}

pub struct Module<'a> {
    pub name: String,
    pub symbols: Vec<PublicSymbol<'a>>,
    /// Complete embedded `.debug$T` section, including the C13 signature.
    pub types: &'a [u8],
    /// Relocated DEBUG_S_SYMBOLS payloads, in input section order.
    pub codeview_symbols: Vec<Vec<u8>>,
    /// `(subsection, byte offset, string)` references into the shared /names.
    pub symbol_names: Vec<(usize, usize, String)>,
    /// Byte offsets in C13 at which an inlinee item ID must be remapped.
    pub inlinee_indices: Vec<usize>,
    /// Relocated C13 lines, checksums, and inlinee lines, including their
    /// eight-byte subsection headers and four-byte padding.
    pub c13: Vec<u8>,
    /// Direct input ranges retained by the collector, before any type/name remapping.
    pub c13_patches: Vec<C13Patch>,
    /// `(offset in c13, source path)` patches. Object-file checksum records
    /// name their local string table; PDB records name the global `/names`
    /// table, so the four-byte ID at each offset is rewritten by the writer.
    pub checksum_names: Vec<(usize, String)>,
    pub sources: Vec<String>,
}

#[derive(Clone)]
pub struct C13Patch {
    pub section: usize,
    pub input: usize,
    pub c13: usize,
    pub len: usize,
}

/// Immutable type input, in the same order as the eventual PDB modules.
#[derive(Clone, Copy)]
pub struct TypeSource<'a> {
    pub name: &'a str,
    pub types: &'a [u8],
}

/// Type merging depends on input types and names, not output section addresses.
/// Retain the borrowed inputs so a later writer cannot accidentally apply these
/// maps to different modules or different CodeView storage.
pub struct PreparedTypes<'a> {
    sources: Vec<TypeSource<'a>>,
    type_server_dir: Option<std::path::PathBuf>,
    merged: types::Merged,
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

struct ModuleStream {
    bytes: Vec<u8>,
    symbols_size: u32,
    c13_size: u32,
}

/// Allocate an exactly sized, zero-initialized output, run its population
/// callback synchronously, and release/commit any mapping before returning.
pub type OutputWriter<'a> =
    dyn FnMut(usize, &mut dyn FnMut(&mut [u8]) -> Result<()>) -> Result<()> + 'a;

/// Compatibility entry point for callers that only need an identity PDB.
pub fn minimal_pdb(guid: [u8; 16], machine: u16) -> Vec<u8> {
    build_pdb(guid, machine, &[]).expect("an empty PDB is always representable")
}

pub fn build_pdb(guid: [u8; 16], machine: u16, modules: &[Module<'_>]) -> Result<Vec<u8>> {
    build_pdb_with_image(guid, machine, modules, &[], &[])
}

pub fn build_pdb_with_image(
    guid: [u8; 16],
    machine: u16,
    modules: &[Module<'_>],
    image: &[u8],
    contributions: &[Contribution],
) -> Result<Vec<u8>> {
    build_pdb_with_options(
        guid,
        machine,
        modules,
        image,
        contributions,
        BuildOptions::default(),
    )
}

#[derive(Default, Clone, Copy)]
pub struct BuildOptions<'a> {
    pub incremental_inputs: Option<&'a rustc_hash::FxHashSet<String>>,
    pub page_size: Option<u32>,
    /// Final image directory, used after the recorded and object-relative PDB paths.
    pub type_server_dir: Option<&'a std::path::Path>,
    pub injected_sources: &'a [(String, Vec<u8>)],
}

pub fn build_pdb_with_options(
    guid: [u8; 16],
    machine: u16,
    modules: &[Module<'_>],
    image: &[u8],
    contributions: &[Contribution],
    options: BuildOptions<'_>,
) -> Result<Vec<u8>> {
    build_pdb_with_options_timed(
        guid,
        machine,
        modules,
        image,
        contributions,
        options,
        &mut |_| {},
    )
}

pub fn build_pdb_with_options_timed(
    guid: [u8; 16],
    machine: u16,
    modules: &[Module<'_>],
    image: &[u8],
    contributions: &[Contribution],
    options: BuildOptions<'_>,
    phase: &mut dyn FnMut(&str),
) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    write_pdb_with_options_timed(
        guid,
        machine,
        modules,
        image,
        contributions,
        options,
        phase,
        &mut |size, populate| {
            output.resize(size, 0);
            populate(&mut output)
        },
    )?;
    Ok(output)
}

// Timing and mapped-output callbacks extend the shared PDB input API.
#[expect(clippy::too_many_arguments)]
pub fn write_pdb_with_options_timed(
    guid: [u8; 16],
    machine: u16,
    modules: &[Module<'_>],
    image: &[u8],
    contributions: &[Contribution],
    options: BuildOptions<'_>,
    phase: &mut dyn FnMut(&str),
    writer: &mut OutputWriter<'_>,
) -> Result<()> {
    write_pdb_with_prepared_types_timed(
        guid,
        machine,
        modules,
        image,
        contributions,
        options,
        None,
        phase,
        writer,
    )
    .map(|_| ())
}

/// Write with optional types prepared from exactly these immutable modules.
#[expect(clippy::too_many_arguments)]
pub fn write_pdb_with_prepared_types_timed(
    guid: [u8; 16],
    machine: u16,
    modules: &[Module<'_>],
    image: &[u8],
    contributions: &[Contribution],
    options: BuildOptions<'_>,
    prepared: Option<PreparedTypes<'_>>,
    phase: &mut dyn FnMut(&str),
    writer: &mut OutputWriter<'_>,
) -> Result<Vec<Vec<u8>>> {
    // Thirteen fixed/index/hash streams; 0xffff is the invalid stream-index sentinel.
    if modules.len() > usize::from(u16::MAX) - 13 {
        bail!("too many COFF modules for a PDB DBI stream");
    }

    let merged = if let Some(prepared) = prepared {
        anyhow::ensure!(
            prepared.type_server_dir.as_deref() == options.type_server_dir
                && prepared.sources.len() == modules.len()
                && prepared
                    .sources
                    .iter()
                    .zip(modules)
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
    let incremental = options.incremental_inputs.map_or_else(Vec::new, |inputs| {
        incremental::record(modules, &merged, inputs)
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
    let mut module_streams = Vec::with_capacity(built.len());
    let mut sym_sizes = Vec::with_capacity(built.len());
    let mut c13_sizes = Vec::with_capacity(built.len());
    for stream in built {
        let stream = stream?;
        module_streams.push(stream.bytes);
        sym_sizes.push(stream.symbols_size);
        c13_sizes.push(stream.c13_size);
    }
    phase("pe-pdb-modules");

    // Fixed streams retain the conventional indices. Module streams begin at
    // seven, which keeps the named-stream map in stream 1 stable.
    let hash_index = u16::try_from(7 + modules.len()).context("too many PDB module streams")?;
    let id_hash_index = hash_index
        .checked_add(1)
        .context("too many PDB module streams")?;
    let indexes = index::build(modules, &module_streams, &sym_sizes, phase)?;
    phase("pe-pdb-indexes");
    let section_headers = sections::headers(image)?;
    let section_contributions =
        sections::contributions(contributions, &section_headers, modules.len())?;
    let section_map = sections::map(&section_headers)?;
    let (type_stream, type_hashes) = types::stream(merged.types, hash_index)?;
    let (id_stream, id_hashes) = types::stream(merged.ids, id_hash_index)?;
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
    streams[3] = dbi_stream(
        machine,
        modules,
        &sym_sizes,
        &c13_sizes,
        &DbiExtra {
            global_index,
            section_contributions,
            section_map,
            contributions,
        },
    )?;
    let named = injected::add(options.injected_sources, &name_ids, &mut streams)?;
    streams[1] = info_stream(guid, &named)?;
    phase("pe-pdb-streams");
    msf::write_msf(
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
    Ok(incremental)
}

fn build_module_stream(
    module: &Module<'_>,
    name_ids: &FxHashMap<&str, u32>,
    type_map: &types::Map,
    ids: &types::Records,
) -> Result<ModuleStream> {
    let mut bytes = build_module_symbols(module)?;
    let capacity = module
        .codeview_symbols
        .iter()
        .try_fold(module.c13.len(), |size, chunk| {
            size.checked_add(chunk.len())
                .context("PDB module size overflow")
        })?
        .checked_add(4)
        .context("PDB module size overflow")?;
    bytes.reserve(capacity);
    symbols::append(&mut bytes, module, name_ids, type_map, ids)?;
    let symbols_size = u32::try_from(bytes.len()).context("PDB module symbols are too large")?;
    let c13_size = u32::try_from(module.c13.len()).context("PDB module lines are too large")?;
    let extra = module
        .c13
        .len()
        .checked_add(4)
        .context("PDB module stream size overflows usize")?;
    bytes.reserve(extra);
    let c13_start = bytes.len();
    bytes.extend_from_slice(&module.c13);
    for &offset in &module.inlinee_indices {
        let value = types::u32_at(&module.c13, offset)?;
        put32(
            &mut bytes,
            c13_start + offset,
            type_map.remap(value, types::Space::Id)?,
        );
    }
    for (at, name) in &module.checksum_names {
        let id = *name_ids
            .get(name.as_str())
            .with_context(|| format!("source file `{name}` is absent from the PDB name table"))?;
        let start = c13_start
            .checked_add(*at)
            .with_context(|| format!("bad checksum-name patch in module `{}`", module.name))?;
        let end = start
            .checked_add(4)
            .with_context(|| format!("bad checksum-name patch in module `{}`", module.name))?;
        let dst = bytes
            .get_mut(start..end)
            .with_context(|| format!("bad checksum-name patch in module `{}`", module.name))?;
        dst.copy_from_slice(&id.to_le_bytes());
    }
    bytes.extend_from_slice(&0u32.to_le_bytes()); // global-reference byte count
    Ok(ModuleStream {
        bytes,
        symbols_size,
        c13_size,
    })
}

fn info_stream(guid: [u8; 16], named: &[(String, u32)]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    push32(&mut out, 20_000_404);
    push32(&mut out, 0);
    push32(&mut out, 1);
    out.extend_from_slice(&guid);
    out.extend_from_slice(&injected::named_map(named)?);
    push32(&mut out, 20140508); // IPI stream present
    Ok(out)
}

fn build_module_symbols(module: &Module<'_>) -> Result<Vec<u8>> {
    // Public symbols belong to the shared symbol-record stream and PSI,
    // emitted by index::build. Duplicating them in every module bloats the
    // PDB and forces the global-index pass to scan them a second time.
    let capacity = module
        .name
        .len()
        .checked_add(16)
        .context("PDB module symbol capacity overflows usize")?;
    let mut out = Vec::with_capacity(capacity);
    push32(&mut out, 4); // CV_SIGNATURE_C13

    let record = begin_symbol_record(&mut out, 0x1101); // S_OBJNAME
    push32(&mut out, 0); // signature
    out.extend_from_slice(module.name.as_bytes());
    out.push(0);
    finish_symbol_record(&mut out, record)?;

    Ok(out)
}

fn begin_symbol_record(out: &mut Vec<u8>, kind: u16) -> usize {
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    push16(out, kind);
    start
}

fn finish_symbol_record(out: &mut Vec<u8>, start: usize) -> Result<()> {
    while !(out.len() - start).is_multiple_of(4) {
        out.push(0);
    }
    let len =
        u16::try_from(out.len() - start - 2).context("CodeView symbol record is too large")?;
    out[start..start + 2].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

struct DbiExtra<'a> {
    global_index: u16,
    section_contributions: Vec<u8>,
    section_map: Vec<u8>,
    contributions: &'a [Contribution],
}

fn dbi_stream(
    machine: u16,
    modules: &[Module<'_>],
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
        modi.extend_from_slice(module.name.as_bytes());
        modi.push(0);
        modi.extend_from_slice(module.name.as_bytes());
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
    put32(&mut out, 52, 25); // empty EC name table (module NIs address it)
    put16(&mut out, 58, machine);
    out.extend_from_slice(&modi);
    out.extend_from_slice(&extra.section_contributions);
    out.extend_from_slice(&extra.section_map);
    out.extend_from_slice(&file_info);
    out.extend_from_slice(&[
        0xfe, 0xef, 0xfe, 0xef, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    for i in 0..11 {
        push16(
            &mut out,
            if i == 5 && !extra.section_map.is_empty() {
                extra.global_index + 3
            } else {
                u16::MAX
            },
        );
    }
    Ok(out)
}

fn build_file_info(modules: &[Module<'_>]) -> Result<Vec<u8>> {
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

fn hash_string_v1(mut bytes: &[u8]) -> u32 {
    let mut hash = 0u32;
    while bytes.len() >= 4 {
        hash ^= u32::from_le_bytes(bytes[..4].try_into().unwrap());
        bytes = &bytes[4..];
    }
    if bytes.len() >= 2 {
        hash ^= u16::from_le_bytes(bytes[..2].try_into().unwrap()) as u32;
        bytes = &bytes[2..];
    }
    if let Some(&byte) = bytes.first() {
        hash ^= byte as u32;
    }
    hash |= 0x2020_2020;
    hash ^= hash >> 11;
    hash ^ (hash >> 16)
}

fn pad4(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn push16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put16(out: &mut [u8], at: usize, value: u16) {
    out[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(out: &mut [u8], at: usize, value: u32) {
    out[at..at + 4].copy_from_slice(&value.to_le_bytes());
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

/// GUID location in a checked MSF info stream, for a metadata-preserving relink.
pub fn info_guid_offset(bytes: &[u8]) -> Option<usize> {
    msf::Reader::new(bytes).ok()?.info_guid_offset()
}

/// Parser entry point used by the coverage-guided fuzz workspace.
#[doc(hidden)]
pub fn fuzz_decoders(data: &[u8]) {
    types::fuzz_decoders(data);
    let _ = type_server::Dependency::parse(data);

    let module = Module {
        name: "fuzz.obj".to_owned(),
        symbols: Vec::new(),
        types: &[],
        codeview_symbols: vec![data.to_vec()],
        symbol_names: Vec::new(),
        inlinee_indices: Vec::new(),
        c13: Vec::new(),
        c13_patches: Vec::new(),
        checksum_names: Vec::new(),
        sources: Vec::new(),
    };
    let _ = symbols::append(
        &mut Vec::new(),
        &module,
        &FxHashMap::default(),
        &types::Map::default(),
        &types::Records::default(),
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
        .get_or_init(|| minimal_pdb([0x5a; 16], 0x8664))
        .clone();
    for mutation in data.chunks_exact(3) {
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

    #[test]
    fn prepared_types_preserve_pdb_bytes_and_reject_different_inputs() {
        // Two modules share a pointer type, exercising the per-module index maps.
        let types = [4, 0, 0, 0, 10, 0, 2, 16, 0x74, 0, 0, 0, 12, 0, 1, 0];
        let mut modules: Vec<_> = ["first.obj", "second.obj"]
            .into_iter()
            .map(|name| Module {
                name: name.to_owned(),
                symbols: vec![],
                types: &types,
                codeview_symbols: vec![vec![10, 0, 8, 17, 0, 16, 0, 0, b'T', 0, 0, 0]],
                symbol_names: vec![],
                inlinee_indices: vec![],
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
        let write = |modules: &[Module<'_>], options: BuildOptions<'_>| {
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
            write(&modules, BuildOptions::default()).unwrap(),
            build_pdb([0x5a; 16], 0x8664, &modules).unwrap(),
        );
        assert!(write(&modules[..1], BuildOptions::default()).is_err());
        modules.swap(0, 1);
        assert!(write(&modules, BuildOptions::default()).is_err());
        modules.swap(0, 1);
        let other_storage = types.to_vec();
        modules[0].types = &other_storage;
        assert!(write(&modules, BuildOptions::default()).is_err());
        modules[0].types = &types;
        assert!(
            write(
                &modules,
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
                symbols: vec![],
                types: &[],
                codeview_symbols: vec![],
                symbol_names: vec![],
                inlinee_indices: vec![],
                c13: vec![],
                c13_patches: Vec::new(),
                checksum_names: vec![],
                sources: (0..40_000).map(|n| format!("{n}.h")).collect(),
            })
            .collect();
        let table = build_file_info(&modules).unwrap();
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
    fn minimal_pdb_is_a_block_aligned_msf_file() {
        let pdb = minimal_pdb([0x5a; 16], 0x8664);
        assert!(pdb.starts_with(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"));
        assert!(pdb.len().is_multiple_of(BLOCK));
        assert_eq!(
            u32::from_le_bytes(pdb[32..36].try_into().unwrap()),
            u32::try_from(BLOCK).unwrap()
        );
    }

    #[test]
    fn rejects_oversized_codeview_symbol_records() {
        let name = vec![b'x'; usize::from(u16::MAX)];
        let module = Module {
            name: "object.o".to_string(),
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
            c13: Vec::new(),
            c13_patches: Vec::new(),
            checksum_names: Vec::new(),
            sources: Vec::new(),
        };
        let error = build_pdb([0; 16], 0x8664, &[module]).unwrap_err();
        assert!(
            format!("{error:#}").contains("symbol record is too large"),
            "{error}"
        );
    }

    #[test]
    fn rejects_checksum_patches_outside_the_module_stream() {
        let module = Module {
            name: "object.o".to_string(),
            symbols: Vec::new(),
            types: &[],
            codeview_symbols: Vec::new(),
            symbol_names: Vec::new(),
            inlinee_indices: Vec::new(),
            c13: vec![0; 3],
            c13_patches: Vec::new(),
            checksum_names: vec![(1, "source.c".to_string())],
            sources: vec!["source.c".to_string()],
        };
        let error = build_pdb([0; 16], 0x8664, &[module]).unwrap_err();
        assert!(
            format!("{error:#}").contains("bad checksum-name patch"),
            "{error}"
        );
    }

    #[test]
    fn rejects_overflowing_checksum_patch_offsets() {
        let module = Module {
            name: "object.o".to_string(),
            symbols: Vec::new(),
            types: &[],
            codeview_symbols: Vec::new(),
            symbol_names: Vec::new(),
            inlinee_indices: Vec::new(),
            c13: vec![0; 4],
            c13_patches: Vec::new(),
            checksum_names: vec![(usize::MAX, "source.c".to_string())],
            sources: vec!["source.c".to_string()],
        };
        let error = build_pdb([0; 16], 0x8664, &[module]).unwrap_err();
        assert!(
            format!("{error:#}").contains("bad checksum-name patch"),
            "{error}"
        );
    }
}
