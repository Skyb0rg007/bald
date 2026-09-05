//! A deterministic MSF 7.0/PDB writer.
//!
//! Embedded CodeView types are merged into TPI/IPI and all retained module
//! symbols are remapped into those shared index spaces. The writer also emits
//! C13 lines/checksums, DBI modules, and the global `/names` table.

mod index;
mod sections;
mod symbols;
mod types;

use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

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
    /// `(offset in c13, source path)` patches. Object-file checksum records
    /// name their local string table; PDB records name the global `/names`
    /// table, so the four-byte ID at each offset is rewritten by the writer.
    pub checksum_names: Vec<(usize, String)>,
    pub sources: Vec<String>,
}

struct ModuleStream {
    bytes: Vec<u8>,
    symbols_size: u32,
    c13_size: u32,
}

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
    // Thirteen fixed/index/hash streams; 0xffff is the invalid stream-index sentinel.
    if modules.len() > usize::from(u16::MAX) - 13 {
        bail!("too many COFF modules for a PDB DBI stream");
    }

    let merged = types::merge(modules)?;
    let (names_stream, name_ids) = build_names(modules)?;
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

    // Fixed streams retain the conventional indices. Module streams begin at
    // seven, which keeps the named-stream map in stream 1 stable.
    let hash_index = u16::try_from(7 + modules.len()).context("too many PDB module streams")?;
    let id_hash_index = hash_index
        .checked_add(1)
        .context("too many PDB module streams")?;
    let indexes = index::build(modules, &module_streams, &sym_sizes)?;
    let section_headers = sections::headers(image)?;
    let section_contributions =
        sections::contributions(contributions, &section_headers, modules.len())?;
    let section_map = sections::map(&section_headers)?;
    let (type_stream, type_hashes) = types::stream(&merged.types, hash_index)?;
    let (id_stream, id_hashes) = types::stream(&merged.ids, id_hash_index)?;
    let mut streams = vec![
        Vec::new(),
        info_stream(guid),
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
    build_msf(&streams)
}

fn build_module_stream(
    module: &Module<'_>,
    name_ids: &FxHashMap<&str, u32>,
    type_map: &[types::Index],
    ids: &[Vec<u8>],
) -> Result<ModuleStream> {
    let mut bytes = build_module_symbols(module)?;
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
            types::remap(type_map, value, types::Space::Id)?,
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

fn info_stream(guid: [u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(89);
    push32(&mut out, 20_000_404); // VC70
    push32(&mut out, 0); // deterministic signature
    push32(&mut out, 1); // age
    out.extend_from_slice(&guid);
    // Named-stream map for /LinkInfo => 5 and /names => 6.
    out.extend_from_slice(&[
        0x11, 0, 0, 0, b'/', b'L', b'i', b'n', b'k', b'I', b'n', b'f', b'o', 0, b'/', b'n', b'a',
        b'm', b'e', b's', 0, 2, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0,
        0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0,
    ]);
    push32(&mut out, 20140508); // VC140: this PDB contains an IPI stream.
    out
}

fn build_module_symbols(module: &Module<'_>) -> Result<Vec<u8>> {
    // Most S_PUB32 records fit in 32 bytes. Use the already-known symbol count
    // to avoid repeated growth without making a separate pass over names.
    let capacity = module
        .symbols
        .len()
        .checked_mul(32)
        .and_then(|size| size.checked_add(module.name.len()))
        .and_then(|size| size.checked_add(16))
        .context("PDB module symbol capacity overflows usize")?;
    let mut out = Vec::with_capacity(capacity);
    push32(&mut out, 4); // CV_SIGNATURE_C13

    let record = begin_symbol_record(&mut out, 0x1101); // S_OBJNAME
    push32(&mut out, 0); // signature
    out.extend_from_slice(module.name.as_bytes());
    out.push(0);
    finish_symbol_record(&mut out, record)?;

    for symbol in &module.symbols {
        let record = begin_symbol_record(&mut out, 0x110e); // S_PUB32
        push32(&mut out, if symbol.function { 2 } else { 0 });
        push32(&mut out, symbol.offset);
        push16(&mut out, symbol.section);
        out.extend_from_slice(symbol.name);
        out.push(0);
        finish_symbol_record(&mut out, record)?;
    }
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

fn build_names<'a>(modules: &'a [Module<'_>]) -> Result<(Vec<u8>, FxHashMap<&'a str, u32>)> {
    let mut ids: FxHashMap<&str, u32> = FxHashMap::default();
    let mut buffer = vec![0u8];
    for module in modules {
        for source in module
            .sources
            .iter()
            .chain(module.symbol_names.iter().map(|(_, _, name)| name))
        {
            if ids.contains_key(source.as_str()) {
                continue;
            }
            let id = u32::try_from(buffer.len()).context("PDB name table exceeds 4 GiB")?;
            ids.insert(source, id);
            buffer.extend_from_slice(source.as_bytes());
            buffer.push(0);
        }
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

/// MSF reserves two free-page-map slots in every block-size interval,
/// including intervals whose FPM data is not needed yet.
fn allocate_blocks(next: &mut u32, count: u32) -> Result<Vec<u32>> {
    let mut blocks = Vec::with_capacity(count as usize);
    for _ in 0..count {
        if matches!(*next % BLOCK as u32, 1 | 2) {
            *next = next
                .checked_add(3 - *next % BLOCK as u32)
                .context("PDB block count overflow")?;
        }
        blocks.push(*next);
        *next = next.checked_add(1).context("PDB block count overflow")?;
    }
    Ok(blocks)
}

fn build_msf(streams: &[Vec<u8>]) -> Result<Vec<u8>> {
    let stream_count = u32::try_from(streams.len()).context("PDB stream count exceeds u32")?;
    let stream_sizes: Vec<u32> = streams
        .iter()
        .map(|stream| u32::try_from(stream.len()).context("PDB stream exceeds 4 GiB"))
        .collect::<Result<_>>()?;
    let mut next_block = 4u32; // superblock, two FPM blocks, directory map
    let mut stream_blocks = Vec::with_capacity(streams.len());
    for stream in streams {
        let count = stream.len().div_ceil(BLOCK);
        let count = u32::try_from(count).context("PDB stream block count exceeds u32")?;
        stream_blocks.push(allocate_blocks(&mut next_block, count)?);
    }

    let stream_size_bytes = streams
        .len()
        .checked_mul(4)
        .context("PDB stream-size directory overflows usize")?;
    let block_entries = stream_blocks.iter().try_fold(0usize, |count, blocks| {
        count
            .checked_add(blocks.len())
            .context("PDB block directory overflows usize")
    })?;
    let block_bytes = block_entries
        .checked_mul(4)
        .context("PDB block directory overflows usize")?;
    let directory_size = 4usize
        .checked_add(stream_size_bytes)
        .and_then(|size| size.checked_add(block_bytes))
        .context("PDB stream directory overflows usize")?;
    let encoded_directory_size =
        u32::try_from(directory_size).context("PDB stream directory exceeds 4 GiB")?;
    let directory_count = directory_size.div_ceil(BLOCK);
    if directory_count > BLOCK / 4 {
        bail!("PDB stream directory is too large for one block map");
    }
    let directory_count =
        u32::try_from(directory_count).context("PDB directory block count exceeds u32")?;
    let directory_blocks = allocate_blocks(&mut next_block, directory_count)?;
    let block_count = usize::try_from(next_block).context("PDB block count exceeds usize")?;

    let output_size = block_count
        .checked_mul(BLOCK)
        .context("PDB output size overflows usize")?;
    let mut out = vec![0u8; output_size];
    out[..32].copy_from_slice(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0");
    put32(
        &mut out,
        32,
        u32::try_from(BLOCK).expect("PDB block size fits u32"),
    );
    put32(&mut out, 36, 2); // active free-block map
    put32(&mut out, 40, next_block);
    put32(&mut out, 44, encoded_directory_size);
    put32(&mut out, 52, 3); // directory block-map block

    for interval in (0..block_count).step_by(BLOCK) {
        for slot in [1, 2] {
            let block = interval + slot;
            if block < block_count {
                out[block * BLOCK..(block + 1) * BLOCK].fill(0xff);
            }
        }
    }
    for block in 0..block_count {
        let map_interval = block / (BLOCK * 8);
        let bit = block % (BLOCK * 8);
        for slot in [1, 2] {
            let map_block = map_interval * BLOCK + slot;
            out[map_block * BLOCK + bit / 8] &= !(1 << (bit % 8));
        }
    }
    for (i, &block) in directory_blocks.iter().enumerate() {
        put32(&mut out, 3 * BLOCK + i * 4, block);
    }
    for (stream, blocks) in streams.iter().zip(&stream_blocks) {
        for (chunk, &block) in stream.chunks(BLOCK).zip(blocks) {
            let at = usize::try_from(block).expect("PDB block index fits usize") * BLOCK;
            out[at..at + chunk.len()].copy_from_slice(chunk);
        }
    }

    let mut directory = Vec::with_capacity(directory_size);
    push32(&mut directory, stream_count);
    for &stream_size in &stream_sizes {
        push32(&mut directory, stream_size);
    }
    for blocks in &stream_blocks {
        for &block in blocks {
            push32(&mut directory, block);
        }
    }
    for (chunk, &block) in directory.chunks(BLOCK).zip(&directory_blocks) {
        let at = usize::try_from(block).expect("PDB directory block index fits usize") * BLOCK;
        out[at..at + chunk.len()].copy_from_slice(chunk);
    }
    Ok(out)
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

#[cfg(test)]
mod tests {
    use super::*;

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
