//! A deterministic MSF 7.0/PDB writer.
//!
//! The linker-facing contract is deliberately small: callers provide linked
//! public symbols plus relocated C13 line/checksum subsections per object. The
//! writer supplies the MSF container, DBI module/file tables, module streams,
//! and the global `/names` table those checksums reference. Type merging is a
//! separate concern; TPI and IPI remain valid empty streams for now.

use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

const BLOCK: usize = 4096;

const TYPE_STREAM: [u8; 56] = [
    0x0b, 0xca, 0x31, 0x01, 0x38, 0, 0, 0, 0, 0x10, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
    0xff, 0xff, 4, 0, 0, 0, 0xff, 0xff, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0,
];

#[derive(Clone)]
pub struct PublicSymbol<'a> {
    pub name: &'a [u8],
    pub section: u16,
    pub offset: u32,
    pub function: bool,
}

pub struct Module<'a> {
    pub name: String,
    pub symbols: Vec<PublicSymbol<'a>>,
    /// Relocated DEBUG_S_LINES / DEBUG_S_FILECHKSMS records, including their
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
    if modules.len() > usize::from(u16::MAX) - 6 {
        bail!("too many COFF modules for a PDB DBI stream");
    }

    let (names_stream, name_ids) = build_names(modules)?;
    let built: Vec<Result<ModuleStream>> = modules
        .par_iter()
        .map(|module| build_module_stream(module, &name_ids))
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
    let mut streams = vec![
        Vec::new(),
        info_stream(guid),
        TYPE_STREAM.to_vec(),
        Vec::new(), // DBI is filled once module stream indices are known.
        TYPE_STREAM.to_vec(),
        Vec::new(), // /LinkInfo
        names_stream,
    ];
    streams.extend(module_streams);
    streams[3] = dbi_stream(machine, modules, &sym_sizes, &c13_sizes)?;
    build_msf(&streams)
}

fn build_module_stream(
    module: &Module<'_>,
    name_ids: &FxHashMap<&str, u32>,
) -> Result<ModuleStream> {
    let mut bytes = build_module_symbols(module)?;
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

fn dbi_stream(
    machine: u16,
    modules: &[Module<'_>],
    sym_sizes: &[u32],
    c13_sizes: &[u32],
) -> Result<Vec<u8>> {
    let mut modi = Vec::new();
    for (i, module) in modules.iter().enumerate() {
        let start = modi.len();
        modi.resize(start + 64, 0);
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
    put16(&mut out, 12, u16::MAX); // globals stream
    put16(&mut out, 16, u16::MAX); // publics stream
    put16(&mut out, 20, u16::MAX); // symbol-record stream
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
    put32(&mut out, 48, 22); // eleven absent optional-debug streams
    put32(&mut out, 52, 25); // empty EC name table (module NIs address it)
    put16(&mut out, 58, machine);
    out.extend_from_slice(&modi);
    out.extend_from_slice(&file_info);
    out.extend_from_slice(&[
        0xfe, 0xef, 0xfe, 0xef, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    for _ in 0..11 {
        push16(&mut out, u16::MAX);
    }
    Ok(out)
}

fn build_file_info(modules: &[Module<'_>]) -> Result<Vec<u8>> {
    let total = modules.iter().try_fold(0usize, |total, module| {
        total
            .checked_add(module.sources.len())
            .context("PDB source-file count overflows usize")
    })?;
    if total > usize::from(u16::MAX) {
        bail!("too many source files for a PDB DBI file table");
    }
    let mut out = Vec::new();
    push16(
        &mut out,
        u16::try_from(modules.len()).context("PDB module count exceeds u16")?,
    );
    push16(
        &mut out,
        u16::try_from(total).context("PDB source-file count exceeds u16")?,
    );
    let mut first = 0usize;
    for module in modules {
        push16(
            &mut out,
            u16::try_from(first).context("PDB source-file index exceeds u16")?,
        );
        first = first
            .checked_add(module.sources.len())
            .context("PDB source-file index overflows usize")?;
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
    let mut index = 0usize;
    for module in modules {
        for source in &module.sources {
            put32(
                &mut out,
                offsets_at + index * 4,
                u32::try_from(name_bytes.len()).context("PDB source names exceed 4 GiB")?,
            );
            name_bytes.extend_from_slice(source.as_bytes());
            name_bytes.push(0);
            index += 1;
        }
    }
    out.extend_from_slice(&name_bytes);
    pad4(&mut out);
    Ok(out)
}

fn build_names<'a>(modules: &'a [Module<'_>]) -> Result<(Vec<u8>, FxHashMap<&'a str, u32>)> {
    let mut ids: FxHashMap<&str, u32> = FxHashMap::default();
    let mut buffer = vec![0u8];
    for module in modules {
        for source in &module.sources {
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
        let end = next_block
            .checked_add(count)
            .context("PDB block count overflows u32")?;
        let blocks: Vec<u32> = (next_block..end).collect();
        next_block = end;
        stream_blocks.push(blocks);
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
    let end = next_block
        .checked_add(directory_count)
        .context("PDB block count overflows u32")?;
    let directory_blocks: Vec<u32> = (next_block..end).collect();
    next_block = end;
    let block_count = usize::try_from(next_block).context("PDB block count exceeds usize")?;
    if block_count > BLOCK * 8 {
        bail!("PDB exceeds the single free-page-map capacity");
    }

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

    for fpm_block in [1usize, 2] {
        out[fpm_block * BLOCK..(fpm_block + 1) * BLOCK].fill(0xff);
        for block in 0..block_count {
            out[fpm_block * BLOCK + block / 8] &= !(1 << (block % 8));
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
            c13: Vec::new(),
            checksum_names: Vec::new(),
            sources: Vec::new(),
        };
        let error = build_pdb([0; 16], 0x8664, &[module]).unwrap_err();
        assert!(
            error.to_string().contains("symbol record is too large"),
            "{error}"
        );
    }

    #[test]
    fn rejects_checksum_patches_outside_the_module_stream() {
        let module = Module {
            name: "object.o".to_string(),
            symbols: Vec::new(),
            c13: vec![0; 3],
            checksum_names: vec![(1, "source.c".to_string())],
            sources: vec!["source.c".to_string()],
        };
        let error = build_pdb([0; 16], 0x8664, &[module]).unwrap_err();
        assert!(
            error.to_string().contains("bad checksum-name patch"),
            "{error}"
        );
    }

    #[test]
    fn rejects_overflowing_checksum_patch_offsets() {
        let module = Module {
            name: "object.o".to_string(),
            symbols: Vec::new(),
            c13: vec![0; 4],
            checksum_names: vec![(usize::MAX, "source.c".to_string())],
            sources: vec!["source.c".to_string()],
        };
        let error = build_pdb([0; 16], 0x8664, &[module]).unwrap_err();
        assert!(
            error.to_string().contains("bad checksum-name patch"),
            "{error}"
        );
    }
}
