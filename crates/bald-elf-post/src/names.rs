use anyhow::Result;
use bald_args_elf::{DebugCompress, ElfArgs};
use bald_elf_section_table::format::Format;
use bald_elf_types::{ELFCOMPRESS_ZLIB, ELFCOMPRESS_ZSTD, SHF_COMPRESSED};
use bald_symbol_pattern::Pattern;

pub(super) fn merge(
    image: &[u8],
    args: &ElfArgs,
    cache: (bald_input_cache_state::CacheRead<'_>, bool),
) -> Result<Option<Vec<u8>>> {
    let Some(names) = super::debug_section(image, b".debug_names")? else {
        return Ok(None);
    };
    if names.is_empty() {
        return Ok(None);
    }
    let strings = super::debug_section(image, b".debug_str")?.unwrap_or_default();
    let format = Format::parse(image)?;
    let merged = bald_output_debug_names::merge(&names, &strings, format.endian)?;
    let mut scheme = args.layout.compress_debug;
    for (pattern, selected) in &args.layout.compress_rules {
        if Pattern::parse(pattern).matches(b".debug_names") {
            scheme = *selected;
        }
    }
    let compression = if scheme == DebugCompress::None {
        bald_debug_compress::reuse::Cache::disabled()
    } else {
        bald_debug_compress::reuse::Cache::new(
            cache.0,
            cache.1,
            bald_relink_reuse::ReuseStore::ElfDebugNameCompression,
            args.linking.incremental,
        )
    };
    let (body, flags, align) = compress(merged, (scheme, args.linking.ld_lld), format, &compression)?;
    let mut image = bald_output_debug_split::add_section(image, &[b".debug_names"], b".debug_names", &body)?;
    bald_elf_section_table::set_section_metadata(&mut image, b".debug_names", flags, align)?;
    Ok(Some(image))
}

fn compress(
    bytes: Vec<u8>,
    (scheme, lld): (DebugCompress, bool),
    format: Format,
    compression: &bald_debug_compress::reuse::Cache<'_>,
) -> Result<(Vec<u8>, u64, u64)> {
    let stream = match scheme {
        DebugCompress::None => return Ok((bytes, 0, 4)),
        DebugCompress::Zlib => compression.zlib(&bytes, bald_debug_compress::zlib_level(lld)),
        DebugCompress::Zstd => compression.zstd(&bytes),
    };
    let header = if format.is64 { 24 } else { 12 };
    if stream.len() + header >= bytes.len() {
        return Ok((bytes, 0, 4));
    }
    let kind = if scheme == DebugCompress::Zstd { ELFCOMPRESS_ZSTD } else { ELFCOMPRESS_ZLIB };
    let mut body = Vec::with_capacity(header + stream.len());
    body.extend_from_slice(&format.endian.bytes32(kind));
    if format.is64 {
        body.extend_from_slice(&[0; 4]);
    }
    format.append_word(&mut body, bytes.len() as u64)?;
    format.append_word(&mut body, 4)?;
    body.extend_from_slice(&stream);
    Ok((body, SHF_COMPRESSED, format.word_size() as u64))
}
