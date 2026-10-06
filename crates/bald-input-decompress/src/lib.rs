use anyhow::{Context, Result, anyhow, bail};
use bald_elf::{ELFCOMPRESS_ZLIB, ELFCOMPRESS_ZSTD, SHF_COMPRESSED, SHT_NOBITS};
use bald_elf_abi::Shdr;
use bald_input_storage::LinkStorage;

/// Decompress one section's raw file contents. Modern form: an Elf64_Chdr
/// (ch_type/ch_reserved/ch_size/ch_addralign) followed by a zlib or zstd
/// stream. Legacy .zdebug_* form: "ZLIB" + big-endian u64 size + zlib stream.
pub fn decompress_section<'link>(
    storage: &'link LinkStorage,
    raw: &[u8],
    shdr: &Shdr,
    legacy_zdebug: bool,
) -> Result<(&'link [u8], u64)> {
    let (ch_type, size, align, stream) = if shdr.sh_flags & SHF_COMPRESSED != 0 {
        let header = bald_binary_read::FixedRecord::<24>::at(raw, 0)
            .context("truncated compression header")?;
        (
            header.u32_le::<0>(),
            header.u64_le::<8>(),
            header.u64_le::<16>(),
            &raw[24..],
        )
    } else {
        debug_assert!(legacy_zdebug);
        let Some(header) = bald_binary_read::FixedRecord::<12>::at(raw, 0)
            .filter(|header| &header.bytes()[..4] == b"ZLIB")
        else {
            bail!("legacy .zdebug section without ZLIB header");
        };
        (
            ELFCOMPRESS_ZLIB,
            header.u64_be::<4>(),
            shdr.sh_addralign,
            &raw[12..],
        )
    };
    let bytes = inflate(ch_type, size, stream)?;
    Ok((storage.retain(bytes), align))
}

/// Decompress an `ELFCOMPRESS_*` stream that must inflate to exactly `size`
/// bytes.
pub fn inflate(ch_type: u32, size: u64, stream: &[u8]) -> Result<Vec<u8>> {
    if size > 1 << 32 {
        bail!("implausible decompressed size {size}");
    }
    let bytes = match ch_type {
        ELFCOMPRESS_ZLIB => {
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(stream, size as usize)
                .map_err(|e| anyhow!("zlib: {e}"))?
        }
        ELFCOMPRESS_ZSTD => {
            use std::io::Read;
            let dec = ruzstd::decoding::StreamingDecoder::new(stream)
                .map_err(|e| anyhow!("zstd: {e}"))?;
            let mut out = Vec::new();
            // Stop one byte beyond the declared size. `read_to_end` without
            // this bound lets a malformed stream expand without limit before
            // the size-mismatch check below gets a chance to reject it.
            dec.take(size + 1)
                .read_to_end(&mut out)
                .map_err(|e| anyhow!("zstd: {e}"))?;
            out
        }
        other => bail!("unknown compression type {other}"),
    };
    if bytes.len() as u64 != size {
        bail!(
            "decompressed size {} does not match header's {size}",
            bytes.len()
        );
    }
    Ok(bytes)
}

pub fn section_data<'link>(
    data: &'link [u8],
    sections: &[Shdr],
    idx: usize,
    name: &str,
) -> Result<&'link [u8]> {
    if idx >= sections.len() {
        bail!("{name}: section index {idx} out of range");
    }
    let shdr = &sections[idx];
    if shdr.sh_type == SHT_NOBITS {
        return Ok(&[]);
    }
    bald_binary_read::slice_u64(data, shdr.sh_offset, shdr.sh_size)
        .with_context(|| format!("{name}: section {idx} data out of bounds"))
}
