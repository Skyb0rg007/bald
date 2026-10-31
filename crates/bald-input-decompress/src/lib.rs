pub mod sections;

use anyhow::{Context, Result};
use bald_elf_abi::Shdr;
use bald_elf_types::{ELFCOMPRESS_ZLIB, ELFCOMPRESS_ZSTD, SHF_COMPRESSED, SHT_NOBITS};
use bald_error::implementation::{literal, message as msg};
use bald_input_storage::LinkStorage;

/// Decompress one section's raw file contents. Modern form: an Elf64_Chdr
/// (ch_type/ch_reserved/ch_size/ch_addralign) followed by a zlib or zstd
/// stream, or in a file widened from ELFCLASS32 (`elf32`) the Elf32_Chdr it
/// kept (ch_type/ch_size/ch_addralign, all 32-bit). Legacy .zdebug_* form:
/// "ZLIB" + big-endian u64 size + zlib stream.
pub fn decompress_section<'link>(
    storage: &'link LinkStorage,
    raw: &[u8],
    shdr: &Shdr,
    legacy_zdebug: bool,
    elf32: bool,
    lld: bool,
) -> Result<(&'link [u8], u64)> {
    if shdr.sh_type == SHT_NOBITS {
        return Err(literal("NOBITS sections cannot be compressed"));
    }
    let (ch_type, size, align, stream) = if shdr.sh_flags & SHF_COMPRESSED != 0 && elf32 {
        let header = bald_binary_read::FixedRecord::<12>::at(raw, 0)
            .context("truncated compression header")?;
        (
            header.u32_le::<0>(),
            u64::from(header.u32_le::<4>()),
            u64::from(header.u32_le::<8>()),
            &raw[12..],
        )
    } else if shdr.sh_flags & SHF_COMPRESSED != 0 {
        let header = bald_binary_read::FixedRecord::<24>::at(raw, 0)
            .context("truncated compression header")?;
        if header.u32_le::<4>() != 0 {
            return Err(literal("nonzero reserved compression-header field"));
        }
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
            return Err(literal("legacy .zdebug section without ZLIB header"));
        };
        (
            ELFCOMPRESS_ZLIB,
            header.u64_be::<4>(),
            shdr.sh_addralign,
            &raw[12..],
        )
    };
    if align > u64::from(u32::MAX) || (align != 0 && !align.is_power_of_two()) {
        return Err(msg(format!(
            "invalid decompressed section alignment {align}"
        )));
    }
    let bytes = if !lld && ch_type == ELFCOMPRESS_ZLIB {
        inflate_zlib(size, stream)?
    } else {
        inflate(ch_type, size, stream)?
    };
    Ok((storage.retain(bytes), align))
}

/// Decompress an `ELFCOMPRESS_*` stream that must inflate to exactly `size`
/// bytes.
pub fn inflate(ch_type: u32, size: u64, stream: &[u8]) -> Result<Vec<u8>> {
    if size > 1 << 32 {
        return Err(msg(format!("implausible decompressed size {size}")));
    }
    let bytes = match ch_type {
        ELFCOMPRESS_ZLIB => {
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(stream, size as usize)
                .map_err(|e| msg(format!("zlib: {e}")))?
        }
        ELFCOMPRESS_ZSTD => {
            if stream.is_empty() {
                return Err(literal("missing zstd frame"));
            }
            use std::io::Read;
            let mut out = Vec::new();
            // A stream may hold several frames (a parallel compressor writes
            // one per chunk); lld and binutils decode them all.
            let mut rest = stream;
            while !rest.is_empty() && out.len() as u64 <= size {
                if let Some(header) = rest.get(..8)
                    && u32::from_le_bytes(header[..4].try_into().unwrap()) & !0xf == 0x184d2a50
                {
                    let length = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
                    rest = rest
                        .get(8..)
                        .and_then(|bytes| bytes.get(length..))
                        .context("truncated zstd skippable frame")?;
                    continue;
                }
                let dec = ruzstd::decoding::StreamingDecoder::new(&mut rest)
                    .map_err(|e| msg(format!("zstd: {e}")))?;
                // Stop one byte beyond the declared size. `read_to_end`
                // without this bound lets a malformed stream expand without
                // limit before the size-mismatch check below rejects it.
                dec.take(size + 1 - out.len() as u64)
                    .read_to_end(&mut out)
                    .map_err(|e| msg(format!("zstd: {e}")))?;
            }
            out
        }
        other => return Err(msg(format!("unknown compression type {other}"))),
    };
    if bytes.len() as u64 != size {
        return Err(msg(format!(
            "decompressed size {} does not match header's {size}",
            bytes.len()
        )));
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
        return Err(msg(format!("{name}: section index {idx} out of range")));
    }
    let shdr = &sections[idx];
    if shdr.sh_type == SHT_NOBITS {
        return Ok(&[]);
    }
    bald_binary_read::slice_u64(data, shdr.sh_offset, shdr.sh_size)
        .with_context(|| format!("{name}: section {idx} data out of bounds"))
}

#[cfg(test)]
mod tests {
    use super::{ELFCOMPRESS_ZSTD, inflate};

    #[test]
    fn zstd_streams_decode_every_frame() {
        // `zstd` output for "hello " and "world!", concatenated; each frame
        // carries a content checksum.
        let frames = [
            0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x31, 0x00, 0x00, 0x68, 0x65, 0x6c, 0x6c, 0x6f,
            0x20, 0xd2, 0x3b, 0xe1, 0xa9, 0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x31, 0x00, 0x00,
            0x77, 0x6f, 0x72, 0x6c, 0x64, 0x21, 0x26, 0x27, 0xbb, 0xcc,
        ];
        assert_eq!(
            inflate(ELFCOMPRESS_ZSTD, 12, &frames).unwrap(),
            b"hello world!"
        );
        assert!(inflate(ELFCOMPRESS_ZSTD, 6, &frames).is_err());
        assert!(inflate(ELFCOMPRESS_ZSTD, 13, &frames).is_err());
    }
}

#[cfg(test)]
mod skippable_tests {
    use super::inflate;
    use bald_elf_types::ELFCOMPRESS_ZSTD;
    #[test]
    fn zstd_skips_every_magic_and_checks_the_payload_length() {
        let frame = [
            0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x31, 0, 0, b'h', b'e', b'l', b'l', b'o', b' ',
            0xd2, 0x3b, 0xe1, 0xa9,
        ];
        for magic in 0x184d2a50u32..=0x184d2a5f {
            let mut stream = magic.to_le_bytes().to_vec();
            stream.extend_from_slice(&4u32.to_le_bytes());
            stream.extend_from_slice(b"skip");
            stream.extend_from_slice(&frame);
            stream.extend_from_slice(&magic.to_le_bytes());
            stream.extend_from_slice(&0u32.to_le_bytes());
            assert_eq!(inflate(ELFCOMPRESS_ZSTD, 6, &stream).unwrap(), b"hello ");
            stream.pop();
            assert!(inflate(ELFCOMPRESS_ZSTD, 6, &stream).is_err());
        }
    }
}

/// BFD accepts a sequence of complete zlib members within one section.
fn inflate_zlib(size: u64, mut stream: &[u8]) -> Result<Vec<u8>> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};
    if size > 1 << 32 {
        return Err(literal("implausible decompressed size"));
    }
    let mut out = vec![0; size as usize];
    let mut written = 0;
    loop {
        let mut state = DecompressorOxide::default();
        let (status, consumed, produced) = decompress(
            &mut state,
            stream,
            &mut out[written..],
            0,
            inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
                | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        if status != TINFLStatus::Done || consumed == 0 {
            return Err(literal("invalid or truncated zlib stream"));
        }
        written += produced;
        stream = &stream[consumed..];
        if written == out.len() || stream.is_empty() {
            break;
        }
    }
    if written != out.len() {
        return Err(literal("decompressed size does not match header"));
    }
    Ok(out)
}

#[cfg(test)]
mod concatenated_tests {
    #[test]
    fn bounded_complete_zlib_members() {
        let a = miniz_oxide::deflate::compress_to_vec_zlib(b"first", 6);
        let b = miniz_oxide::deflate::compress_to_vec_zlib(b"second", 6);
        let stream = [a, b].concat();
        assert_eq!(super::inflate_zlib(11, &stream).unwrap(), b"firstsecond");
        assert!(super::inflate_zlib(12, &stream).is_err());
        assert!(super::inflate_zlib(10, &stream).is_err());
        assert!(super::inflate_zlib(11, &stream[..stream.len() - 1]).is_err());
    }
}
