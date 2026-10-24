//! `--compress-debug-sections` for a relocatable (`-r`) output.
//!
//! The relocatable writer lays out its file before any content exists, so
//! compression runs over the finished image instead: each chosen section is
//! replaced by an `Elf*_Chdr` and its stream, and the file is laid out again
//! with every section in its original order. Relocations keep naming
//! offsets in the uncompressed contents, as the ELF gABI specifies and GNU
//! ld and lld write them.

use anyhow::{Context, Result, bail};
use rayon::prelude::*;

use bald_elf_types::{SHF_ALLOC, SHF_COMPRESSED, SHN_XINDEX, SHT_NOBITS, SHT_PROGBITS};

/// The `ELFCOMPRESS_*` type for a section name, or `None` to keep it raw.
pub type Scheme<'a> = dyn Fn(&[u8]) -> Option<u32> + Sync + 'a;

/// zlib level, as for executables: fixed so output is reproducible.
const ZLIB_LEVEL: u8 = 6;

/// Field access in the image's class and byte order.
#[derive(Clone, Copy)]
struct Format {
    class64: bool,
    big_endian: bool,
}

impl Format {
    fn read(self, bytes: &[u8], at: usize, width: usize) -> Result<u64> {
        let field = bytes
            .get(at..at + width)
            .context("relocatable output is truncated")?;
        let value = match (width, self.big_endian) {
            (2, false) => u64::from(u16::from_le_bytes(field.try_into().unwrap())),
            (2, true) => u64::from(u16::from_be_bytes(field.try_into().unwrap())),
            (4, false) => u64::from(u32::from_le_bytes(field.try_into().unwrap())),
            (4, true) => u64::from(u32::from_be_bytes(field.try_into().unwrap())),
            (8, false) => u64::from_le_bytes(field.try_into().unwrap()),
            (8, true) => u64::from_be_bytes(field.try_into().unwrap()),
            _ => {
                let mut value = 0u64;
                for i in 0..width {
                    let byte = if self.big_endian {
                        field[i]
                    } else {
                        field[width - 1 - i]
                    };
                    value = (value << 8) | u64::from(byte);
                }
                value
            }
        };
        Ok(value)
    }

    fn write(self, bytes: &mut [u8], at: usize, width: usize, value: u64) {
        for i in 0..width {
            let byte = (value >> (8 * i)) as u8;
            let at = if self.big_endian {
                at + width - 1 - i
            } else {
                at + i
            };
            bytes[at] = byte;
        }
    }

    /// An address-sized field: 8 bytes in ELF64, 4 in ELF32.
    fn word(self) -> usize {
        if self.class64 { 8 } else { 4 }
    }
}

/// One section header's fields this pass reads or rewrites.
struct Section {
    name: u32,
    kind: u32,
    flags: u64,
    offset: u64,
    size: u64,
    align: u64,
}

/// Header field offsets: (sh_name, sh_type, sh_flags, sh_offset, sh_size,
/// sh_link, sh_addralign) for ELF64, then ELF32.
const SHDR64: [usize; 7] = [0, 4, 8, 24, 32, 40, 48];
const SHDR32: [usize; 7] = [0, 4, 8, 16, 20, 24, 32];

/// Compress the non-allocated sections of `image` for which `scheme` names
/// an `ELFCOMPRESS_*` type, keeping each only if it shrinks (GNU ld's rule,
/// as for executables). Returns the rewritten image, or `None` when no
/// section changed.
pub fn cached(
    image: &[u8],
    scheme: &Scheme<'_>,
    cache: (bald_input_cache_state::CacheRead<'_>, bool, bool),
) -> Result<Option<Vec<u8>>> {
    let compression = bald_debug_compress::reuse::Cache::new(
        cache.0,
        cache.1,
        "elf-partial-compression",
        cache.2,
    );
    compress_impl(image, scheme, &compression)
}

fn compress_impl(
    image: &[u8],
    scheme: &Scheme<'_>,
    compression: &bald_debug_compress::reuse::Cache<'_>,
) -> Result<Option<Vec<u8>>> {
    if image.len() < 0x34 || image[..4] != *b"\x7fELF" {
        bail!("relocatable output is not an ELF file");
    }
    let format = Format {
        class64: image[4] == 2,
        big_endian: image[5] == 2,
    };
    let word = format.word();
    let fields = if format.class64 { SHDR64 } else { SHDR32 };
    let (shoff_at, shentsize_at) = if format.class64 {
        (0x28, 0x3a)
    } else {
        (0x20, 0x2e)
    };
    let shoff = format.read(image, shoff_at, word)? as usize;
    let entsize = format.read(image, shentsize_at, 2)? as usize;
    let mut count = format.read(image, shentsize_at + 2, 2)? as usize;
    let mut strndx = format.read(image, shentsize_at + 4, 2)? as usize;
    if count == 0 {
        count = format.read(image, shoff + fields[4], word)? as usize;
    }
    if strndx == usize::from(SHN_XINDEX) {
        strndx = format.read(image, shoff + fields[5], 4)? as usize;
    }
    let header = |index: usize| -> Result<Section> {
        let at = shoff + index * entsize;
        Ok(Section {
            name: format.read(image, at + fields[0], 4)? as u32,
            kind: format.read(image, at + fields[1], 4)? as u32,
            flags: format.read(image, at + fields[2], word)?,
            offset: format.read(image, at + fields[3], word)?,
            size: format.read(image, at + fields[4], word)?,
            align: format.read(image, at + fields[6], word)?,
        })
    };
    let sections = (0..count).map(header).collect::<Result<Vec<_>>>()?;
    let strtab = sections.get(strndx).context("missing section-name table")?;
    let names = image
        .get(strtab.offset as usize..(strtab.offset + strtab.size) as usize)
        .context("section-name table is out of range")?;
    let name_of = |section: &Section| {
        let start = names.get(section.name as usize..).unwrap_or_default();
        &start[..start.iter().position(|&b| b == 0).unwrap_or(start.len())]
    };
    let contents = |section: &Section| -> Result<&[u8]> {
        image
            .get(section.offset as usize..(section.offset + section.size) as usize)
            .context("section contents are out of range")
    };
    let eligible = |index: usize, section: &Section| {
        index != 0
            && section.kind == SHT_PROGBITS
            && section.flags & (SHF_ALLOC | SHF_COMPRESSED) == 0
            && section.size != 0
    };
    if !sections
        .iter()
        .enumerate()
        .any(|(i, section)| eligible(i, section))
    {
        return Ok(None);
    }
    // Each section's replacement bytes, compressed in parallel.
    let compressed: Vec<Option<Vec<u8>>> = sections
        .par_iter()
        .enumerate()
        .map(|(index, section)| -> Result<Option<Vec<u8>>> {
            if !eligible(index, section) {
                return Ok(None);
            }
            let Some(ch_type) = scheme(name_of(section)) else {
                return Ok(None);
            };
            let data = contents(section)?;
            let stream = if ch_type == bald_elf_types::ELFCOMPRESS_ZSTD {
                compression.zstd(data)
            } else {
                compression.zlib(data, ZLIB_LEVEL)
            };
            // Elf64_Chdr: type, reserved, size, alignment; Elf32_Chdr has
            // no reserved word.
            let chdr = if format.class64 { 24 } else { 12 };
            let mut blob = vec![0u8; chdr];
            format.write(&mut blob, 0, 4, u64::from(ch_type));
            format.write(&mut blob, chdr - 2 * word, word, section.size);
            format.write(&mut blob, chdr - word, word, section.align);
            blob.extend_from_slice(&stream);
            Ok(((blob.len() as u64) < section.size).then_some(blob))
        })
        .collect::<Result<_>>()?;
    if compressed.iter().all(Option::is_none) {
        return Ok(None);
    }
    // Lay the file out again: the header, every section's bytes in their
    // original order and alignment, then the section headers.
    let ehdr = if format.class64 { 64 } else { 52 };
    let mut order: Vec<usize> = (1..count)
        .filter(|&i| sections[i].kind != SHT_NOBITS)
        .collect();
    order.sort_by_key(|&i| sections[i].offset);
    let mut out = image[..ehdr].to_vec();
    let mut offsets: Vec<u64> = sections.iter().map(|s| s.offset).collect();
    let mut sizes: Vec<u64> = sections.iter().map(|s| s.size).collect();
    for index in order {
        let section = &sections[index];
        let align = (section.align.max(1)) as usize;
        out.resize(out.len().next_multiple_of(align), 0);
        offsets[index] = out.len() as u64;
        match &compressed[index] {
            Some(blob) => {
                sizes[index] = blob.len() as u64;
                out.extend_from_slice(blob);
            }
            None => out.extend_from_slice(contents(section)?),
        }
    }
    out.resize(out.len().next_multiple_of(word), 0);
    let new_shoff = out.len();
    out.extend_from_slice(
        image
            .get(shoff..shoff + count * entsize)
            .context("section headers are out of range")?,
    );
    format.write(&mut out, shoff_at, word, new_shoff as u64);
    for (index, section) in sections.iter().enumerate().skip(1) {
        let at = new_shoff + index * entsize;
        if section.kind != SHT_NOBITS {
            format.write(&mut out, at + fields[3], word, offsets[index]);
        }
        if compressed[index].is_some() {
            format.write(
                &mut out,
                at + fields[2],
                word,
                section.flags | SHF_COMPRESSED,
            );
            format.write(&mut out, at + fields[4], word, sizes[index]);
        }
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ineligible_sections_keep_name_validation_and_never_call_the_scheme() {
        use bald_input_cache_state::CacheHandles;
        for class64 in [false, true] {
            for big_endian in [false, true] {
                let format = Format {
                    class64,
                    big_endian,
                };
                let (ehdr, entsize, shoff_at, counts_at, fields) = if class64 {
                    (64, 64, 40, 58, SHDR64)
                } else {
                    (52, 40, 32, 46, SHDR32)
                };
                let names = ehdr + entsize * 3;
                for (kind, flags, size) in [
                    (SHT_NOBITS, 0, 1),
                    (SHT_PROGBITS, SHF_ALLOC, 1),
                    (SHT_PROGBITS, SHF_COMPRESSED, 1),
                    (SHT_PROGBITS, 0, 0),
                ] {
                    let mut image = vec![0; names + 1];
                    image[..6].copy_from_slice(&[
                        0x7f,
                        b'E',
                        b'L',
                        b'F',
                        if class64 { 2 } else { 1 },
                        if big_endian { 2 } else { 1 },
                    ]);
                    format.write(&mut image, shoff_at, format.word(), ehdr as u64);
                    format.write(&mut image, counts_at, 2, entsize as u64);
                    format.write(&mut image, counts_at + 2, 2, 3);
                    format.write(&mut image, counts_at + 4, 2, 1);
                    // The null entry stays ineligible even if its raw fields look compressible.
                    format.write(&mut image, ehdr + fields[1], 4, u64::from(SHT_PROGBITS));
                    format.write(&mut image, ehdr + fields[4], format.word(), 1);
                    let strings = ehdr + entsize;
                    format.write(&mut image, strings + fields[1], 4, 3);
                    format.write(&mut image, strings + fields[3], format.word(), names as u64);
                    format.write(&mut image, strings + fields[4], format.word(), 1);
                    let at = ehdr + 2 * entsize;
                    format.write(&mut image, at + fields[1], 4, u64::from(kind));
                    format.write(&mut image, at + fields[2], format.word(), flags);
                    format.write(&mut image, at + fields[3], format.word(), names as u64 + 1);
                    format.write(&mut image, at + fields[4], format.word(), size);
                    let scheme =
                        |_: &[u8]| -> Option<u32> { panic!("ineligible section reached scheme") };
                    let cache = (CacheHandles::new(None).commit().read(), false, false);
                    assert!(cached(&image, &scheme, cache).unwrap().is_none());
                    image.pop();
                    assert_eq!(
                        cached(&image, &scheme, cache).unwrap_err().to_string(),
                        "section-name table is out of range"
                    );
                }
            }
        }
    }

    #[test]
    fn fixed_width_fields_match_the_original_fold_at_unaligned_and_truncated_offsets() {
        let bytes: Vec<_> = (0..48).map(|i| (i * 37 + 11) as u8).collect();
        for class64 in [false, true] {
            for big_endian in [false, true] {
                let format = Format {
                    class64,
                    big_endian,
                };
                for length in 0..=bytes.len() {
                    let input = &bytes[..length];
                    for offset in 0..=length + 1 {
                        for width in 0..=16 {
                            let expected = input.get(offset..offset + width).map(|field| {
                                let mut value = 0u64;
                                for i in 0..width {
                                    let byte = if big_endian {
                                        field[i]
                                    } else {
                                        field[width - 1 - i]
                                    };
                                    value = (value << 8) | u64::from(byte);
                                }
                                value
                            });
                            let actual = format.read(input, offset, width);
                            assert_eq!(
                                actual.as_ref().ok().copied(),
                                expected,
                                "class64={class64}, big={big_endian}, length={length}, offset={offset}, width={width}"
                            );
                            if let Err(error) = actual {
                                assert_eq!(error.to_string(), "relocatable output is truncated");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn fields_round_trip_in_both_byte_orders() {
        for big_endian in [false, true] {
            let format = Format {
                class64: true,
                big_endian,
            };
            let mut bytes = [0u8; 8];
            format.write(&mut bytes, 0, 8, 0x0102_0304_0506_0708);
            assert_eq!(format.read(&bytes, 0, 8).unwrap(), 0x0102_0304_0506_0708);
            assert_eq!(bytes[0], if big_endian { 1 } else { 8 });
        }
    }
}
