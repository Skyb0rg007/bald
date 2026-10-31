use super::{Attr, Entry, Index, Name};
use anyhow::{Context, Result, bail, ensure};
use bald_binary_read::endian::Endian;
use bald_dwarf_read::Reader;
use bald_error::implementation::integer_context as int_context;
use rustc_hash::FxHashMap;

#[derive(Clone)]
struct Abbrev {
    tag: u64,
    attrs: Vec<(u64, u64)>,
    implicit_cu: bool,
}

fn take<'a>(reader: &mut Reader<'a>, count: usize) -> Result<&'a [u8]> {
    reader
        .bytes
        .take(count)
        .context("truncated .debug_names table")
}

fn words<'a>(reader: &mut Reader<'a>, count: u32) -> Result<&'a [[u8; 4]]> {
    let count = count as usize;
    ensure!(
        count <= reader.left() / 4,
        ".debug_names count exceeds its unit"
    );
    // The division check also proves the multiplication cannot overflow.
    Ok(take(reader, count * 4)?.as_chunks::<4>().0)
}

fn word(bytes: &[u8; 4], endian: Endian) -> u32 {
    match endian {
        Endian::Little => u32::from_le_bytes(*bytes),
        Endian::Big => u32::from_be_bytes(*bytes),
    }
}

fn abbrevs(bytes: &[u8]) -> Result<FxHashMap<u64, Abbrev>> {
    let mut reader = Reader::new(bytes);
    let mut result = FxHashMap::default();
    loop {
        let code = reader.uleb()?;
        if code == 0 {
            break;
        }
        let tag = reader.uleb()?;
        let mut attrs = Vec::new();
        loop {
            let (index, form) = (reader.uleb()?, reader.uleb()?);
            if index == 0 && form == 0 {
                break;
            }
            ensure!(index != 0 && form != 0, "invalid .debug_names abbreviation");
            ensure!(
                index != 4 || matches!(form, 0x13 | 0x19),
                "invalid .debug_names parent form"
            );
            attrs.push((index, form));
        }
        let implicit_cu = !attrs.iter().any(|&(index, _)| index == 1);
        ensure!(
            result
                .insert(
                    code,
                    Abbrev {
                        tag,
                        attrs,
                        implicit_cu
                    }
                )
                .is_none(),
            "duplicate .debug_names abbreviation"
        );
    }
    Ok(result)
}

fn value(reader: &mut Reader<'_>, form: u64) -> Result<u64> {
    Ok(match form {
        0x0b | 0x11 => u64::from(reader.u8()?),
        0x05 | 0x12 => u64::from(reader.u16()?),
        0x06 | 0x13 => u64::from(reader.u32()?),
        0x07 | 0x14 => reader.u64()?,
        0x0f => reader.uleb()?,
        0x19 => 1,
        _ => bail!("--debug-names: unsupported abbreviation form {form:#x}"),
    })
}

// Fold the same case-insensitive DJB polynomial four bytes at a time,
// shortening the dependency chain without changing arithmetic modulo 2^32.
fn ascii_hash(bytes: &[u8]) -> u32 {
    let mut hash = 5381u32;
    let (groups, tail) = bytes.as_chunks::<4>();
    for &[a, b, c, d] in groups {
        let first = u32::from(a.to_ascii_lowercase()) * 33 + u32::from(b.to_ascii_lowercase());
        let second = u32::from(c.to_ascii_lowercase()) * 33 + u32::from(d.to_ascii_lowercase());
        hash = hash
            .wrapping_mul(1_185_921)
            .wrapping_add(first * 1_089 + second);
    }
    for &byte in tail {
        hash = hash
            .wrapping_mul(33)
            .wrapping_add(u32::from(byte.to_ascii_lowercase()));
    }
    hash
}

pub(super) fn unit<'a>(
    out: &mut Index<'a>,
    reader: &mut Reader<'_>,
    strings: &'a [u8],
    ordinal: usize,
) -> Result<()> {
    ensure!(
        reader.u16()? == 5 && reader.u16()? == 0,
        "--debug-names: unsupported version or padding"
    );
    let cu_count = reader.u32()?;
    let local_types = reader.u32()?;
    let foreign_types = reader.u32()?;
    if local_types != 0 || foreign_types != 0 {
        eprintln!("warning: (.debug_names): type units are not implemented");
    }
    let bucket_count = reader.u32()?;
    let name_count = reader.u32()?;
    let abbrev_size = reader.u32()?;
    let augmentation_size = reader.u32()?;
    let augmentation = take(reader, augmentation_size as usize)?;
    if ordinal == 0 {
        out.augmentation = augmentation.to_vec();
    } else if out.augmentation != augmentation {
        out.augmentation.clear();
    }
    let base_cu = u32::try_from(out.units.len())
        .map_err(|e| int_context(e, "too many .debug_names compilation units"))?;
    let endian = reader.endian;
    out.units.extend(
        words(reader, cu_count)?
            .iter()
            .map(|bytes| word(bytes, endian)),
    );
    words(reader, local_types)?;
    take(reader, foreign_types as usize * 8)?;
    let buckets = words(reader, bucket_count)?;
    ensure!(
        buckets
            .iter()
            .all(|bytes| word(bytes, endian) <= name_count),
        "invalid .debug_names bucket index"
    );
    let hashes = if bucket_count == 0 {
        &[][..]
    } else {
        words(reader, name_count)?
    };
    let string_offsets = words(reader, name_count)?;
    let entry_offsets = words(reader, name_count)?;
    let abbreviations = abbrevs(take(reader, abbrev_size as usize)?)?;
    let pool = take(reader, reader.left())?;
    let mut by_offset = FxHashMap::default();
    let mut parents = Vec::new();
    for (row, (string, offset)) in string_offsets.iter().zip(entry_offsets).enumerate() {
        let string = word(string, endian);
        let offset = word(offset, endian);
        let tail = strings
            .get(string as usize..)
            .context(".debug_names string offset exceeds .debug_str")?;
        // Empty and one-byte names avoid the library call; longer names use
        // the existing bounded byte-search dispatch.
        let length = match tail {
            [0, ..] => Some(0),
            [_, 0, ..] => Some(1),
            _ => bald_byte_search::find(0, tail),
        }
        .context("unterminated .debug_names string")?;
        let bytes = &tail[..length];
        let hash = if bytes.is_ascii() {
            ascii_hash(bytes)
        } else {
            word(
                hashes.get(row).context(
                    "--debug-names: a hashless index with non-ASCII names is unsupported",
                )?,
                endian,
            )
        };
        let name = *out.by_name.entry(bytes).or_insert_with(|| {
            let index = out.names.len();
            out.names.push(Name {
                bytes,
                string,
                hash,
                entries: Vec::new(),
            });
            index
        });
        ensure!(
            out.names[name].hash == hash,
            "inconsistent .debug_names hashes for the same name"
        );
        let mut entry = Reader::at(pool, offset as usize)?.with_endian(endian);
        loop {
            let offset = entry.bytes.position();
            let code = entry.uleb()?;
            if code == 0 {
                break;
            }
            let abbrev = abbreviations
                .get(&code)
                .context("unknown .debug_names abbreviation")?;
            // The abbreviation determines the exact attribute count, including
            // the CU attribute supplied below for single-CU input indexes.
            let mut attrs =
                Vec::with_capacity(abbrev.attrs.len() + usize::from(abbrev.implicit_cu));
            let mut parent = None;
            let mut cu = None;
            let mut type_unit = false;
            for &(index, form) in &abbrev.attrs {
                let mut value = value(&mut entry, form)?;
                if index == 1 {
                    ensure!(
                        cu.is_none() && value < u64::from(cu_count),
                        "invalid .debug_names compilation-unit index"
                    );
                    value += u64::from(base_cu);
                    cu = Some(value);
                }
                if index == 2 {
                    type_unit = true;
                }
                if index == 4 && form == 0x13 {
                    parent = Some(value as usize);
                }
                attrs.push(Attr { index, form, value });
            }
            if type_unit {
                continue;
            }
            if cu.is_none() {
                ensure!(
                    cu_count == 1,
                    ".debug_names entry has no compilation-unit index"
                );
                attrs.push(Attr {
                    index: 1,
                    form: 0x0b,
                    value: u64::from(base_cu),
                });
            }
            let id = *by_offset.entry(offset).or_insert_with(|| {
                let id = out.entries.len();
                out.entries.push(Entry {
                    tag: abbrev.tag,
                    attrs,
                    parent: None,
                });
                if let Some(parent) = parent {
                    parents.push((id, parent));
                }
                id
            });
            out.names[name].entries.push(id);
        }
    }
    for (entry, parent) in parents {
        out.entries[entry].parent = Some(
            *by_offset
                .get(&parent)
                .context(".debug_names parent does not name an index entry")?,
        );
    }
    Ok(())
}

#[cfg(test)]
mod hash_tests {
    #[test]
    fn folded_hash_matches_every_byte_tail_alignment_and_wrapping() {
        let bytes: Vec<u8> = (0..1024).map(|i| (i * 73 + i / 251) as u8).collect();
        for start in 0..32 {
            let mut expected = 5381u32;
            assert_eq!(super::ascii_hash(&[]), expected);
            for end in start..bytes.len() {
                expected = expected
                    .wrapping_mul(33)
                    .wrapping_add(u32::from(bytes[end].to_ascii_lowercase()));
                assert_eq!(super::ascii_hash(&bytes[start..=end]), expected);
            }
        }
    }
}
