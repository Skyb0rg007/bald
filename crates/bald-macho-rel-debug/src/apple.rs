//! Merge Apple accelerator hash tables while rebasing their strings and DIEs.
use crate::{base, patch, u32_at};
use anyhow::{Context, Result, ensure};
use bald_macho_core::MachoPlacements;
use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;
use bald_macho_rel_support::OutSect;
use std::collections::BTreeMap;

type Names = BTreeMap<u32, BTreeMap<Vec<u8>, (u32, Vec<Vec<u8>>)>>;
fn width(form: u16) -> Result<usize> {
    match form {
        0x0b => Ok(1),
        0x05 => Ok(2),
        0x06 => Ok(4),
        0x07 => Ok(8),
        _ => anyhow::bail!("unsupported Apple accelerator atom form {form:#x}"),
    }
}
fn word(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(super) fn merge(
    objects: &[MachoObject<'_>],
    place: &MachoPlacements,
    out: &mut [OutSect],
) -> Result<()> {
    for (output_index, output) in out.iter_mut().enumerate() {
        if output.segname != "__DWARF" || !output.sectname.starts_with("__apple_") {
            continue;
        }
        let mut names: Names = BTreeMap::new();
        let mut header = None;
        for (oi, object) in objects.iter().enumerate() {
            for (si, section) in object.sections.iter().enumerate() {
                if place
                    .get(AtomId::from_indices_unchecked(oi, si))
                    .is_none_or(|p| p.out_sec.index() != output_index)
                {
                    continue;
                }
                let source = object.section_bytes(section);
                ensure!(
                    u32_at(source, 0)? == 0x4841_5348 && u32_at(source, 4)? == 1,
                    "unsupported Apple accelerator header"
                );
                let buckets = u32_at(source, 8)? as usize;
                let hashes = u32_at(source, 12)? as usize;
                let header_length = u32_at(source, 16)? as usize;
                let data_header = source
                    .get(20..20 + header_length)
                    .context("truncated Apple accelerator header")?;
                let mut normalized = data_header.to_vec();
                normalized
                    .get_mut(..4)
                    .context("missing Apple DIE base")?
                    .fill(0);
                if let Some(header) = &header {
                    ensure!(
                        header == &normalized,
                        "incompatible Apple accelerator atom schemas"
                    );
                } else {
                    header = Some(normalized);
                }
                let atom_count = u32_at(data_header, 4)? as usize;
                let mut atoms = Vec::new();
                let mut record_size = 0;
                for atom in 0..atom_count {
                    let descriptor = u32_at(data_header, 8 + atom * 4)?;
                    let size = width((descriptor >> 16) as u16)?;
                    atoms.push((descriptor as u16, record_size, size));
                    record_size += size;
                }
                let hash_start = 20 + header_length + buckets * 4;
                let offsets = hash_start + hashes * 4;
                let strings = object
                    .sections
                    .iter()
                    .find(|s| s.segname == "__DWARF" && s.sectname == "__debug_str")
                    .map_or(&[][..], |s| object.section_bytes(s));
                let info_base =
                    base(object, oi, "__debug_info", place) + u64::from(u32_at(data_header, 0)?);
                let string_base = base(object, oi, "__debug_str", place);
                for index in 0..hashes {
                    let hash = u32_at(source, hash_start + index * 4)?;
                    let mut at = u32_at(source, offsets + index * 4)? as usize;
                    loop {
                        let string = u32_at(source, at)?;
                        at += 4;
                        if string == 0 {
                            break;
                        }
                        let name = strings
                            .get(string as usize..)
                            .context("Apple accelerator string outside debug_str")?;
                        let end = name
                            .iter()
                            .position(|&byte| byte == 0)
                            .context("unterminated Apple accelerator name")?;
                        let offset = u32::try_from(u64::from(string) + string_base)?;
                        let entry = names
                            .entry(hash)
                            .or_default()
                            .entry(name[..end].to_vec())
                            .or_insert_with(|| (offset, Vec::new()));
                        let count = u32_at(source, at)? as usize;
                        at += 4;
                        for _ in 0..count {
                            let mut record = source
                                .get(
                                    at..at
                                        .checked_add(record_size)
                                        .context("Apple record overflow")?,
                                )
                                .context("truncated Apple accelerator record")?
                                .to_vec();
                            for &(atom, offset, size) in &atoms {
                                if matches!(atom, 1 | 2) {
                                    patch(&mut record, offset, size, info_base)?;
                                }
                            }
                            entry.1.push(record);
                            at += record_size;
                        }
                    }
                }
            }
        }
        let Some(header) = header else {
            continue;
        };
        let count = u32::try_from(names.len())?;
        let mut bytes = Vec::new();
        for value in [0x4841_5348, 1, 1, count, header.len() as u32] {
            word(&mut bytes, value);
        }
        bytes.extend_from_slice(&header);
        word(&mut bytes, if count == 0 { u32::MAX } else { 0 });
        for &hash in names.keys() {
            word(&mut bytes, hash);
        }
        let offsets = bytes.len();
        bytes.resize(offsets + names.len() * 4, 0);
        for (index, entries) in names.values().enumerate() {
            let offset = u32::try_from(bytes.len())?;
            bytes[offsets + index * 4..offsets + index * 4 + 4]
                .copy_from_slice(&offset.to_le_bytes());
            for (string, records) in entries.values() {
                word(&mut bytes, *string);
                word(&mut bytes, u32::try_from(records.len())?);
                for record in records {
                    bytes.extend_from_slice(record);
                }
            }
            word(&mut bytes, 0);
        }
        ensure!(
            bytes.len() <= output.bytes.len(),
            "merged Apple accelerator exceeds its reservation"
        );
        output.bytes.fill(0);
        output.bytes[..bytes.len()].copy_from_slice(&bytes);
    }
    Ok(())
}
