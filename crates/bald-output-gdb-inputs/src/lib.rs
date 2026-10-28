//! GNU pubnames/pubtypes units read directly from relocated inputs.
//!
//! An in-place `--gdb-index` needs only each unit's names and the output
//! `.debug_info` offset of its compilation unit. The latter is the single
//! relocated header field, so the units can be taken from the input sections
//! instead of being written to the output and read back.

#[cfg(test)]
mod tests;

use anyhow::{Context, Result, bail};
use bald_elf_abi::Rela;
use bald_elf_types::{
    Arch, R_AARCH64_ABS32, R_AARCH64_ABS64, R_RISCV_32, R_RISCV_64, R_X86_64_32, R_X86_64_64,
};
use bald_input_types::{FileRef, ObjectFile, SymbolId, SymbolValue};
use bald_layout_bin_names::{
    DebugOutput, SectionDisposition, decompressed_debug_suffix, is_gnu_pubnames_section,
    name_irrelevant_type, section_disposition,
};
use bald_reloc_records::Relocations;
use rayon::prelude::*;

/// One complete unit, including its length field, and the relocated offset of
/// the unit it describes within the output `.debug_info`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PubUnit<'a> {
    pub bytes: &'a [u8],
    pub unit_offset: u64,
}

/// Units in the order the omitted output sections would have contained them.
#[derive(Default)]
pub struct InputPubs<'a> {
    pub names: Vec<PubUnit<'a>>,
    pub types: Vec<PubUnit<'a>>,
}

impl InputPubs<'_> {
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.types.is_empty()
    }
}

/// Collect every pubnames/pubtypes unit that `OmitGnuPubnames` dropped.
pub fn collect<'link>(
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    values: &[&[SymbolValue]],
    symbol_flags: &[&[u8]],
    arch: Arch,
) -> Result<InputPubs<'link>> {
    let per_file = files
        .par_iter()
        .enumerate()
        .map(|(file, obj)| {
            file_units(
                obj,
                discarded.get(file).and_then(Option::as_deref),
                values.get(file).copied().unwrap_or(&[]),
                symbol_flags.get(file).copied().unwrap_or(&[]),
                arch,
            )
        })
        .collect::<Vec<_>>();
    let mut pubs = InputPubs::default();
    for result in per_file {
        let (names, types) = result?;
        pubs.names.extend(names);
        pubs.types.extend(types);
    }
    Ok(pubs)
}

type FileUnits<'link> = (Vec<PubUnit<'link>>, Vec<PubUnit<'link>>);

fn file_units<'link>(
    obj: &ObjectFile<'link>,
    discarded: Option<&[bool]>,
    values: &[SymbolValue],
    flags: &[u8],
    arch: Arch,
) -> Result<FileUnits<'link>> {
    let mut names = Vec::new();
    let mut types = Vec::new();
    for (index, shdr) in obj.sections.iter().enumerate() {
        // The omission policy keeps allocated sections. Cached classes also
        // reject ELF metadata without fetching every cold section header.
        if obj
            .sec_class
            .get(index)
            .is_some_and(|class| class.alloc() || !class.named())
        {
            continue;
        }
        if name_irrelevant_type(shdr.sh_type) || discarded.is_some_and(|mask| mask[index]) {
            continue;
        }
        let raw = obj.section_name(shdr);
        let suffix = decompressed_debug_suffix(obj, index, raw);
        let is_types = match suffix {
            Some(b"gnu_pubnames") => false,
            Some(b"gnu_pubtypes") => true,
            Some(_) => continue,
            None if is_gnu_pubnames_section(raw) => raw == b".debug_gnu_pubtypes",
            None => continue,
        };
        let name: &[u8] = if is_types {
            b".debug_gnu_pubtypes"
        } else {
            b".debug_gnu_pubnames"
        };
        // Exactly the sections that the omission policy dropped from layout.
        if !matches!(
            section_disposition(shdr, name, DebugOutput::Keep, false),
            SectionDisposition::Placed
        ) || !matches!(
            section_disposition(shdr, name, DebugOutput::OmitGnuPubnames, false),
            SectionDisposition::Dropped
        ) {
            continue;
        }
        let bytes = obj.section_bytes(index)?;
        let relas = obj.relas_for(index)?;
        let out = if is_types { &mut types } else { &mut names };
        section_units(obj, bytes, relas, values, flags, arch, out)?;
    }
    Ok((names, types))
}

/// Split one section into units, stopping where the output reader would have
/// stopped: at a zero length or a tail too short to hold a unit header.
fn section_units<'link>(
    obj: &ObjectFile<'link>,
    bytes: &'link [u8],
    relas: &Relocations<'_>,
    values: &[SymbolValue],
    flags: &[u8],
    arch: Arch,
    out: &mut Vec<PubUnit<'link>>,
) -> Result<()> {
    if relas.is_sorted_by_key(|rela| rela.r_offset) {
        read_units::<true>(obj, bytes, relas, values, flags, arch, out)
    } else {
        read_units::<false>(obj, bytes, relas, values, flags, arch, out)
    }
}

fn read_units<'link, const SORTED: bool>(
    obj: &ObjectFile<'link>,
    bytes: &'link [u8],
    relas: &Relocations<'_>,
    values: &[SymbolValue],
    flags: &[u8],
    arch: Arch,
    out: &mut Vec<PubUnit<'link>>,
) -> Result<()> {
    let mut first = 0;
    let mut start = 0usize;
    while bytes.len().saturating_sub(start) >= 14 {
        let word = |at: usize, width: usize| -> Result<u64> {
            let field = bytes
                .get(at..at + width)
                .context("malformed DWARF: truncated pubnames unit header")?;
            let mut raw = [0u8; 8];
            raw[..width].copy_from_slice(field);
            Ok(u64::from_le_bytes(raw))
        };
        let (length, header, width) = match word(start, 4)? {
            0xffff_ffff => (word(start + 4, 8)?, 12, 8),
            length if length >= 0xffff_fff0 => {
                bail!("malformed DWARF: reserved pubnames unit length")
            }
            length => (length, 4, 4),
        };
        if length == 0 {
            break;
        }
        let end = usize::try_from(length)
            .ok()
            .and_then(|length| (start + header).checked_add(length))
            .filter(|&end| end <= bytes.len())
            .context("malformed DWARF: pubnames unit extends past the end of its section")?;
        // The version precedes the `.debug_info` offset.
        let field = start + header + 2;
        let raw = word(field, width)?;
        let unit_offset = match find(relas, SORTED, &mut first, field as u64) {
            Some(rela) => relocated(obj, &rela, values, flags, arch, width)?,
            None => raw,
        };
        out.push(PubUnit {
            bytes: &bytes[start..end],
            unit_offset,
        });
        start = end;
    }
    Ok(())
}

#[inline]
fn find(relas: &Relocations<'_>, sorted: bool, first: &mut usize, offset: u64) -> Option<Rela> {
    if sorted {
        // Unit header fields advance through the section. Keep the first
        // possible relocation instead of restarting a binary search per unit.
        // Do not consume a match: duplicates still resolve to the first row.
        while let Some(rela) = relas.get(*first) {
            if rela.r_offset >= offset {
                return (rela.r_offset == offset).then_some(rela);
            }
            *first += 1;
        }
        None
    } else {
        find_unsorted(relas, offset)
    }
}

#[inline(never)]
fn find_unsorted(relas: &Relocations<'_>, offset: u64) -> Option<Rela> {
    let index = match relas {
        Relocations::Full(rows) => find_position(rows, offset, |row| row.r_offset),
        Relocations::Compact(rows) => find_position(rows, offset, |row| row.decode().r_offset),
    }?;
    relas.get(index)
}

fn find_position<T>(rows: &[T], offset: u64, key: impl Fn(&T) -> u64) -> Option<usize> {
    let (groups, tail) = rows.as_chunks::<4>();
    for (index, group) in groups.iter().enumerate() {
        let matches = u32::from(key(&group[0]) == offset)
            | (u32::from(key(&group[1]) == offset) << 1)
            | (u32::from(key(&group[2]) == offset) << 2)
            | (u32::from(key(&group[3]) == offset) << 3);
        if matches != 0 {
            return Some(index * 4 + matches.trailing_zeros() as usize);
        }
    }
    tail.iter()
        .position(|row| key(row) == offset)
        .map(|index| groups.len() * 4 + index)
}

fn relocated(
    obj: &ObjectFile<'_>,
    rela: &Rela,
    values: &[SymbolValue],
    flags: &[u8],
    arch: Arch,
    width: usize,
) -> Result<u64> {
    let expected = match (arch, width) {
        (Arch::X86_64, 4) => R_X86_64_32,
        (Arch::X86_64, 8) => R_X86_64_64,
        (Arch::Aarch64, 4) => R_AARCH64_ABS32,
        (Arch::Aarch64, 8) => R_AARCH64_ABS64,
        (Arch::Riscv64, 4) => R_RISCV_32,
        (Arch::Riscv64, 8) => R_RISCV_64,
        (Arch::LoongArch64 | Arch::LoongArch32, 4) => bald_elf_loongarch::R_LARCH_32,
        (Arch::LoongArch64, 8) => bald_elf_loongarch::R_LARCH_64,
        _ => bail!("{}: unsupported .debug_gnu_pubnames target", obj.name),
    };
    if rela.rtype() != expected {
        bail!(
            "{}: unsupported relocation {} for a .debug_gnu_pubnames unit offset",
            obj.name,
            bald_elf_reloc_names::rtype_name(arch, rela.rtype())
        );
    }
    let symbol = SymbolId::from_u32(rela.sym()).index();
    let value = values
        .get(symbol)
        .and_then(|value| value.get(*flags.get(symbol)?))
        .with_context(|| format!("{}: undefined symbol in .debug_gnu_pubnames", obj.name))?
        .wrapping_add_signed(rela.r_addend);
    if width == 4 {
        u32::try_from(value)
            .map(u64::from)
            .with_context(|| format!("{}: .debug_gnu_pubnames offset out of range", obj.name))
    } else {
        Ok(value)
    }
}
