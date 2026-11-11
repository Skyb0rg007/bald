//! A re-placing patch's debug sections: each changed object's contributions
//! appended to the debug sections it adds to, relocated, and its old compile
//! units and address ranges emptied, so a debugger sees one description of
//! each function (`docs/elf-incremental.md`).

pub mod rewrite;

use bald_elf_replace_elf::{u16_at, u32_at};
use bald_elf_replace_object::Object;
use bald_elf_replace_reloc::{Context, Paired, Target};
use bald_elf_types::{
    EM_AARCH64, EM_RISCV, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_NONE, R_AARCH64_TLS_DTPREL64, R_RISCV_32,
    R_RISCV_64, R_RISCV_NONE, R_RISCV_SET_ULEB128, R_RISCV_SUB_ULEB128, R_RISCV_TLS_DTPREL32, R_RISCV_TLS_DTPREL64,
    R_X86_64_32, R_X86_64_64, R_X86_64_DTPOFF32, R_X86_64_DTPOFF64, R_X86_64_NONE, STT_SECTION,
};

/// A thread-local variable's offset in a RISC-V debug location is
/// measured from this far into its block.
const RISCV_DTP_BIAS: u64 = 0x800;

/// The x86-64 relocation type that fills a debug field as `kind` does in
/// an object of `machine`: an address or an offset in a section, of four
/// bytes or eight, or an offset in the thread-local block.
fn field_kind(machine: u16, kind: u32) -> Result<u32, String> {
    let known = match (machine, kind) {
        (EM_AARCH64, R_AARCH64_NONE) | (EM_RISCV, R_RISCV_NONE) => R_X86_64_NONE,
        (EM_AARCH64, R_AARCH64_ABS32) | (EM_RISCV, R_RISCV_32) => R_X86_64_32,
        (EM_AARCH64, R_AARCH64_ABS64) | (EM_RISCV, R_RISCV_64) => R_X86_64_64,
        (EM_AARCH64, R_AARCH64_TLS_DTPREL64) | (EM_RISCV, R_RISCV_TLS_DTPREL64) => R_X86_64_DTPOFF64,
        (EM_RISCV, R_RISCV_TLS_DTPREL32) => R_X86_64_DTPOFF32,
        (EM_AARCH64 | EM_RISCV, other) => return Err(format!("debug relocation type {other} is not re-placed")),
        (_, kind) => kind,
    };
    Ok(known)
}

/// One object's bytes in a debug section: where they start, how many.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contribution {
    pub section: Vec<u8>,
    pub offset: u64,
    pub size: u64,
}

/// The debug sections a patch may change: those whose contributions only
/// their own object's units refer to.
pub fn supported(name: &[u8]) -> bool {
    matches!(
        name,
        b".debug_info"
            | b".debug_abbrev"
            | b".debug_line"
            | b".debug_line_str"
            | b".debug_str"
            | b".debug_ranges"
            | b".debug_rnglists"
            | b".debug_loc"
            | b".debug_loclists"
            | b".debug_aranges"
            | b".debug_str_offsets"
            | b".debug_addr"
            | b".debug_frame"
            | b".debug_macro"
            | b".debug_macinfo"
            | b".debug_gnu_pubnames"
            | b".debug_gnu_pubtypes"
            | b".debug_pubnames"
            | b".debug_pubtypes"
    )
}

/// The value a full link writes for a reference to a discarded section, as
/// `bald-output-apply-routing` chooses it.
pub fn tombstone(section: &[u8], lld: bool) -> u64 {
    u64::from(section == b".debug_ranges" || lld && section == b".debug_loc")
}

/// What a debug relocation's symbol is.
pub enum Resolved {
    /// An address in the patched image.
    Address(u64),
    /// An offset in an output debug section, where its object's
    /// contribution to it starts, plus the symbol's value.
    Offset(u64),
    /// A section the patch dropped.
    Discarded,
}

/// Relocate an object's debug section `index` copied to `bytes`, its symbols
/// resolved by `resolve`. `tls` is the image's thread-local block, which a
/// thread-local variable's location is an offset in.
pub fn relocate(
    object: &Object<'_>,
    index: usize,
    bytes: &mut [u8],
    resolve: &dyn Fn(usize) -> Result<Resolved, String>,
    tls: Option<u64>,
    lld: bool,
    dead_reloc: &[(String, u64)],
) -> Result<(), String> {
    let name = object.section_name(index);
    let relocations = object.relocations_of(index);
    let mut discarded = false;
    let riscv = object.elf.header.machine == EM_RISCV;
    // RISC-V leaves the distance between two labels to the link, as one
    // label set or added and the other subtracted in the same field.
    let context = Context { pie: false, relax: false, lld, thread_pointer: None };
    let (mut paired, mut dead_set) = (Paired::default(), None);
    for rela in &relocations {
        let at = usize::try_from(rela.offset).map_err(|_| "bad debug relocation")?;
        let resolved = resolve(rela.sym as usize)?;
        let mut value = match resolved {
            Resolved::Address(address) | Resolved::Offset(address) => address.wrapping_add(rela.addend as u64),
            Resolved::Discarded => {
                discarded = true;
                dead_reloc
                    .iter()
                    .rev()
                    .find(|(pattern, _)| bald_symbol_pattern::matches_glob(pattern, name))
                    .map_or_else(|| tombstone(name, lld), |(_, value)| *value)
            }
        };
        if riscv && bald_elf_replace_reloc_riscv64::is_difference(rela.kind) {
            let dead = matches!(resolved, Resolved::Discarded);
            // A length set from a dropped section is the value that marks
            // it, whatever would be subtracted.
            if rela.kind == R_RISCV_SUB_ULEB128 && dead_set.take() == Some(rela.offset) {
                continue;
            }
            if rela.kind == R_RISCV_SET_ULEB128 {
                if dead && value > 0x7f {
                    return Err("a dropped section's mark may not fit a debug length".into());
                }
                dead_set = dead.then_some(rela.offset);
                paired.sets.insert(rela.offset, value);
            }
            let target = Target { address: value, ..Target::default() };
            bald_elf_replace_reloc_riscv64::apply(bytes, 0, (rela.kind, rela.offset, 0), &target, &context, &paired)?;
            continue;
        }
        let kind = field_kind(object.elf.header.machine, rela.kind)?;
        let thread_local = matches!(kind, R_X86_64_DTPOFF64 | R_X86_64_DTPOFF32);
        if thread_local && let Resolved::Address(_) = resolved {
            let block = tls.ok_or("a thread-local location without a thread-local block")?;
            value = value.wrapping_sub(block).wrapping_sub(if riscv { RISCV_DTP_BIAS } else { 0 });
        }
        match kind {
            R_X86_64_NONE => {}
            R_X86_64_DTPOFF32 => {
                let value = i32::try_from(value as i64).map_err(|_| "a TLS offset is out of range")?;
                bytes
                    .get_mut(at..at + 4)
                    .ok_or("a debug relocation is outside its section")?
                    .copy_from_slice(&value.to_le_bytes());
            }
            R_X86_64_DTPOFF64 => bytes
                .get_mut(at..at + 8)
                .ok_or("a debug relocation is outside its section")?
                .copy_from_slice(&value.to_le_bytes()),
            R_X86_64_32 => {
                let value = u32::try_from(value).map_err(|_| "a debug offset is out of range")?;
                bytes
                    .get_mut(at..at + 4)
                    .ok_or("a debug relocation is outside its section")?
                    .copy_from_slice(&value.to_le_bytes());
            }
            R_X86_64_64 => bytes
                .get_mut(at..at + 8)
                .ok_or("a debug relocation is outside its section")?
                .copy_from_slice(&value.to_le_bytes()),
            other => return Err(format!("debug relocation type {other} is not re-placed")),
        }
    }
    if discarded
        && !lld
        && name == b".debug_loc"
        && !dead_reloc.iter().any(|(pattern, _)| bald_symbol_pattern::matches_glob(pattern, name))
        && let Some(source) = object.elf.bytes(index)
    {
        let _ = bald_dwarf_read::locations::preserve_live_rows(
            source,
            bytes,
            8,
            false,
            relocations.iter().filter(|r| r.kind != R_X86_64_NONE).map(|r| r.offset),
        );
    }
    Ok(())
}

/// Whether `object`'s symbol `index` names a section, debug or not.
pub fn names_section(object: &Object<'_>, index: usize) -> Option<usize> {
    let symbol = object.symbols.get(index)?;
    (symbol.kind() == STT_SECTION || symbol.in_section()).then_some(symbol.shndx as usize)
}

/// The one-entry abbreviation table an emptied unit uses: code 1, a compile
/// unit with no attributes and no children.
pub const EMPTY_ABBREVIATIONS: [u8; 6] = [1, 0x11, 0, 0, 0, 0];

/// Empty every unit of `info`, a contribution to `.debug_info`: each keeps
/// its length and version, names the table at `abbreviations`, and holds
/// one childless compile-unit entry followed by padding.
pub fn empty_units(info: &mut [u8], abbreviations: u32) -> Result<(), String> {
    let mut at = 0;
    while at + 4 <= info.len() {
        let length = u32_at(info, at).ok_or("a unit is truncated")? as usize;
        if length == 0xffff_ffff {
            return Err("64-bit DWARF is not re-placed".into());
        }
        let end = at + 4 + length;
        if end > info.len() || length < 8 {
            return Err("a unit overruns its contribution".into());
        }
        let version = u16_at(info, at + 4).ok_or("a unit is truncated")?;
        let (abbrev_at, entries) = match version {
            2..=4 => (at + 6, at + 11),
            5 => {
                if !matches!(info[at + 6], 1 | 3) {
                    return Err("split and type units are not re-placed".into());
                }
                (at + 8, at + 12)
            }
            _ => return Err("an unknown DWARF version".into()),
        };
        if entries >= end {
            return Err("a unit is truncated".into());
        }
        info[abbrev_at..abbrev_at + 4].copy_from_slice(&abbreviations.to_le_bytes());
        info[entries] = 1;
        info[entries + 1..end].fill(0);
        at = end;
    }
    Ok(())
}

/// Empty every address-range set of `aranges`, a contribution to
/// `.debug_aranges`: each set's first tuple becomes its terminator.
pub fn empty_ranges(aranges: &mut [u8]) -> Result<(), String> {
    let mut at = 0;
    while at + 4 <= aranges.len() {
        let length = u32_at(aranges, at).ok_or("a range set is truncated")? as usize;
        if length == 0xffff_ffff {
            return Err("64-bit DWARF is not re-placed".into());
        }
        let end = at + 4 + length;
        if end > aranges.len() || length < 8 {
            return Err("a range set overruns its contribution".into());
        }
        let tuple = 2 * usize::from(aranges[at + 10]).max(1);
        let first = (at + 12).div_ceil(tuple) * tuple;
        aranges[first.min(end)..end].fill(0);
        at = end;
    }
    Ok(())
}

/// Give every frame description of a contribution to `.debug_frame` an
/// empty address range: the code it described went or moved.
pub fn empty_frames(frames: &mut [u8]) -> Result<(), String> {
    let mut at = 0;
    while at + 4 <= frames.len() {
        let length = u32_at(frames, at).ok_or("a frame entry is truncated")? as usize;
        if length == 0xffff_ffff {
            return Err("64-bit DWARF is not re-placed".into());
        }
        let end = at + 4 + length;
        if end > frames.len() || length < 4 {
            return Err("a frame entry overruns its contribution".into());
        }
        // A common information entry's identifier is all ones; a frame
        // description has its entry's offset there, then where its code
        // starts and how long it is.
        if u32_at(frames, at + 4) != Some(u32::MAX) {
            frames
                .get_mut(at + 16..at + 24)
                .filter(|_| at + 24 <= end)
                .ok_or("a frame description is truncated")?
                .fill(0);
        }
        at = end;
    }
    Ok(())
}

/// Empty every name set of a contribution to `.debug_pubnames` and its
/// kin: what follows a set's header becomes its terminator, so that no
/// name leads to a unit the patch emptied.
pub fn empty_names(names: &mut [u8]) -> Result<(), String> {
    let mut at = 0;
    while at + 4 <= names.len() {
        let length = u32_at(names, at).ok_or("a name set is truncated")? as usize;
        if length == 0xffff_ffff {
            return Err("64-bit DWARF is not re-placed".into());
        }
        let end = at + 4 + length;
        if end > names.len() || length < 10 {
            return Err("a name set overruns its contribution".into());
        }
        names[at + 14..end].fill(0);
        at = end;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emptied_frame_descriptions_cover_no_code() {
        // A common entry, then two descriptions of 0x40 and 0x80 bytes.
        let mut frames = vec![12, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 4, 0, 1, 0x78, 0x10, 0, 0, 0];
        for range in [0x40u64, 0x80] {
            frames.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0]);
            frames.extend_from_slice(&0x1000u64.to_le_bytes());
            frames.extend_from_slice(&range.to_le_bytes());
        }
        let before = frames.clone();
        empty_frames(&mut frames).unwrap();
        assert_eq!(frames[..32], before[..32]);
        assert_eq!(frames[32..40], [0; 8]);
        assert_eq!(frames[40..56], before[40..56]);
        assert_eq!(frames[56..64], [0; 8]);
        assert!(empty_frames(&mut frames[..30]).is_err());
    }

    #[test]
    fn an_emptied_name_set_keeps_its_header_and_names_nothing() {
        let mut sets = Vec::new();
        for name in [b"first".as_slice(), b"second_name"] {
            let length = 10 + 4 + 1 + name.len() + 1 + 4;
            sets.extend_from_slice(&(length as u32).to_le_bytes());
            sets.extend_from_slice(&[2, 0, 0x40, 0, 0, 0, 0x80, 0, 0, 0]);
            sets.extend_from_slice(&[0x2a, 0, 0, 0, 0x30]);
            sets.extend_from_slice(name);
            sets.extend_from_slice(&[0, 0, 0, 0, 0]);
        }
        let before = sets.clone();
        empty_names(&mut sets).unwrap();
        assert_eq!(sets[..14], before[..14]);
        assert!(sets[14..before.len() / 2 - 3].iter().all(|&byte| byte == 0));
        assert_eq!(u32_at(&sets, 14), Some(0));
        assert!(empty_names(&mut sets[..20]).is_err());
    }

    #[test]
    fn emptied_units_keep_their_length() {
        // A DWARF 4 unit: length 12, version 4, abbrev 0, address size 8,
        // then entries.
        let mut info = vec![12, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 5, 6, 7, 8, 9];
        empty_units(&mut info, 0x40).unwrap();
        assert_eq!(info, [12, 0, 0, 0, 4, 0, 0x40, 0, 0, 0, 8, 1, 0, 0, 0, 0]);
    }

    #[test]
    fn emptied_range_sets_end_at_once() {
        let mut set = vec![0u8; 4 + 44];
        set[0] = 44;
        set[4] = 2;
        set[10] = 8;
        for (i, byte) in set.iter_mut().enumerate().skip(16) {
            *byte = i as u8;
        }
        empty_ranges(&mut set).unwrap();
        assert!(set[16..].iter().all(|&b| b == 0));
        assert_eq!(set[10], 8);
    }
}
