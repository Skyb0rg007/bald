//! Whether a section is still what identical code folding left of it.
use crate::Object;
use bald_elf_types::{
    EM_X86_64, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_PC32, SHF_MERGE, SHF_STRINGS, STT_SECTION,
};

impl Object<'_> {
    /// Whether section `index`, relocated as `new`, is what the image has
    /// where the link folded it (`old`, another section's bytes too). A
    /// field may give another address for a mergeable constant, which a
    /// patch places again and a full link shares, if the constant at the
    /// address the image's field gives is the same: `placed` is where the
    /// patch puts a section, `image` the image's bytes at an address.
    pub fn still_folded<'i>(
        &self,
        index: usize,
        (new, old): (&[u8], &[u8]),
        placed: &dyn Fn(usize) -> Option<u64>,
        image: &dyn Fn(u64, usize) -> Option<&'i [u8]>,
    ) -> bool {
        if new == old {
            return true;
        }
        if new.len() != old.len() || self.elf.header.machine != EM_X86_64 {
            return false;
        }
        let read = |field: &[u8]| field.iter().rev().fold(0u64, |value, &byte| value << 8 | u64::from(byte));
        let mut same = new.to_vec();
        for rela in self.applied_relocations_of(index) {
            let width = match rela.kind {
                R_X86_64_64 => 8,
                R_X86_64_PC32 | R_X86_64_32 | R_X86_64_32S => 4,
                _ => continue,
            };
            let Some(symbol) = self.symbols.get(rela.sym as usize).filter(|symbol| symbol.in_section()) else {
                continue;
            };
            let (at, home) = (rela.offset as usize, symbol.shndx as usize);
            let (Some(now), Some(was)) = (new.get(at..at + width), old.get(at..at + width)) else {
                continue;
            };
            let Some(constants) = self.elf.sections.get(home).filter(|s| s.flags & SHF_MERGE != 0 && s.entsize != 0)
            else {
                continue;
            };
            // A section symbol's addend says which constant, unless the
            // field is relative to its own place.
            let offset = match (symbol.kind() == STT_SECTION, rela.kind == R_X86_64_PC32) {
                (true, true) => continue,
                (true, false) => rela.addend as u64,
                (false, _) => symbol.value,
            };
            let unit = constants.entsize as usize;
            let Some(rest) = self.elf.bytes(home).and_then(|bytes| bytes.get(usize::try_from(offset).ok()?..)) else {
                continue;
            };
            let length = if constants.flags & SHF_STRINGS != 0 {
                match rest.chunks(unit).position(|unit| unit.iter().all(|&byte| byte == 0)) {
                    Some(units) => (units + 1) * unit,
                    None => continue,
                }
            } else {
                unit - offset as usize % unit
            };
            let moved = read(was).wrapping_sub(read(now));
            let moved = if width == 4 { moved as u32 as i32 as i64 as u64 } else { moved };
            let there = placed(home).and_then(|base| image(base.wrapping_add(offset).wrapping_add(moved), length));
            if there.is_some() && there == rest.get(..length) {
                same[at..at + width].copy_from_slice(was);
            }
        }
        same == old
    }
}
