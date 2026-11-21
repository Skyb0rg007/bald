//! A RISC-V object without the alignment padding a link trims.
//!
//! Where code asks for an alignment, the assembler cannot know how far a
//! link's relaxation will have moved it: it writes as many `nop`s as the
//! alignment can ever take, with an `R_RISCV_ALIGN` relocation, and every
//! link deletes those that prove too many. How many stay depends on where
//! the padding is in its section alone, which a link places as the
//! section's own alignment asks. So a patch reads such an object as a
//! link leaves it: the padding cut down, what follows moved up, and the
//! symbols and relocations of the section following. Every reference
//! across padding is a relocation's, since the assembler leaves those
//! distances to the link.

use bald_elf_replace_elf::{Elf, RELA_SIZE, Rela, SECTION_SIZE, SYMBOL_SIZE, Symbol};
use bald_elf_types::{
    EM_RISCV, ET_REL, R_RISCV_ALIGN, R_RISCV_NONE, SHT_CREL, SHT_NOBITS, SHT_RELA, SHT_SYMTAB, STT_SECTION,
};
use bald_riscv_encoding::padding_alignment;

/// The ranges deleted from a section, in order: each one's start in the
/// file's section, its length, and how much is deleted before it.
#[derive(Default)]
struct Trims(Vec<(u64, u64, u64)>);

impl Trims {
    fn delete(&mut self, start: u64, length: u64) {
        let gone = self.0.last().map_or(0, |&(_, length, gone)| gone + length);
        self.0.push((start, length, gone));
    }

    /// Where what was at `offset` is with the ranges gone; for what was in
    /// one, where the range was.
    fn map(&self, offset: u64) -> u64 {
        match self.0.partition_point(|&(start, ..)| start <= offset).checked_sub(1).map(|before| self.0[before]) {
            Some((start, length, gone)) if offset - start < length => start - gone,
            Some((_, length, gone)) => offset - gone - length,
            None => offset,
        }
    }

    fn deleted(&self, offset: u64) -> bool {
        let before = self.0.partition_point(|&(start, ..)| start <= offset).checked_sub(1);
        before.is_some_and(|before| offset - self.0[before].0 < self.0[before].1)
    }
}

/// What to cut from the section `code` that the padding records `padding`
/// (each an offset and a length) are of, and the parts of each padding
/// that stay: `None` where all of it stays.
fn plan(code: bald_elf_replace_elf::Section, mut padding: Vec<(u64, i64)>) -> Result<Option<Cut>, String> {
    padding.sort_unstable();
    let (mut trims, mut stays, mut end) = (Trims::default(), Vec::new(), 0);
    for (offset, length) in padding {
        let align = padding_alignment(length, offset, code.size).ok_or("alignment padding is malformed")?;
        if offset < end {
            return Err("alignment paddings overlap".into());
        }
        // Placed as its own alignment asks, or the count is not known.
        if align > code.align.max(1) {
            return Err("a section is less aligned than its padding asks".into());
        }
        let (length, gone) = (length as u64, trims.0.last().map_or(0, |&(_, length, gone)| gone + length));
        let stay = (offset - gone).wrapping_neg() & (align - 1);
        if stay > length {
            return Err("alignment padding is shorter than its alignment may need".into());
        }
        if stay < length {
            trims.delete(offset + stay, length - stay);
        }
        stays.push((offset, stay));
        end = offset + length;
    }
    Ok((!trims.0.is_empty()).then_some((trims, stays)))
}

type Cut = (Trims, Vec<(u64, u64)>);

/// `data` without the alignment padding a link trims, if it is a RISC-V
/// object that has any: a copy as long, each trimmed section shorter in
/// its place. Fails where the padding is not what an assembler writes.
pub(crate) fn trimmed(data: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let Some(elf) = Elf::parse(data).filter(|elf| elf.header.kind == ET_REL && elf.header.machine == EM_RISCV) else {
        return Ok(None);
    };
    let mut cuts: Vec<Option<Cut>> = Vec::new();
    cuts.resize_with(elf.sections.len(), || None);
    for (table, section) in elf.sections.iter().enumerate() {
        if !matches!(section.kind, SHT_RELA | SHT_CREL) {
            continue;
        }
        let padding: Vec<(u64, i64)> = (elf.relas(table).unwrap_or_default().iter())
            .filter(|rela| rela.kind == R_RISCV_ALIGN)
            .map(|rela| (rela.offset, rela.addend))
            .collect();
        if padding.is_empty() {
            continue;
        }
        let target = section.info as usize;
        let code = *elf.sections.get(target).ok_or("a relocation table names no section")?;
        if code.kind == SHT_NOBITS {
            return Err("alignment padding in a section without bytes".into());
        }
        cuts[target] = plan(code, padding)?;
    }
    if cuts.iter().all(Option::is_none) {
        return Ok(None);
    }
    // A compact table's records are not rewritten in place.
    if elf.sections.iter().any(|section| section.kind == SHT_CREL) {
        return Err("alignment padding under compact relocations needs a full link".into());
    }
    let mut out = data.to_vec();
    let header = |index: usize| elf.header.shoff as usize + index * SECTION_SIZE;
    for (index, cut) in cuts.iter().enumerate() {
        let Some((trims, stays)) = cut else {
            continue;
        };
        let mut bytes = elf.bytes(index).ok_or("a trimmed section is malformed")?.to_vec();
        // The padding may mix `nop` and `c.nop`: what stays of it is
        // written anew, as a link writes it.
        for &(offset, stay) in stays {
            let field = &mut bytes[offset as usize..(offset + stay) as usize];
            let (wide, narrow) = field.as_chunks_mut::<4>();
            wide.iter_mut().for_each(|nop| *nop = 0x0000_0013u32.to_le_bytes());
            narrow.iter_mut().zip([1, 0]).for_each(|(byte, nop)| *byte = nop);
        }
        let mut kept = Vec::with_capacity(bytes.len());
        let mut from = 0;
        for &(start, length, _) in &trims.0 {
            kept.extend_from_slice(&bytes[from..start as usize]);
            from = (start + length) as usize;
        }
        kept.extend_from_slice(&bytes[from..]);
        let at = elf.sections[index].offset as usize;
        out[at..at + kept.len()].copy_from_slice(&kept);
        out[header(index) + 32..header(index) + 40].copy_from_slice(&(kept.len() as u64).to_le_bytes());
    }
    let cut = |section: u32| cuts.get(section as usize).and_then(|cut| cut.as_ref()).map(|(trims, _)| trims);
    let symtab = elf.sections.iter().position(|section| section.kind == SHT_SYMTAB);
    let symtab = symtab.ok_or("a changed object has no symbol table")?;
    let symbols = elf.symbols(symtab).ok_or("a changed object's symbols are malformed")?;
    let of = |symbol: &Symbol| cut(symbol.shndx).filter(|_| symbol.in_section());
    for (index, symbol) in symbols.iter().enumerate() {
        if let Some(trims) = of(symbol) {
            let value = trims.map(symbol.value);
            let size = trims.map(symbol.value.saturating_add(symbol.size)) - value;
            let at = elf.sections[symtab].offset as usize + index * SYMBOL_SIZE;
            out[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
            out[at + 16..at + 24].copy_from_slice(&size.to_le_bytes());
        }
    }
    for (table, section) in elf.sections.iter().enumerate().filter(|(_, section)| section.kind == SHT_RELA) {
        let own = cut(section.info);
        for (index, rela) in elf.relas(table).ok_or("a relocation table is malformed")?.into_iter().enumerate() {
            let mut new = rela;
            if let Some(trims) = own {
                if rela.kind == R_RISCV_ALIGN {
                    new = Rela { kind: R_RISCV_NONE, sym: 0, addend: 0, ..rela };
                } else if trims.deleted(rela.offset) {
                    return Err("a relocation is in alignment padding".into());
                }
                new.offset = trims.map(rela.offset);
            }
            // A section's symbol with an addend names a place in the
            // section, which moves with it; another symbol's addend is
            // arithmetic, as in a full link.
            let symbol = symbols.get(rela.sym as usize).filter(|symbol| symbol.kind() == STT_SECTION);
            if let Some((symbol, trims)) = symbol.and_then(|symbol| Some((symbol, of(symbol)?)))
                && let Some(place) = symbol.value.checked_add_signed(new.addend)
            {
                new.addend = trims.map(place).wrapping_sub(trims.map(symbol.value)) as i64;
            }
            if new != rela {
                let at = section.offset as usize + index * RELA_SIZE;
                out[at..at + RELA_SIZE].copy_from_slice(&new.encode());
            }
        }
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests;
