//! Checked section tables of native ELF images in either class and byte order.
#![forbid(unsafe_code)]
use anyhow::{Context, Result};
use bald_elf_abi::Shdr;
use bald_elf_types::{ELF_MAGIC, ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, EV_CURRENT};
pub struct Header {
    pub file_type: u16,
    pub ident: [u8; 16],
    pub machine: u16,
    pub names_index: u16,
}
/// An already-written output's ELF header and section-header table.
pub fn section_table(map: &[u8]) -> Result<(Header, Vec<Shdr>)> {
    let ident = map.get(..16).context("patched output has a truncated ELF header")?;
    anyhow::ensure!(ident[..4] == ELF_MAGIC && ident[6] == EV_CURRENT, "patched output has an invalid ELF header");
    let wide = match ident[4] {
        ELFCLASS64 => true,
        ELFCLASS32 => false,
        _ => anyhow::bail!("invalid ELF class"),
    };
    let be = match ident[5] {
        ELFDATA2LSB => false,
        ELFDATA2MSB => true,
        _ => anyhow::bail!("invalid ELF encoding"),
    };
    let value = |at: usize, width: usize| -> Result<u64> {
        let bytes = map.get(at..at.checked_add(width).context("ELF field overflow")?).context("truncated ELF field")?;
        Ok(if be {
            bytes.iter().fold(0, |v, b| (v << 8) | u64::from(*b))
        } else {
            bytes.iter().rev().fold(0, |v, b| (v << 8) | u64::from(*b))
        })
    };
    let word = if wide { 8 } else { 4 };
    let shoff = usize::try_from(value(if wide { 40 } else { 32 }, word)?)?;
    let entsize = value(if wide { 58 } else { 46 }, 2)? as usize;
    let count = value(if wide { 60 } else { 48 }, 2)? as usize;
    let shstr = value(if wide { 62 } else { 50 }, 2)? as u16;
    anyhow::ensure!(shoff != 0 && entsize == if wide { 64 } else { 40 }, "invalid section header table");
    let section = |i: usize| -> Result<Shdr> {
        let at = shoff
            .checked_add(i.checked_mul(entsize).context("section table overflow")?)
            .context("section table overflow")?;
        let _header = map
            .get(at..at.checked_add(entsize).context("section header overflow")?)
            .context("truncated section header")?;
        let field = |offset, size| value(at + offset, size);
        Ok(Shdr {
            sh_name: field(0, 4)? as u32,
            sh_type: field(4, 4)? as u32,
            sh_flags: field(8, word)?,
            sh_addr: field(if wide { 16 } else { 12 }, word)?,
            sh_offset: field(if wide { 24 } else { 16 }, word)?,
            sh_size: field(if wide { 32 } else { 20 }, word)?,
            sh_link: field(if wide { 40 } else { 24 }, 4)? as u32,
            sh_info: field(if wide { 44 } else { 28 }, 4)? as u32,
            sh_addralign: field(if wide { 48 } else { 32 }, word)?,
            sh_entsize: field(if wide { 56 } else { 36 }, word)?,
        })
    };
    let count = if count == 0 { usize::try_from(section(0)?.sh_size)? } else { count };
    anyhow::ensure!(count > 0 && count <= map.len().saturating_sub(shoff) / entsize, "invalid ELF section count");
    let header = Header {
        file_type: value(16, 2)? as u16,
        ident: ident.try_into()?,
        machine: value(18, 2)? as u16,
        names_index: shstr,
    };
    Ok((header, (0..count).map(section).collect::<Result<_>>()?))
}

/// Whether an ELF object names its own FILE local, which an output keeps in
/// place of a name synthesized from the object's path or member name.
/// `None` when its symbol table is unreadable.
pub fn names_own_file(data: &[u8]) -> Option<bool> {
    let (header, sections) = section_table(data).ok()?;
    let wide = header.ident[4] == ELFCLASS64;
    let symtab = sections.iter().find(|s| s.sh_type == bald_elf_types::SHT_SYMTAB)?;
    let (width, info) = if wide { (24, 4) } else { (16, 12) };
    let start = usize::try_from(symtab.sh_offset).ok()?;
    let locals = usize::try_from(symtab.sh_info).ok()?;
    let table = data.get(start..start.checked_add(locals.checked_mul(width)?)?)?;
    Some(table.chunks_exact(width).any(|row| row[info] & 0xf == bald_elf_types::STT_FILE))
}
