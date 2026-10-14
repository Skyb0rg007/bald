//! The ELF64 section-header table as the output rewriters
//! (`--separate-debug-file`, `--gdb-index`) read and write it: a
//! little-endian image's headers and section names, with the extended
//! numbering an output of 0xff00 sections or more uses.

use anyhow::{Context, Result, bail};
use bald_binary_read::{array_end, read_u16_le, read_u32_le, read_u64_le, slice_u64};
use bald_elf_types::{
    SHN_LORESERVE, SHN_XINDEX, SHT_NOBITS, SHT_NULL, SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB,
};

pub const EHDR_SIZE: usize = 64;
pub const PHDR_SIZE: usize = 56;
pub const SHDR_SIZE: usize = 64;

/// One section header, with its name read out of the name table.
pub struct Shdr {
    pub name: Vec<u8>,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
}

/// The parts of a program header the rewriter adjusts.
pub struct Phdr {
    pub p_offset: u64,
    pub p_filesz: u64,
}

/// An image's headers, as `parse` reads them.
pub struct Image {
    pub ehdr: Vec<u8>,
    pub phdrs: Vec<Phdr>,
    pub shdrs: Vec<Shdr>,
    /// The section-name table, which a rewrite replaces.
    pub shstrndx: usize,
}

/// Read an image's headers and section names, checking every index and
/// range they hold.
pub fn parse(data: &[u8]) -> Result<Image> {
    if data.len() < EHDR_SIZE || &data[..4] != b"\x7fELF" || data[4] != 2 || data[5] != 1 {
        bail!("--separate-debug-file: the output is not a little-endian 64-bit ELF image");
    }
    let e_phoff = usize::try_from(read_u64_le(data, 32).context("truncated ELF header")?)
        .context("program-header offset does not fit this host")?;
    let e_shoff = usize::try_from(read_u64_le(data, 40).context("truncated ELF header")?)
        .context("section-header offset does not fit this host")?;
    let e_phentsize = usize::from(read_u16_le(data, 54).context("truncated ELF header")?);
    let e_phnum = usize::from(read_u16_le(data, 56).context("truncated ELF header")?);
    let e_shentsize = usize::from(read_u16_le(data, 58).context("truncated ELF header")?);
    let e_shnum = read_u16_le(data, 60).context("truncated ELF header")?;
    let e_shstrndx = read_u16_le(data, 62).context("truncated ELF header")?;
    if e_shoff == 0 {
        bail!("--separate-debug-file: the output has no section headers");
    }
    if e_shentsize != SHDR_SIZE || (e_phnum != 0 && e_phentsize != PHDR_SIZE) {
        bail!("--separate-debug-file: unexpected header sizes in the output");
    }
    // Extended numbering: past 0xff00 sections, section 0's sh_size holds
    // the count and its sh_link the name table's index.
    let first = |at: usize| {
        let at = e_shoff.checked_add(at)?;
        Some((read_u64_le(data, at), read_u32_le(data, at)))
    };
    let e_shnum = match e_shnum {
        0 => first(32)
            .and_then(|(size, _)| usize::try_from(size?).ok())
            .context("--separate-debug-file: truncated section-header table")?,
        count => usize::from(count),
    };
    let e_shstrndx = match e_shstrndx {
        SHN_XINDEX => first(40)
            .and_then(|(_, link)| usize::try_from(link?).ok())
            .context("--separate-debug-file: truncated section-header table")?,
        index => usize::from(index),
    };
    if e_shnum == 0 {
        bail!("--separate-debug-file: the output has no section headers");
    }
    array_end(data, e_phoff, e_phnum, PHDR_SIZE)
        .context("--separate-debug-file: truncated program-header table")?;
    array_end(data, e_shoff, e_shnum, SHDR_SIZE)
        .context("--separate-debug-file: truncated section-header table")?;
    if e_shstrndx >= e_shnum {
        bail!("--separate-debug-file: invalid section-name table index");
    }
    let phdrs = (0..e_phnum)
        .map(|i| {
            let o = e_phoff + i * PHDR_SIZE;
            Ok(Phdr {
                p_offset: read_u64_le(data, o + 8).context("truncated program header")?,
                p_filesz: read_u64_le(data, o + 32).context("truncated program header")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // Section names come out of the image's own .shstrtab; the rewriter
    // builds a fresh one, because both files drop sections and one of them
    // adds a name.
    let strtab = {
        let o = e_shoff + e_shstrndx * SHDR_SIZE;
        let off = read_u64_le(data, o + 24).context("truncated section-name header")?;
        let size = read_u64_le(data, o + 32).context("truncated section-name header")?;
        slice_u64(data, off, size).context("section-name table is outside the image")?
    };
    let name_at = |idx: usize| -> Result<Vec<u8>> {
        let tail = strtab
            .get(idx..)
            .context("section name offset is outside the string table")?;
        let length = tail
            .iter()
            .position(|&b| b == 0)
            .context("unterminated section name")?;
        Ok(tail[..length].to_vec())
    };
    let shdrs = (0..e_shnum)
        .map(|i| {
            let o = e_shoff + i * SHDR_SIZE;
            let name_index =
                usize::try_from(read_u32_le(data, o).context("truncated section header")?)
                    .context("section-name offset does not fit this host")?;
            Ok(Shdr {
                name: name_at(name_index)?,
                sh_type: read_u32_le(data, o + 4).context("truncated section header")?,
                sh_flags: read_u64_le(data, o + 8).context("truncated section header")?,
                sh_addr: read_u64_le(data, o + 16).context("truncated section header")?,
                sh_offset: read_u64_le(data, o + 24).context("truncated section header")?,
                sh_size: read_u64_le(data, o + 32).context("truncated section header")?,
                sh_link: read_u32_le(data, o + 40).context("truncated section header")?,
                sh_info: read_u32_le(data, o + 44).context("truncated section header")?,
                sh_addralign: read_u64_le(data, o + 48).context("truncated section header")?,
                sh_entsize: read_u64_le(data, o + 56).context("truncated section header")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    for shdr in &shdrs {
        if shdr.sh_addralign != 0 && !shdr.sh_addralign.is_power_of_two() {
            bail!("--separate-debug-file: section alignment is not a power of two");
        }
        if shdr.sh_link != 0
            && usize::try_from(shdr.sh_link)
                .ok()
                .filter(|&index| index < shdrs.len())
                .is_none()
        {
            bail!("--separate-debug-file: invalid linked-section index");
        }
        if matches!(shdr.sh_type, SHT_RELA | SHT_REL)
            && shdr.sh_info != 0
            && usize::try_from(shdr.sh_info)
                .ok()
                .filter(|&index| index < shdrs.len())
                .is_none()
        {
            bail!("--separate-debug-file: invalid relocation target-section index");
        }
        if !matches!(shdr.sh_type, SHT_NOBITS | SHT_NULL) {
            slice_u64(data, shdr.sh_offset, shdr.sh_size)
                .context("section contents are outside the image")?;
        }
    }
    Ok(Image {
        ehdr: data[..EHDR_SIZE].to_vec(),
        phdrs,
        shdrs,
        shstrndx: e_shstrndx,
    })
}

/// Append one little-endian `Elf64_Shdr`.
#[expect(clippy::too_many_arguments)]
pub fn write_shdr(
    out: &mut Vec<u8>,
    name: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
    entsize: u64,
) {
    out.extend_from_slice(&name.to_le_bytes());
    out.extend_from_slice(&sh_type.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&addr.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&link.to_le_bytes());
    out.extend_from_slice(&info.to_le_bytes());
    out.extend_from_slice(&align.to_le_bytes());
    out.extend_from_slice(&entsize.to_le_bytes());
}

/// Append the headers a rewritten table ends with: the appended section's,
/// if any, then the section-name table's. Each is `(name, offset, size)`.
pub fn write_trailing_shdrs(
    out: &mut Vec<u8>,
    appended: Option<(u32, u64, usize)>,
    (shstrtab_name, shstrtab_offset, shstrtab_len): (u32, u64, usize),
) -> Result<()> {
    if let Some((name, offset, len)) = appended {
        write_shdr(
            out,
            name,
            SHT_PROGBITS,
            0,
            0,
            offset,
            u64::try_from(len).context("ELF extra-section size exceeds u64")?,
            0,
            0,
            4,
            0,
        );
    }
    write_shdr(
        out,
        shstrtab_name,
        SHT_STRTAB,
        0,
        0,
        shstrtab_offset,
        u64::try_from(shstrtab_len).context("ELF section-name table size exceeds u64")?,
        0,
        0,
        1,
        0,
    );
    Ok(())
}

/// How the ELF header and section 0 number a table of `count` headers whose
/// name table is `names`: in `e_shnum` and `e_shstrndx` while they fit
/// below 0xff00, and otherwise in section 0's `sh_size` and `sh_link`.
pub struct Numbering {
    pub e_shnum: u16,
    pub e_shstrndx: u16,
    count: u64,
    names: u32,
}

impl Numbering {
    pub fn new(count: usize, names: usize) -> Result<Self> {
        let count = u64::try_from(count).context("ELF section count exceeds u64")?;
        let names = u32::try_from(names).context("ELF section-name index exceeds u32")?;
        let small = |value: u64| u16::try_from(value).ok().filter(|&v| v < SHN_LORESERVE);
        Ok(Self {
            e_shnum: small(count).unwrap_or(0),
            e_shstrndx: small(u64::from(names)).unwrap_or(SHN_XINDEX),
            count,
            names,
        })
    }

    /// Append section 0's header, which carries what the ELF header could
    /// not.
    pub fn write_null(&self, out: &mut Vec<u8>) {
        let size = if self.e_shnum == 0 { self.count } else { 0 };
        let link = if self.e_shstrndx == SHN_XINDEX {
            self.names
        } else {
            0
        };
        write_shdr(out, 0, SHT_NULL, 0, 0, 0, size, link, 0, 0, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::{Numbering, parse, write_shdr};
    use bald_elf_types::{SHT_NULL, SHT_STRTAB};

    #[test]
    fn extended_numbering_round_trips() {
        let small = Numbering::new(40, 39).unwrap();
        assert_eq!((small.e_shnum, small.e_shstrndx), (40, 39));
        // An image of 0xff01 headers whose last is the name table.
        let count = 0xff01usize;
        let numbering = Numbering::new(count, count - 1).unwrap();
        assert_eq!((numbering.e_shnum, numbering.e_shstrndx), (0, 0xffff));
        let mut elf = vec![0u8; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&numbering.e_shnum.to_le_bytes());
        elf[62..64].copy_from_slice(&numbering.e_shstrndx.to_le_bytes());
        let names = elf.len() as u64;
        elf.extend_from_slice(b"\0.shstrtab\0");
        elf.resize(elf.len().next_multiple_of(8), 0);
        let shoff = elf.len() as u64;
        elf[40..48].copy_from_slice(&shoff.to_le_bytes());
        numbering.write_null(&mut elf);
        for _ in 1..count - 1 {
            write_shdr(&mut elf, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
        }
        write_shdr(&mut elf, 1, SHT_STRTAB, 0, 0, names, 11, 0, 0, 1, 0);
        let image = parse(&elf).unwrap();
        assert_eq!(image.shdrs.len(), count);
        assert_eq!(image.shstrndx, count - 1);
        assert_eq!(image.shdrs[count - 1].name, b".shstrtab");
    }
}
