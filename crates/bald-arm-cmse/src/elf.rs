//! The little-endian ELF32 reading and writing CMSE needs: symbol tables
//! of an image or import library, and small relocatable objects.

use anyhow::{Result, bail};
use bald_elf_abi::Sym;

pub(crate) struct File<'a> {
    bytes: &'a [u8],
    sections: Vec<[u32; 10]>,
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16> {
    match bytes.get(at..at + 2) {
        Some(b) => Ok(u16::from_le_bytes([b[0], b[1]])),
        None => bail!("truncated ELF file"),
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    match bytes.get(at..at + 4) {
        Some(b) => Ok(u32::from_le_bytes(b.try_into().unwrap())),
        None => bail!("truncated ELF file"),
    }
}

impl<'a> File<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self> {
        if !bytes.starts_with(b"\x7fELF\x01\x01") || u16_at(bytes, 18)? != 40 {
            bail!("not a little-endian 32-bit ARM ELF file");
        }
        let (shoff, count) = (u32_at(bytes, 32)? as usize, u16_at(bytes, 48)? as usize);
        let mut sections = Vec::with_capacity(count);
        for k in 0..count {
            let mut header = [0u32; 10];
            for (field, value) in header.iter_mut().enumerate() {
                *value = u32_at(bytes, shoff + k * 40 + field * 4)?;
            }
            sections.push(header);
        }
        Ok(Self { bytes, sections })
    }

    pub(crate) fn flags(&self) -> u32 {
        u32_at(self.bytes, 36).unwrap_or(0x0500_0000)
    }

    fn contents(&self, header: &[u32; 10]) -> Result<&'a [u8]> {
        let (offset, size) = (header[4] as usize, header[5] as usize);
        self.bytes
            .get(offset..offset + size)
            .ok_or_else(|| anyhow::anyhow!("truncated ELF section"))
    }

    fn name(strings: &'a [u8], at: u32) -> &'a [u8] {
        let tail = strings.get(at as usize..).unwrap_or_default();
        &tail[..tail.iter().position(|&b| b == 0).unwrap_or(tail.len())]
    }

    /// The global symbols of `.symtab`.
    pub(crate) fn symbols(&self) -> Result<Vec<(&'a [u8], Sym)>> {
        const SHT_SYMTAB: u32 = 2;
        let Some(symtab) = self.sections.iter().find(|h| h[1] == SHT_SYMTAB) else {
            bail!("no symbol table");
        };
        let strings = self.contents(
            self.sections
                .get(symtab[6] as usize)
                .ok_or_else(|| anyhow::anyhow!("bad symbol string table"))?,
        )?;
        let data = self.contents(symtab)?;
        let mut symbols = Vec::new();
        for (k, raw) in data.as_chunks::<16>().0.iter().enumerate() {
            if k < symtab[7] as usize {
                continue;
            }
            let sym = Sym {
                st_name: u32_at(raw, 0)?,
                st_value: u32_at(raw, 4)?.into(),
                st_size: u32_at(raw, 8)?.into(),
                st_info: raw[12],
                st_other: raw[13],
                st_shndx: u16_at(raw, 14)?,
            };
            symbols.push((Self::name(strings, sym.st_name), sym));
        }
        Ok(symbols)
    }

    pub(crate) fn section_address(&self, wanted: &[u8]) -> Result<Option<u64>> {
        let index = u16_at(self.bytes, 50)? as usize;
        let Some(names) = self.sections.get(index) else {
            return Ok(None);
        };
        let names = self.contents(names)?;
        Ok(self
            .sections
            .iter()
            .find(|h| Self::name(names, h[0]) == wanted)
            .map(|h| u64::from(h[3])))
    }
}

/// Symbols being written, with their string table.
#[derive(Default)]
pub(crate) struct Symbols {
    entries: Vec<[u32; 4]>,
    strings: Vec<u8>,
}

impl Symbols {
    pub(crate) fn len(&self) -> usize {
        self.entries.len() + 1
    }

    fn name(&mut self, name: &[u8]) -> u32 {
        if name.is_empty() {
            return 0;
        }
        if self.strings.is_empty() {
            self.strings.push(0);
        }
        let at = self.strings.len() as u32;
        self.strings.extend_from_slice(name);
        self.strings.push(0);
        at
    }

    /// A local symbol of type `kind`.
    pub(crate) fn push(&mut self, name: &[u8], kind: u8, shndx: u16, value: u64, size: u64) {
        self.push_bound(name, kind, shndx, value, size);
    }

    pub(crate) fn push_global(&mut self, name: &[u8], kind: u8, shndx: u16, value: u64, size: u64) {
        self.push_bound(name, 1 << 4 | kind, shndx, value, size);
    }

    pub(crate) fn push_bound(&mut self, name: &[u8], info: u8, shndx: u16, value: u64, size: u64) {
        let name = self.name(name);
        self.entries.push([
            name,
            value as u32,
            size as u32,
            u32::from(info) | u32::from(shndx) << 16,
        ]);
    }

    fn table(&self) -> Vec<u8> {
        let mut out = vec![0u8; 16];
        for entry in &self.entries {
            out.extend_from_slice(&entry[0].to_le_bytes());
            out.extend_from_slice(&entry[1].to_le_bytes());
            out.extend_from_slice(&entry[2].to_le_bytes());
            out.push(entry[3] as u8);
            out.push(0);
            out.extend_from_slice(&((entry[3] >> 16) as u16).to_le_bytes());
        }
        out
    }

    fn strings(&self) -> Vec<u8> {
        if self.strings.is_empty() {
            vec![0]
        } else {
            self.strings.clone()
        }
    }
}

/// One section to write: name, type, flags, contents, link, info, align,
/// entry size.
struct Section<'a> {
    name: &'a str,
    kind: u32,
    flags: u32,
    data: &'a [u8],
    link: u32,
    info: u32,
    align: u32,
    entsize: u32,
}

fn write(flags: u32, sections: &[Section<'_>]) -> Vec<u8> {
    let mut names = vec![0u8];
    let mut name_at = Vec::new();
    for section in sections {
        name_at.push(names.len() as u32);
        names.extend_from_slice(section.name.as_bytes());
        names.push(0);
    }
    name_at.push(names.len() as u32);
    names.extend_from_slice(b".shstrtab\0");
    let mut out = vec![0u8; 52];
    let mut offsets = Vec::new();
    for data in sections.iter().map(|s| s.data).chain([names.as_slice()]) {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        offsets.push(out.len() as u32);
        out.extend_from_slice(data);
    }
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    let shoff = out.len() as u32;
    out.extend_from_slice(&[0u8; 40]);
    let strtab = Section {
        name: "",
        kind: 3,
        flags: 0,
        data: &names,
        link: 0,
        info: 0,
        align: 1,
        entsize: 0,
    };
    for (k, section) in sections.iter().chain([&strtab]).enumerate() {
        for value in [
            name_at[k],
            section.kind,
            section.flags,
            0,
            offsets[k],
            section.data.len() as u32,
            section.link,
            section.info,
            section.align,
            section.entsize,
        ] {
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
    let count = sections.len() as u16 + 2;
    let header = &mut out[..52];
    header[..16].copy_from_slice(b"\x7fELF\x01\x01\x01\0\0\0\0\0\0\0\0\0");
    header[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    header[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..36].copy_from_slice(&shoff.to_le_bytes());
    header[36..40].copy_from_slice(&flags.to_le_bytes());
    header[40..42].copy_from_slice(&52u16.to_le_bytes());
    header[46..48].copy_from_slice(&40u16.to_le_bytes());
    header[48..50].copy_from_slice(&count.to_le_bytes());
    header[50..52].copy_from_slice(&(count - 1).to_le_bytes());
    out
}

/// A relocatable object of one code section, its REL relocations
/// `(offset, info)` and `symbols`.
pub(crate) fn relocatable(
    code: &[u8],
    relocations: &[(u32, u32)],
    symbols: &Symbols,
    first_global: usize,
) -> Vec<u8> {
    const SHF_ALLOC_EXECINSTR: u32 = 0x2 | 0x4;
    const SHF_INFO_LINK: u32 = 0x40;
    const SHF_GNU_RETAIN: u32 = 0x20_0000;
    let rel: Vec<u8> = relocations
        .iter()
        .flat_map(|&(offset, info)| [offset.to_le_bytes(), info.to_le_bytes()])
        .flatten()
        .collect();
    let (table, strings) = (symbols.table(), symbols.strings());
    write(
        0x0500_0000,
        &[
            Section {
                name: ".gnu.sgstubs",
                kind: 1,
                flags: SHF_ALLOC_EXECINSTR | SHF_GNU_RETAIN,
                data: code,
                link: 0,
                info: 0,
                align: 32,
                entsize: 0,
            },
            Section {
                name: ".rel.gnu.sgstubs",
                kind: 9,
                flags: SHF_INFO_LINK,
                data: &rel,
                link: 3,
                info: 1,
                align: 4,
                entsize: 8,
            },
            Section {
                name: ".symtab",
                kind: 2,
                flags: 0,
                data: &table,
                link: 4,
                info: first_global as u32,
                align: 4,
                entsize: 16,
            },
            Section {
                name: ".strtab",
                kind: 3,
                flags: 0,
                data: &strings,
                link: 0,
                info: 0,
                align: 1,
                entsize: 0,
            },
        ],
    )
}

/// A relocatable object holding only global `symbols`, as GNU ld writes an
/// import library.
pub(crate) fn symbols_only(symbols: &Symbols, flags: u32) -> Vec<u8> {
    let (table, strings) = (symbols.table(), symbols.strings());
    write(
        flags,
        &[
            Section {
                name: ".symtab",
                kind: 2,
                flags: 0,
                data: &table,
                link: 2,
                info: 1,
                align: 4,
                entsize: 16,
            },
            Section {
                name: ".strtab",
                kind: 3,
                flags: 0,
                data: &strings,
                link: 0,
                info: 0,
                align: 1,
                entsize: 0,
            },
        ],
    )
}
