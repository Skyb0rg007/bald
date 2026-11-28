//! A reader of linked ELF images of either class and byte order: section
//! and program headers, `.symtab` values, `.dynamic` tags and REL/RELA
//! records.

use std::collections::HashMap;
use std::path::Path;

pub const SHT_NOBITS: u32 = 8;
pub const SHT_GROUP: u32 = 17;
pub const SHF_ALLOC: u64 = 2;
pub const SHF_TLS: u64 = 0x400;
pub const PT_TLS: u32 = 7;

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub align: u64,
    pub entsize: u64,
}

#[derive(Clone, Debug)]
pub struct Segment {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub paddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

/// A relocation record: where it applies, its type, and its addend (read
/// from the relocated word for REL).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub offset: u64,
    pub kind: u32,
    pub addend: u64,
}

pub struct Image {
    pub(crate) data: Vec<u8>,
    pub(crate) wide: bool,
    big: bool,
    /// Every section header in index order, the null one first.
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
}

impl Image {
    pub fn read(path: &Path) -> Self {
        let data = std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(&data[..4], b"\x7fELF", "{} is not ELF", path.display());
        let mut image =
            Self { wide: data[4] == 2, big: data[5] == 2, data, sections: Vec::new(), segments: Vec::new() };
        let (phoff, shoff) =
            if image.wide { (image.word(32, 8), image.word(40, 8)) } else { (image.word(28, 4), image.word(32, 4)) };
        let at = if image.wide { 54 } else { 42 };
        let [phsize, phcount, shsize, mut shcount, mut names] = [0, 2, 4, 6, 8].map(|n| image.word(at + n, 2));
        let header = |n: u64| (shoff + n * shsize) as usize;
        if shcount == 0 && shoff != 0 {
            shcount = image.field(header(0), 5);
        }
        if names == 0xffff {
            names = image.field(header(0), 6);
        }
        let rows: Vec<[u64; 10]> = (0..shcount).map(|n| std::array::from_fn(|f| image.field(header(n), f))).collect();
        let strings = &rows[names as usize];
        for row in &rows {
            let name = image.data[(strings[4] + row[0]) as usize..].split(|byte| *byte == 0).next().unwrap();
            image.sections.push(Section {
                name: String::from_utf8_lossy(name).into_owned(),
                kind: row[1] as u32,
                flags: row[2],
                addr: row[3],
                offset: row[4],
                size: row[5],
                link: row[6] as u32,
                info: row[7] as u32,
                align: row[8],
                entsize: row[9],
            });
        }
        for n in 0..phcount {
            let at = (phoff + n * phsize) as usize;
            let segment = if image.wide {
                let word = |f: usize| image.word(at + 8 + 8 * f, 8);
                Segment {
                    kind: image.word(at, 4) as u32,
                    flags: image.word(at + 4, 4) as u32,
                    offset: word(0),
                    vaddr: word(1),
                    paddr: word(2),
                    filesz: word(3),
                    memsz: word(4),
                    align: word(5),
                }
            } else {
                let word = |f: usize| image.word(at + 4 * f, 4);
                Segment {
                    kind: word(0) as u32,
                    flags: word(6) as u32,
                    offset: word(1),
                    vaddr: word(2),
                    paddr: word(3),
                    filesz: word(4),
                    memsz: word(5),
                    align: word(7),
                }
            };
            image.segments.push(segment);
        }
        image
    }

    /// An unsigned `size`-byte word at file offset `at`.
    pub(crate) fn word(&self, at: usize, size: usize) -> u64 {
        let bytes = &self.data[at..at + size];
        let fold = |value: u64, byte: &u8| value << 8 | u64::from(*byte);
        if self.big { bytes.iter().fold(0, fold) } else { bytes.iter().rev().fold(0, fold) }
    }

    /// Field `f` of the section header at `at`, as `Elf{32,64}_Shdr` lays it out.
    fn field(&self, at: usize, f: usize) -> u64 {
        if self.wide {
            const OFFSETS: [(usize, usize); 10] =
                [(0, 4), (4, 4), (8, 8), (16, 8), (24, 8), (32, 8), (40, 4), (44, 4), (48, 8), (56, 8)];
            let (offset, size) = OFFSETS[f];
            self.word(at + offset, size)
        } else {
            self.word(at + 4 * f, 4)
        }
    }

    /// The last section named `name`.
    pub(crate) fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().rfind(|section| section.name == name)
    }

    pub fn expect(&self, name: &str) -> &Section {
        self.section(name).unwrap_or_else(|| panic!("no section {name}"))
    }

    pub fn has(&self, name: &str) -> bool {
        self.section(name).is_some()
    }

    pub fn contents(&self, section: &Section) -> &[u8] {
        if section.kind == SHT_NOBITS {
            return &[];
        }
        &self.data[section.offset as usize..(section.offset + section.size) as usize]
    }

    /// `.symtab` values by name, the last of a repeated name winning.
    pub fn symbols(&self) -> HashMap<String, u64> {
        let table = self.expect(".symtab");
        let strings = &self.sections[table.link as usize];
        let entsize = bald_elf_abi::layout::Layout::of(self.wide).sym_size as u64;
        (0..table.size / entsize)
            .map(|n| {
                let at = (table.offset + n * entsize) as usize;
                let value = if self.wide { self.word(at + 8, 8) } else { self.word(at + 4, 4) };
                let name = (strings.offset + self.word(at, 4)) as usize;
                let name = self.data[name..].split(|byte| *byte == 0).next().unwrap();
                (String::from_utf8_lossy(name).into_owned(), value)
            })
            .collect()
    }

    pub fn symbol(&self, name: &str) -> u64 {
        *self.symbols().get(name).unwrap_or_else(|| panic!("no symbol {name}"))
    }

    /// The 4-byte words of section `name`, in the image's byte order.
    pub fn words(&self, name: &str) -> Vec<u32> {
        let section = self.expect(name);
        (0..section.size as usize / 4).map(|n| self.word(section.offset as usize + 4 * n, 4) as u32).collect()
    }

    /// `.dynamic` values by tag.
    pub fn dynamic(&self) -> HashMap<u64, u64> {
        let section = self.expect(".dynamic");
        let size = if self.wide { 8 } else { 4 };
        let at = section.offset as usize;
        (0..section.size as usize / (2 * size))
            .map(|n| (self.word(at + 2 * size * n, size), self.word(at + 2 * size * n + size, size)))
            .collect()
    }

    /// The records of the REL or RELA section `name`; none when it is absent.
    pub fn records(&self, name: &str) -> Vec<Record> {
        let Some(section) = self.section(name) else { return Vec::new() };
        let size = if self.wide { 8 } else { 4 };
        let rela = section.kind == 4;
        let stride = size * if rela { 3 } else { 2 };
        (0..section.size as usize / stride)
            .map(|n| {
                let at = section.offset as usize + n * stride;
                let offset = self.word(at, size);
                let info = self.word(at + size, size);
                let addend = if rela {
                    let addend = self.word(at + 2 * size, size);
                    if self.wide { addend } else { addend as u32 as i32 as i64 as u64 }
                } else {
                    let target = self.sections.iter().find(|target| {
                        target.kind != SHT_NOBITS
                            && target.flags & SHF_ALLOC != 0
                            && (target.addr..target.addr + target.size).contains(&offset)
                    });
                    let target = target.unwrap_or_else(|| panic!("no section holds {offset:#x}"));
                    self.word((target.offset + offset - target.addr) as usize, 4)
                };
                let kind = if self.wide { info as u32 } else { info as u8 as u32 };
                Record { offset, kind, addend }
            })
            .collect()
    }
}
