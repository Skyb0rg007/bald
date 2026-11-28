//! Full symbol records, program-header geometry and loaded bytes of an
//! [`Image`].

use crate::elf_image::{Image, Section};
use std::collections::HashMap;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_NOTE: u32 = 4;
pub const PT_PHDR: u32 = 6;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;
pub const STT_SECTION: u8 = 3;
pub const STT_TLS: u8 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub value: u64,
    pub size: u64,
    pub kind: u8,
    pub bind: u8,
    pub shndx: u16,
}

impl Image {
    pub fn file_size(&self) -> u64 {
        self.data.len() as u64
    }

    /// `e_phoff` and `e_phentsize`.
    pub fn program_header_table(&self) -> (u64, u64) {
        if self.wide { (self.word(32, 8), self.word(54, 2)) } else { (self.word(28, 4), self.word(42, 2)) }
    }

    /// Entry `n` of the symbol table `table` and its name offset.
    fn symbol_entry(&self, table: &Section, n: u64) -> (u64, Symbol) {
        let at = (table.offset + n * bald_elf_abi::layout::Layout::of(self.wide).sym_size as u64) as usize;
        let byte = |offset: usize| self.data[at + offset];
        let symbol = if self.wide {
            Symbol {
                value: self.word(at + 8, 8),
                size: self.word(at + 16, 8),
                kind: byte(4) & 15,
                bind: byte(4) >> 4,
                shndx: self.word(at + 6, 2) as u16,
            }
        } else {
            Symbol {
                value: self.word(at + 4, 4),
                size: self.word(at + 8, 4),
                kind: byte(12) & 15,
                bind: byte(12) >> 4,
                shndx: self.word(at + 14, 2) as u16,
            }
        };
        (self.word(at, 4), symbol)
    }

    /// Named `.dynsym` or `.symtab` records by name, the last of a repeated
    /// name winning; none when the table is absent.
    pub fn symbol_records(&self, dynamic: bool) -> HashMap<String, Symbol> {
        let Some(table) = self.section(if dynamic { ".dynsym" } else { ".symtab" }) else { return HashMap::new() };
        let strings = &self.sections[table.link as usize];
        (0..table.size / table.entsize)
            .map(|n| self.symbol_entry(table, n))
            .filter(|(name, _)| *name != 0)
            .map(|(name, symbol)| {
                let name = self.data[(strings.offset + name) as usize..].split(|byte| *byte == 0).next().unwrap();
                (String::from_utf8_lossy(name).into_owned(), symbol)
            })
            .collect()
    }

    /// Each named `.symtab` record's `st_other`, the last of a name winning.
    pub fn symbol_others(&self) -> HashMap<String, u8> {
        let table = self.expect(".symtab");
        let strings = &self.sections[table.link as usize];
        let other = bald_elf_abi::layout::Layout::of(self.wide).st_other;
        (0..table.size / table.entsize)
            .map(|n| (table.offset + n * table.entsize) as usize)
            .filter(|&at| self.word(at, 4) != 0)
            .map(|at| {
                let name = self.data[(strings.offset + self.word(at, 4)) as usize..].split(|byte| *byte == 0).next();
                (String::from_utf8_lossy(name.unwrap()).into_owned(), self.data[at + other])
            })
            .collect()
    }

    pub fn symbol_record(&self, name: &str) -> Symbol {
        *self.symbol_records(false).get(name).unwrap_or_else(|| panic!("no symbol {name}"))
    }

    /// `r_info`, the symbol and the addend of each record of the ELF64 RELA
    /// section `name`.
    pub fn rela_entries(&self, name: &str) -> Vec<(u64, Symbol, u64)> {
        let section = self.expect(name);
        assert!(self.wide && section.kind == 4, "{name} is not ELF64 RELA");
        let table = &self.sections[section.link as usize];
        (0..section.size / 24)
            .map(|n| {
                let at = (section.offset + 24 * n) as usize;
                let info = self.word(at + 8, 8);
                (info, self.symbol_entry(table, info >> 32).1, self.word(at + 16, 8))
            })
            .collect()
    }

    /// The name of section `shndx`, `ABS` past the section table.
    pub fn section_name(&self, shndx: u16) -> &str {
        self.sections.get(usize::from(shndx)).map_or("ABS", |section| &section.name)
    }

    /// `count` file bytes a `PT_LOAD` segment maps at `address`.
    pub fn bytes_at(&self, address: u64, count: u64) -> &[u8] {
        let segment = self
            .segments
            .iter()
            .find(|p| p.kind == PT_LOAD && p.vaddr <= address && address + count <= p.vaddr + p.filesz)
            .unwrap_or_else(|| panic!("unmapped file address {address:#x}+{count}"));
        let at = (segment.offset + address - segment.vaddr) as usize;
        &self.data[at..at + count as usize]
    }
}
