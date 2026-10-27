//! The image a re-placing patch changes, read from the output itself: its
//! globals by name, its imports and their GOT slots, its dynamic entries and
//! its loaded extent.

use bald_elf_replace_elf::{DYN_SIZE, Dyn, Elf, Rela, STV_DEFAULT, Symbol, string, u64_at};
use bald_elf_types::{
    DT_NULL, DT_RELA, DT_RELACOUNT, DT_RELASZ, DT_RELR, ET_DYN, PT_DYNAMIC, PT_GNU_EH_FRAME,
    PT_INTERP, PT_LOAD, PT_NULL, PT_TLS, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT, SHN_UNDEF,
    SHT_DYNSYM, SHT_RELA, SHT_SYMTAB, STB_LOCAL,
};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Image<'a> {
    pub elf: Elf<'a>,
    pub symtab: Option<usize>,
    pub dynsym: Option<usize>,
    /// Position-independent: absolute addresses need dynamic relocations.
    pub pie: bool,
    pub dynamic: Option<Dynamic>,
}

/// `.dynamic`: its entries, and where each lives in the file.
pub struct Dynamic {
    pub entries: Vec<(u64, Dyn)>,
}

impl Dynamic {
    pub fn get(&self, tag: u64) -> Option<(u64, u64)> {
        self.entries
            .iter()
            .find(|(_, entry)| entry.tag == tag)
            .map(|&(at, entry)| (at, entry.value))
    }
}

/// An import: its `.dynsym` index, and the GOT slots binding it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Import {
    pub index: u32,
    /// A `GLOB_DAT` slot: the address a GOT load reads.
    pub got: Option<u64>,
    /// A `JUMP_SLOT` slot: the address a PLT entry jumps through.
    pub plt_got: Option<u64>,
}

impl<'a> Image<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, String> {
        let elf = Elf::parse(data).ok_or("the output is not ELF64 little-endian")?;
        let symtab = (0..elf.sections.len()).find(|&i| elf.sections[i].kind == SHT_SYMTAB);
        let dynsym = (0..elf.sections.len()).find(|&i| elf.sections[i].kind == SHT_DYNSYM);
        let pie = elf.header.kind == ET_DYN && elf.segments.iter().any(|s| s.kind == PT_INTERP);
        let dynamic = elf
            .segments
            .iter()
            .find(|s| s.kind == PT_DYNAMIC)
            .map(|segment| {
                let mut entries = Vec::new();
                let mut at = segment.offset;
                while at + DYN_SIZE as u64 <= segment.offset + segment.filesz {
                    let field = usize::try_from(at).ok()?;
                    let entry = Dyn {
                        tag: u64_at(data, field)?,
                        value: u64_at(data, field + 8)?,
                    };
                    if entry.tag == DT_NULL as u64 {
                        break;
                    }
                    entries.push((at, entry));
                    at += DYN_SIZE as u64;
                }
                Some(Dynamic { entries })
            })
            .map(|dynamic| dynamic.ok_or("the dynamic section is malformed"))
            .transpose()?;
        if dynamic
            .as_ref()
            .is_some_and(|d| d.get(DT_RELR as u64).is_some())
        {
            return Err("RELR dynamic relocations are not re-placed".into());
        }
        Ok(Self {
            elf,
            symtab,
            dynsym,
            pie,
            dynamic,
        })
    }

    /// The global definitions of `names`: each name's `.symtab` entry that
    /// was global in its object. A hidden global is local in the output, but
    /// keeps its visibility. A name several objects define (weak copies)
    /// maps to `None`: the table does not say which one references bind to.
    pub fn globals(&self, names: &FxHashSet<&[u8]>) -> FxHashMap<Vec<u8>, Option<Symbol>> {
        let mut found = FxHashMap::default();
        let Some(table) = self.symtab else {
            return found;
        };
        let Some(symbols) = self.elf.symbols(table) else {
            return found;
        };
        let Some(strings) = self
            .elf
            .sections
            .get(table)
            .and_then(|s| self.elf.bytes(usize::try_from(s.link).ok()?))
        else {
            return found;
        };
        for symbol in symbols {
            if (symbol.binding() == STB_LOCAL && symbol.visibility() == STV_DEFAULT)
                || symbol.shndx == u32::from(SHN_UNDEF)
            {
                continue;
            }
            let Some(name) = string(strings, symbol.name) else {
                continue;
            };
            if names.contains(name) {
                found
                    .entry(name.to_vec())
                    .and_modify(|seen| *seen = None)
                    .or_insert(Some(symbol));
            }
        }
        found
    }

    /// The names `.dynsym` imports.
    pub fn import_names(&self) -> FxHashSet<&'a [u8]> {
        let Some(table) = self.dynsym else {
            return FxHashSet::default();
        };
        let symbols = self.elf.symbols(table).unwrap_or_default();
        (symbols.iter().skip(1))
            .filter(|symbol| symbol.shndx == u32::from(SHN_UNDEF))
            .filter_map(|symbol| self.elf.symbol_name(table, *symbol))
            .collect()
    }

    /// The imports among `names`, with their GOT slots.
    pub fn imports(&self, names: &FxHashSet<&[u8]>) -> FxHashMap<Vec<u8>, Import> {
        let mut found: FxHashMap<Vec<u8>, Import> = FxHashMap::default();
        let Some(table) = self.dynsym else {
            return found;
        };
        let Some(symbols) = self.elf.symbols(table) else {
            return found;
        };
        let mut by_index = FxHashMap::default();
        for (index, symbol) in symbols.iter().enumerate().skip(1) {
            if symbol.shndx != u32::from(SHN_UNDEF) {
                continue;
            }
            let Some(name) = self.elf.symbol_name(table, *symbol) else {
                continue;
            };
            if names.contains(name) {
                let index = index as u32;
                by_index.insert(index, name);
                found.insert(
                    name.to_vec(),
                    Import {
                        index,
                        ..Import::default()
                    },
                );
            }
        }
        for rela in self.dynamic_relocations() {
            let Some(name) = by_index.get(&rela.sym) else {
                continue;
            };
            let Some(import) = found.get_mut(*name) else {
                continue;
            };
            match rela.kind {
                R_X86_64_GLOB_DAT => import.got = Some(rela.offset),
                R_X86_64_JUMP_SLOT => import.plt_got = Some(rela.offset),
                _ => {}
            }
        }
        found
    }

    /// The names among `names` that `.dynsym` defines: the image exports them.
    pub fn exports(&self, names: &FxHashSet<&[u8]>) -> FxHashSet<Vec<u8>> {
        let Some(table) = self.dynsym else {
            return FxHashSet::default();
        };
        (self.elf.symbols(table).unwrap_or_default().into_iter())
            .filter(|symbol| symbol.shndx != u32::from(SHN_UNDEF))
            .filter_map(|symbol| self.elf.symbol_name(table, symbol))
            .filter(|name| names.contains(name))
            .map(<[u8]>::to_vec)
            .collect()
    }

    /// Every record of every `SHT_RELA` section the dynamic loader reads.
    pub fn dynamic_relocations(&self) -> Vec<Rela> {
        let dynsym = self.dynsym.map(|i| i as u32);
        (0..self.elf.sections.len())
            .filter(|&i| {
                let s = self.elf.sections[i];
                s.kind == SHT_RELA
                    && s.flags & bald_elf_types::SHF_ALLOC != 0
                    && Some(s.link) == dynsym
            })
            .filter_map(|i| self.elf.relas(i))
            .flatten()
            .collect()
    }

    /// The `.rela.dyn` records `DT_RELA` names, as the loader reads them.
    pub fn rela_dyn(&self) -> Option<(u64, Vec<Rela>)> {
        let dynamic = self.dynamic.as_ref()?;
        let (_, address) = dynamic.get(DT_RELA as u64)?;
        let (_, size) = dynamic.get(DT_RELASZ as u64)?;
        let offset = self.elf.offset_of(address)?;
        let bytes = bald_elf_replace_elf::span(self.elf.data, offset, size)?;
        let records = (0..bytes.len() / bald_elf_replace_elf::RELA_SIZE)
            .map(|i| Rela::read(bytes, i * bald_elf_replace_elf::RELA_SIZE))
            .collect::<Option<Vec<_>>>()?;
        Some((address, records))
    }

    pub fn relative_count(&self) -> Option<u64> {
        Some(self.dynamic.as_ref()?.get(DT_RELACOUNT as u64)?.1)
    }

    /// The end of the highest loaded address.
    pub fn loaded_end(&self) -> u64 {
        self.elf
            .segments
            .iter()
            .filter(|s| s.kind == PT_LOAD)
            .map(|s| s.vaddr + s.memsz)
            .max()
            .unwrap_or(0)
    }

    /// The program headers a patch may turn into segments.
    pub fn spare_segments(&self) -> Vec<usize> {
        (0..self.elf.segments.len())
            .filter(|&i| self.elf.segments[i].kind == PT_NULL)
            .collect()
    }

    pub fn eh_frame_header(&self) -> Option<usize> {
        (0..self.elf.segments.len()).find(|&i| self.elf.segments[i].kind == PT_GNU_EH_FRAME)
    }

    pub fn has_tls(&self) -> bool {
        self.elf.segments.iter().any(|s| s.kind == PT_TLS)
    }
}
