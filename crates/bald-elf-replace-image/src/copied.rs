//! COPY relocations bind DSO data at a definition in the executable.
use super::{Image, Import};
use bald_elf_replace_elf::{Rela, Symbol};
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_RELA, STB_LOCAL, STT_OBJECT};
use rustc_hash::{FxHashMap, FxHashSet};

pub(super) struct Definition<'a> {
    pub name: &'a [u8],
    index: u32,
    symbol: Symbol,
}

impl<'a> Image<'a> {
    /// The dynamic relocations of kind `copy`, in their order. A
    /// position-independent image has millions of others, which are not
    /// decoded for this.
    fn copy_relocations(&self, copy: u32) -> Vec<Rela> {
        let dynsym = self.dynsym.map(|i| i as u32);
        let dynamic = |section: &bald_elf_replace_elf::Section| {
            section.kind == SHT_RELA && section.flags & SHF_ALLOC != 0 && Some(section.link) == dynsym
        };
        let tables = self.elf.sections.iter().enumerate().filter(|(_, section)| dynamic(section));
        tables.flat_map(|(i, _)| self.elf.relas_of(i, copy)).collect()
    }
    pub(super) fn copy_definitions(&self) -> Result<&[Definition<'a>], String> {
        self.copied
            .get_or_init(|| {
                let copy = self.machine.unwrap_or(bald_elf_replace_arch::Machine::X86_64).kinds().copy;
                let relocations = self.copy_relocations(copy);
                if relocations.is_empty() {
                    return Ok(Vec::new());
                }
                let table = self.dynsym.ok_or("COPY relocations have no dynamic symbols")?;
                let symbols = self.elf.symbols(table).ok_or("unreadable COPY symbols")?;
                let mut definitions = Vec::new();
                let mut names = FxHashSet::default();
                for r in &relocations {
                    let symbol = *symbols.get(r.sym as usize).ok_or("invalid COPY symbol")?;
                    let section = self.elf.sections.get(symbol.shndx as usize);
                    if !symbol.in_section()
                        || symbol.binding() == STB_LOCAL
                        || symbol.kind() != STT_OBJECT
                        || symbol.value != r.offset
                        || section.is_none_or(|s| {
                            s.flags & (SHF_ALLOC | SHF_WRITE) != SHF_ALLOC | SHF_WRITE
                                || symbol.value < s.addr
                                || symbol
                                    .value
                                    .checked_add(symbol.size)
                                    .is_none_or(|end| s.addr.checked_add(s.size).is_none_or(|limit| end > limit))
                        })
                    {
                        return Err("invalid COPY definition".into());
                    }
                    let name = self.elf.symbol_name(table, symbol).ok_or("bad COPY name")?;
                    if name.is_empty() || !names.insert(name) {
                        return Err("ambiguous COPY definitions".into());
                    }
                    definitions.push(Definition { name, index: r.sym, symbol });
                }
                Ok(definitions)
            })
            .as_deref()
            .map_err(Clone::clone)
    }

    /// The names of the shared-library variables the image holds copies of.
    pub fn copied_names(&self) -> Result<Vec<&'a [u8]>, String> {
        Ok(self.copy_definitions()?.iter().map(|definition| definition.name).collect())
    }

    /// These definitions still import DSO data: retain version and last-use
    /// checks even though their relocation targets are executable addresses.
    pub fn copied_imports(&self, names: &FxHashSet<&[u8]>) -> Result<FxHashMap<Vec<u8>, Import>, String> {
        let mut found = FxHashMap::default();
        for d in self.copy_definitions()? {
            if names.contains(d.name) {
                found.insert(d.name.to_vec(), Import { index: d.index, address: d.symbol.value, ..Import::default() });
            }
        }
        Ok(found)
    }

    pub(super) fn add_copied_globals(&self, names: &FxHashSet<&[u8]>, found: &mut FxHashMap<Vec<u8>, Option<Symbol>>) {
        if found.len() == names.len() {
            return;
        }
        let (Some(table), Some(symbols), Ok(definitions)) = (self.symtab, self.symbols(), self.copy_definitions())
        else {
            return;
        };
        for d in definitions {
            if !names.contains(d.name) || found.contains_key(d.name) {
                continue;
            }
            let Ok(Some(version)) = self.import_version(d.index) else {
                continue;
            };
            let mut decorated = d.name.to_vec();
            decorated.push(b'@');
            decorated.extend_from_slice(version);
            let mut alias = None;
            for &symbol in symbols {
                if self.elf.symbol_name(table, symbol) == Some(decorated.as_slice()) {
                    let matches = (symbol.info, symbol.other, symbol.shndx, symbol.value, symbol.size)
                        == (d.symbol.info, d.symbol.other, d.symbol.shndx, d.symbol.value, d.symbol.size);
                    alias = Some(if alias.is_none() && matches { Some(symbol) } else { None });
                }
            }
            if let Some(symbol) = alias {
                found.insert(d.name.to_vec(), symbol);
            }
        }
    }
}
