//! The image a re-placing patch changes, read from the output itself: its
//! globals by name, its imports and their GOT slots, its dynamic entries and
//! its loaded extent.

use bald_elf_replace_arch::Machine;
use bald_elf_replace_elf::{DYN_SIZE, Dyn, Elf, Rela, STV_DEFAULT, Symbol, string, u32_at, u64_at};
use bald_elf_types::{
    DT_NULL, DT_RELA, DT_RELACOUNT, DT_RELASZ, DT_RELR, ET_DYN, PT_DYNAMIC, PT_GNU_EH_FRAME, PT_LOAD, PT_NULL, PT_TLS,
    SHN_UNDEF, SHT_DYNSYM, SHT_RELA, SHT_SYMTAB, STB_LOCAL,
};
use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::OnceLock;

mod copied;
#[cfg(test)]
mod tests;

/// A symbol table's entries with their names.
type Named<'a> = Vec<(&'a [u8], Symbol)>;

/// Where the link's records put the global definitions of some names that
/// the image holds as plain locals: each found name with its address.
pub type Localized<'a> = Box<dyn Fn(&[&[u8]]) -> Vec<(Vec<u8>, u64)> + Send + Sync + 'a>;

pub struct Image<'a> {
    pub elf: Elf<'a>,
    pub symtab: Option<usize>,
    pub dynsym: Option<usize>,
    /// Position-independent: absolute addresses need dynamic relocations.
    pub pie: bool,
    /// The image's machine, if a patch supports it.
    pub machine: Option<Machine>,
    /// Indirect branches need landing pads: x86-64's IBT, AArch64's BTI.
    pub ibt: bool,
    pub dynamic: Option<Dynamic>,
    pub tls: Option<Tls>,
    /// Decoded once per immutable output image, only when a query needs it.
    symbols: OnceLock<Option<Vec<Symbol>>>,
    /// The symbols `globals` answers from, named once. A patch asks half a
    /// dozen times, and finding the end of every name of a debug image's
    /// 780,000 symbols took 30 ms each time.
    named: OnceLock<Option<Named<'a>>>,
    relocations: OnceLock<Vec<Rela>>,
    indirect: OnceLock<Vec<u64>>,
    copied: OnceLock<Result<Vec<copied::Definition<'a>>, String>>,
    /// Set for a link that writes global definitions as plain locals (a
    /// version script's, or hidden ones where the link exports
    /// dynamically): `globals` then answers for those too.
    pub localized: Option<Localized<'a>>,
    /// The names of functions patches have moved, each with its pinned
    /// address, where a jump to its body is. `.symtab` names the body;
    /// `globals` answers with the address everything refers to.
    pub pinned: FxHashMap<Vec<u8>, u64>,
    imported: OnceLock<FxHashSet<&'a [u8]>>,
    /// What the image's link folded, if it folded identical sections.
    pub folds: Option<std::sync::Arc<bald_elf_replace_folds::Folds>>,
    /// What `localized` said of each name asked about.
    asked: std::sync::Mutex<FxHashMap<Vec<u8>, Option<Symbol>>>,
}

/// The thread-local template: where it starts, where its initialized part
/// ends, its aligned end (the thread pointer in x86-64's variant II) and
/// its alignment. A thread-local symbol's value is an offset from `start`.
#[derive(Clone, Copy, Debug)]
pub struct Tls {
    pub start: u64,
    pub initialized: u64,
    pub end: u64,
    pub align: u64,
}

/// `.dynamic`: its entries, and where each lives in the file.
pub struct Dynamic {
    pub entries: Vec<(u64, Dyn)>,
}

impl Dynamic {
    pub fn get(&self, tag: u64) -> Option<(u64, u64)> {
        self.entries.iter().find(|(_, entry)| entry.tag == tag).map(|&(at, entry)| (at, entry.value))
    }
}

/// An import: its `.dynsym` index, and the GOT slots binding it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Import {
    pub weak: bool,
    pub index: u32,
    pub address: u64,
    pub plt: Option<u64>,
    /// A `GLOB_DAT` slot: the address a GOT load reads.
    pub got: Option<u64>,
    /// A `JUMP_SLOT` slot: the address a PLT entry jumps through.
    pub plt_got: Option<u64>,
    /// The slot that holds a thread-local import's offset from the thread
    /// pointer, if the image reads one.
    pub thread_got: Option<u64>,
}

impl<'a> Image<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, String> {
        let elf = Elf::parse(data).ok_or("the output is not ELF64 little-endian")?;
        let symtab = (0..elf.sections.len()).find(|&i| elf.sections[i].kind == SHT_SYMTAB);
        let dynsym = (0..elf.sections.len()).find(|&i| elf.sections[i].kind == SHT_DYNSYM);
        let pie = elf.header.kind == ET_DYN;
        let dynamic = elf
            .segments
            .iter()
            .find(|s| s.kind == PT_DYNAMIC)
            .map(|segment| {
                let mut entries = Vec::new();
                let mut at = segment.offset;
                while at + DYN_SIZE as u64 <= segment.offset + segment.filesz {
                    let field = usize::try_from(at).ok()?;
                    let entry = Dyn { tag: u64_at(data, field)?, value: u64_at(data, field + 8)? };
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
        if dynamic.as_ref().is_some_and(|d| {
            d.get(DT_RELR as u64).is_some() || d.get(0x6000000f).is_some() || d.get(0x60000011).is_some()
        }) {
            return Err("packed dynamic relocations are not re-placed".into());
        }
        let machine = Machine::of(elf.header.machine);
        // GNU_PROPERTY_X86_FEATURE_1_AND's IBT; on AArch64,
        // GNU_PROPERTY_AARCH64_FEATURE_1_AND's BTI.
        let guard = if machine == Some(Machine::Aarch64) { 0xc0000000 } else { 0xc0000002 };
        let ibt = elf
            .find(b".note.gnu.property")
            .and_then(|i| {
                bald_elf_types::parse_gnu_properties(elf.bytes(i)?, false, false, elf.sections[i].align, |_| true).ok()
            })
            .is_some_and(|properties| properties.iter().any(|&(kind, value)| kind == guard && value & 1 != 0));
        let tls = (elf.segments.iter()).find(|s| s.kind == bald_elf_types::PT_TLS).map(|s| Tls {
            start: s.vaddr,
            initialized: s.vaddr + s.filesz,
            end: s.vaddr + s.memsz.next_multiple_of(s.align.max(1)),
            align: s.align.max(1),
        });
        Ok(Self {
            elf,
            tls,
            machine,
            ibt,
            symtab,
            dynsym,
            pie,
            dynamic,
            symbols: OnceLock::new(),
            named: OnceLock::new(),
            relocations: OnceLock::new(),
            indirect: OnceLock::new(),
            copied: OnceLock::new(),
            localized: None,
            pinned: FxHashMap::default(),
            imported: OnceLock::new(),
            folds: None,
            asked: std::sync::Mutex::default(),
        })
    }

    /// `.symtab`'s entries, decoded once.
    pub fn symbols(&self) -> Option<&[Symbol]> {
        self.symbols.get_or_init(|| self.elf.symbols(self.symtab?)).as_deref()
    }

    /// The global definitions of `names`: each name's `.symtab` entry that
    /// was global in its object. A hidden global is local in the output, but
    /// keeps its visibility. A name several objects define (weak copies)
    /// maps to `None`: the table does not say which one references bind to.
    pub fn globals(&self, names: &FxHashSet<&[u8]>) -> FxHashMap<Vec<u8>, Option<Symbol>> {
        let mut found = FxHashMap::default();
        if names.is_empty() {
            return found;
        }
        let Some(named) = self.named.get_or_init(|| self.name_globals()).as_ref() else {
            return found;
        };
        // Few names are asked for: most symbols differ from all of them in
        // length, which is checked without hashing the name.
        let mut lengths = [0u64; 64];
        for name in names {
            lengths[name.len() % 4096 / 64] |= 1 << (name.len() % 64);
        }
        for &(name, symbol) in named {
            if lengths[name.len() % 4096 / 64] & (1 << (name.len() % 64)) != 0 && names.contains(name) {
                found.entry(name.to_vec()).and_modify(|seen| *seen = None).or_insert(Some(symbol));
            }
        }
        self.add_copied_globals(names, &mut found);
        self.add_localized(names, &mut found);
        for (name, symbol) in found.iter_mut().filter(|_| !self.pinned.is_empty()) {
            if let (Some(symbol), Some(&address)) = (symbol.as_mut(), self.pinned.get(name)) {
                symbol.value = address;
            }
        }
        found
    }

    /// The names the table holds as plain locals that were global in their
    /// objects: the link's records say where each is, and the entry there
    /// of that name is its definition.
    fn add_localized(&self, names: &FxHashSet<&[u8]>, found: &mut FxHashMap<Vec<u8>, Option<Symbol>>) {
        let (Some(resolve), Some(table), Some(symbols)) = (&self.localized, self.symtab, self.symbols()) else {
            return;
        };
        let mut asked = self.asked.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // A name the image imports is no definition of its own.
        let imported = self.imported.get_or_init(|| self.import_names());
        let fresh: Vec<&[u8]> = (names.iter().copied())
            .filter(|name| !found.contains_key(*name) && !asked.contains_key(*name) && !imported.contains(name))
            .collect();
        if !fresh.is_empty() {
            asked.extend(fresh.iter().map(|name| (name.to_vec(), None)));
            let mut places: FxHashMap<u64, Vec<Vec<u8>>> = FxHashMap::default();
            for (name, address) in resolve(&fresh) {
                places.entry(address).or_default().push(name);
            }
            for symbol in symbols.iter().filter(|s| s.binding() == STB_LOCAL && s.shndx != u32::from(SHN_UNDEF)) {
                let symbol = self.addressed(*symbol);
                let name = places.get(&symbol.value).and_then(|wanted| {
                    let name = self.elf.symbol_name(table, symbol)?;
                    wanted.iter().find(|wanted| wanted.as_slice() == name)
                });
                if let Some(name) = name {
                    asked.insert(name.clone(), Some(symbol));
                }
            }
        }
        for name in names {
            if let Some(symbol) = asked.get(*name).copied().flatten().filter(|_| !found.contains_key(*name)) {
                found.insert(name.to_vec(), Some(symbol));
            }
        }
    }

    /// Every symbol `globals` answers from, with its name.
    pub fn named_globals(&self) -> &[(&'a [u8], Symbol)] {
        self.named.get_or_init(|| self.name_globals()).as_deref().unwrap_or_default()
    }

    fn name_globals(&self) -> Option<Named<'a>> {
        let symbols = self.symbols()?;
        let strings = self.elf.bytes(usize::try_from(self.elf.sections.get(self.symtab?)?.link).ok()?)?;
        let eligible = |symbol: &&Symbol| {
            !(symbol.binding() == STB_LOCAL && symbol.visibility() == STV_DEFAULT)
                && symbol.shndx != u32::from(SHN_UNDEF)
        };
        let name = |symbol: &Symbol| Some((string(strings, symbol.name)?, self.addressed(*symbol)));
        Some(if symbols.len() < 1 << 16 {
            symbols.iter().filter(eligible).filter_map(name).collect()
        } else {
            symbols.par_iter().filter(eligible).filter_map(name).collect()
        })
    }

    /// `symbol` with a thread-local one's value its address.
    pub fn addressed(&self, mut symbol: Symbol) -> Symbol {
        if symbol.kind() == bald_elf_types::STT_TLS
            && let Some(tls) = self.tls
        {
            symbol.value = tls.start.wrapping_add(symbol.value);
        }
        symbol
    }

    /// The address of each of `names` that names one thread-local symbol of
    /// `.symtab`, local or global.
    pub fn thread_locals(&self, names: &FxHashSet<&[u8]>) -> FxHashMap<Vec<u8>, u64> {
        if names.is_empty() {
            return FxHashMap::default();
        }
        let (Some(table), Some(tls)) = (self.symtab, self.tls) else {
            return FxHashMap::default();
        };
        let symbols = self.symbols().unwrap_or_default();
        let strings = (self.elf.sections.get(table))
            .and_then(|s| self.elf.bytes(usize::try_from(s.link).ok()?))
            .unwrap_or_default();
        let mut found: FxHashMap<Vec<u8>, Option<u64>> = FxHashMap::default();
        for symbol in symbols.iter().filter(|s| s.kind() == bald_elf_types::STT_TLS) {
            if let Some(name) = string(strings, symbol.name).filter(|n| names.contains(n)) {
                found
                    .entry(name.to_vec())
                    .and_modify(|seen| *seen = None)
                    .or_insert(Some(tls.start.wrapping_add(symbol.value)));
            }
        }
        (found.into_iter()).filter_map(|(name, at)| Some((name, at?))).collect()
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
            .chain(self.copy_definitions().unwrap_or_default().iter().map(|d| d.name))
            .collect()
    }

    /// The names of the definitions `.dynsym` exports that a dynamic
    /// relocation binds: a shared library's own references to them. A
    /// relocation at an address `gone` takes does not count.
    pub fn bound_exports(&self, gone: &dyn Fn(u64) -> bool) -> FxHashSet<&'a [u8]> {
        let Some(table) = self.dynsym else {
            return FxHashSet::default();
        };
        let symbols = self.elf.symbols(table).unwrap_or_default();
        let defined = |sym: u32| symbols.get(sym as usize).filter(|s| sym != 0 && s.shndx != u32::from(SHN_UNDEF));
        (self.dynamic_relocations().iter())
            .filter(|rela| rela.sym != 0 && !gone(rela.offset))
            .filter_map(|rela| self.elf.symbol_name(table, *defined(rela.sym)?))
            .collect()
    }

    /// The imports among `names`, with their GOT slots.
    pub fn imports(&self, names: &FxHashSet<&[u8]>) -> FxHashMap<Vec<u8>, Import> {
        self.bound(names, false)
    }

    /// The names among `names` that a shared library defines and exports
    /// at default visibility: whatever is loaded before it may define them
    /// instead, so its own references to them go through the slots and
    /// procedure linkage entries the loader binds, as those to imports do.
    pub fn preemptible(&self, names: &FxHashSet<&[u8]>) -> FxHashMap<Vec<u8>, Import> {
        self.bound(names, true)
    }

    fn bound(&self, names: &FxHashSet<&[u8]>, defined: bool) -> FxHashMap<Vec<u8>, Import> {
        let mut found: FxHashMap<Vec<u8>, Import> = FxHashMap::default();
        if names.is_empty() {
            return found;
        }
        let Some(table) = self.dynsym else {
            return found;
        };
        let Some(symbols) = self.elf.symbols(table) else {
            return found;
        };
        let mut by_index = FxHashMap::default();
        for (index, symbol) in symbols.iter().enumerate().skip(1) {
            let exported = symbol.visibility() == STV_DEFAULT
                && symbol.binding() != STB_LOCAL
                && !matches!(symbol.kind(), bald_elf_types::STT_TLS | bald_elf_types::STT_SECTION);
            if (symbol.shndx != u32::from(SHN_UNDEF)) != defined || defined && !exported {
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
                        address: symbol.value,
                        weak: symbol.binding() == bald_elf_types::STB_WEAK,
                        ..Import::default()
                    },
                );
            }
        }
        let kinds = self.machine.unwrap_or(Machine::X86_64).kinds();
        for rela in self.dynamic_relocations() {
            let Some(name) = by_index.get(&rela.sym) else {
                continue;
            };
            let Some(import) = found.get_mut(*name) else {
                continue;
            };
            if rela.kind == kinds.glob_dat {
                import.got = Some(rela.offset);
            } else if rela.kind == kinds.thread_offset {
                import.thread_got = Some(rela.offset);
            } else if rela.kind == kinds.jump_slot {
                import.plt_got = Some(rela.offset);
            }
        }
        // Match the image's self-contained PLT entries to their slots. In
        // an IBT lazy PLT, jumping through the slot alone loses %r11's index.
        // An AArch64 entry leaves its slot's address in x16, as a patch's
        // own stub does: a call needs none of the image's.
        let mut plt_slots = FxHashMap::default();
        let sections: &[&[u8]] =
            if self.machine == Some(Machine::Aarch64) { &[] } else { &[b".plt", b".plt.sec", b".plt.got"] };
        for &name in sections {
            let Some(index) = self.elf.find(name) else {
                continue;
            };
            let section = self.elf.sections[index];
            let Some(bytes) = self.elf.bytes(index) else {
                continue;
            };
            for (i, entry) in bytes.as_chunks::<16>().0.iter().enumerate() {
                let jump = if entry.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa, 0x41, 0xbb]) {
                    10
                } else if entry.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25]) {
                    4
                } else if entry.starts_with(&[0xff, 0x25]) {
                    0
                } else {
                    continue;
                };
                if entry.get(jump..jump + 2) != Some(&[0xff, 0x25]) {
                    continue;
                }
                let displacement = i32::from_le_bytes(entry[jump + 2..jump + 6].try_into().unwrap()) as i64;
                let at = section.addr + i as u64 * 16;
                let slot = at.wrapping_add((jump + 6) as u64).wrapping_add(displacement as u64);
                plt_slots.insert(slot, at);
            }
        }
        for import in found.values_mut() {
            import.plt = import.plt_got.or(import.got).and_then(|slot| plt_slots.get(&slot).copied());
        }
        found.extend(self.copied_imports(names).unwrap_or_default());
        found
    }

    /// The version required by an imported dynamic-symbol index.
    pub fn import_version(&self, index: u32) -> Result<Option<&'a [u8]>, String> {
        let Some(table) = self.elf.find(b".gnu.version") else {
            return Ok(None);
        };
        let versions = self.elf.bytes(table).ok_or("malformed symbol versions")?;
        let version = bald_elf_replace_elf::u16_at(versions, index as usize * 2)
            .ok_or("missing imported symbol version")?
            & 0x7fff;
        if version < 2 {
            return Ok(None);
        }
        let table = self.elf.find(b".gnu.version_r").ok_or("missing required symbol versions")?;
        let bytes = self.elf.bytes(table).ok_or("malformed required symbol versions")?;
        let strings = self.elf.bytes(self.elf.sections[table].link as usize).ok_or("missing version strings")?;
        let word = |at| bald_elf_replace_elf::u32_at(bytes, at).ok_or("truncated required version");
        let mut at = 0;
        for _ in 0..bytes.len() / 16 {
            let count = bald_elf_replace_elf::u16_at(bytes, at + 2).ok_or("truncated version count")?;
            let mut aux = at.checked_add(word(at + 8)? as usize).ok_or("version offset overflow")?;
            for _ in 0..usize::from(count).min(bytes.len() / 16) {
                let other = bald_elf_replace_elf::u16_at(bytes, aux + 6).ok_or("truncated version auxiliary")? & 0x7fff;
                if other == version {
                    return string(strings, word(aux + 8)?).map(Some).ok_or_else(|| "bad required version name".into());
                }
                let next = word(aux + 12)? as usize;
                if next == 0 {
                    break;
                }
                aux = aux.checked_add(next).ok_or("version offset overflow")?;
            }
            let next = word(at + 12)? as usize;
            if next == 0 {
                break;
            }
            at = at.checked_add(next).ok_or("version offset overflow")?;
        }
        Err("imported symbol has no matching version requirement".into())
    }

    /// A patch cannot leave stale process properties or stack permissions.
    /// `had` is the object's [`notes`] as the image has it, if recorded: an
    /// object whose notes are what they were leaves the properties, which
    /// a link merges from every object's, what they are.
    pub fn check_metadata(&self, object: &Elf<'_>, had: Option<u64>) -> Result<(), String> {
        // An object of no loaded sections (one that went) changes neither.
        if !(object.sections.iter()).any(|s| s.flags & bald_elf_types::SHF_ALLOC != 0) {
            return Ok(());
        }
        let (mine, all) = (properties(object)?, properties(&self.elf)?);
        if had != Some(notes(object))
            && !merges_into(&mine, &all, self.machine == Some(Machine::Aarch64), had.is_none())
        {
            return Err("changed GNU properties need a full link".into());
        }
        let stack = object.find(b".note.GNU-stack").map(|i| object.sections[i]);
        let output = self.elf.segments.iter().find(|s| s.kind == 0x6474e551);
        if let (Some(stack), Some(output)) = (stack, output)
            && (stack.flags & bald_elf_types::SHF_EXECINSTR != 0) == (output.flags & bald_elf_types::PF_X != 0)
        {
            return Ok(());
        }
        Err("changed stack policy needs a full link".into())
    }

    /// The names among `names` that `.dynsym` defines: the image exports them.
    pub fn exports(&self, names: &FxHashSet<&[u8]>) -> FxHashSet<Vec<u8>> {
        if names.is_empty() {
            return FxHashSet::default();
        }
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
    pub fn dynamic_relocations(&self) -> &[Rela] {
        self.relocations.get_or_init(|| {
            let dynsym = self.dynsym.map(|i| i as u32);
            let mut indirect = Vec::new();
            let mut records = Vec::new();
            for (i, section) in self.elf.sections.iter().enumerate() {
                if section.kind != SHT_RELA || section.flags & bald_elf_types::SHF_ALLOC == 0 {
                    continue;
                }
                for rela in self.elf.relas(i).unwrap_or_default() {
                    if rela.kind == self.machine.unwrap_or(Machine::X86_64).kinds().irelative {
                        indirect.push(rela.addend as u64);
                    }
                    if Some(section.link) == dynsym {
                        records.push(rela);
                    }
                }
            }
            indirect.sort_unstable();
            let _ = self.indirect.set(indirect);
            records
        })
    }

    /// Canonical IFUNC symbols become FUNC/PLT addresses. The loader's
    /// resolver addends retain the ownership of their actual executable code.
    pub fn owns_indirect_resolver(&self, ranges: &[(u64, u64, bool)]) -> bool {
        self.dynamic_relocations();
        let addresses = self.indirect.get().map_or(&[][..], Vec::as_slice);
        ranges.iter().any(|&(start, size, executable)| {
            if !executable || size == 0 {
                return false;
            }
            let after = addresses.partition_point(|&address| address < start);
            addresses.get(after).is_some_and(|&address| address < start.saturating_add(size))
        })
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
        self.elf.segments.iter().filter(|s| s.kind == PT_LOAD).map(|s| s.vaddr + s.memsz).max().unwrap_or(0)
    }

    /// The program headers a patch may turn into segments.
    pub fn spare_segments(&self) -> Vec<usize> {
        (0..self.elf.segments.len()).filter(|&i| self.elf.segments[i].kind == PT_NULL).collect()
    }

    pub fn eh_frame_header(&self) -> Option<usize> {
        (0..self.elf.segments.len()).find(|&i| self.elf.segments[i].kind == PT_GNU_EH_FRAME)
    }

    pub fn has_tls(&self) -> bool {
        self.elf.segments.iter().any(|s| s.kind == PT_TLS)
    }

    /// The size of the jump a moved function leaves at its old address.
    pub fn thunk_size(&self) -> u64 {
        self.machine.map_or(u64::MAX, |machine| machine.thunk_size(self.ibt))
    }
}

/// The properties of `elf`'s `.note.gnu.property`: each type and its data.
/// A hash of an object's loaded note sections.
pub fn notes(object: &Elf<'_>) -> u64 {
    let loaded = |(i, section): (usize, &bald_elf_replace_elf::Section)| {
        (section.kind == bald_elf_types::SHT_NOTE && section.flags & bald_elf_types::SHF_ALLOC != 0)
            .then(|| object.bytes(i).unwrap_or_default())
    };
    bald_input_fingerprint::notes(object.sections.iter().enumerate().filter_map(loaded))
}

fn properties<'a>(elf: &Elf<'a>) -> Result<FxHashMap<u32, &'a [u8]>, String> {
    let Some(i) = elf.find(b".note.gnu.property") else {
        return Ok(FxHashMap::default());
    };
    let bytes = elf.bytes(i).ok_or("a GNU property note is malformed")?;
    let align = elf.sections[i].align;
    Ok(bald_elf_property_read::read(bytes, false, false, align, |_, _| true)?.into_iter().collect())
}

/// Whether a full link merging an object of properties `object` into an
/// output of properties `output` leaves the output's as they are. x86
/// features every input must have (IBT, SHSTK) stay on only if the object
/// has them; ones any input may need must already be on. A property only
/// some inputs record may differ; any other must match. So must AArch64's
/// features (BTI, PAC, GCS), which every input must have too: an object
/// with one the output lacks may have been the last without it.
fn merges_into(object: &FxHashMap<u32, &[u8]>, output: &FxHashMap<u32, &[u8]>, aarch64: bool, new: bool) -> bool {
    let word = |data: Option<&&[u8]>| data.and_then(|d| u32_at(d, 0)).unwrap_or(0);
    let kinds = object.keys().chain(output.keys());
    kinds.copied().all(|kind| {
        let (mine, all) = (word(object.get(&kind)), word(output.get(&kind)));
        match kind {
            // GNU_PROPERTY_AARCH64_FEATURE_1_AND
            0xc000_0000 if aarch64 => mine == all,
            // The x86 ranges below are other properties on AArch64.
            0xc000_0000..=0xdfff_ffff if aarch64 => object.get(&kind) == output.get(&kind),
            // GNU_PROPERTY_X86_UINT32_AND (IBT, SHSTK), which every input
            // must have, and GNU_PROPERTY_X86_UINT32_OR and
            // GNU_PROPERTY_1_NEEDED, which any input may ask for: the kernel
            // and the loader act on both. An object new to the link takes
            // nothing away: it must have the features the image has, and
            // ask for no more than the image does. One the image had with
            // other notes may have been the one input without a feature,
            // or the one that needed a level, and what its notes were is
            // not known: only its having exactly what the image has leaves
            // the image's what a full link would merge.
            0xc000_0002..=0xc000_7fff if new => all & !mine == 0 && (output.contains_key(&kind) || mine == 0),
            0xc000_8000..=0xc000_ffff | 0xb000_8000..=0xb000_ffff if new => mine & !all == 0,
            0xc000_0002..=0xc000_7fff | 0xc000_8000..=0xc000_ffff | 0xb000_8000..=0xb000_ffff => mine == all,
            // GNU_PROPERTY_X86_UINT32_OR_AND: recorded when every input has it.
            0xc001_0000..=0xc001_7fff => {
                !output.contains_key(&kind) || (object.contains_key(&kind) && mine & !all == 0)
            }
            _ => object.get(&kind) == output.get(&kind),
        }
    })
}
