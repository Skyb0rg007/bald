//! The image a re-placing patch changes, read from the output itself: its
//! globals by name, its imports and their GOT slots, its dynamic entries and
//! its loaded extent.
use bald_elf_replace_arch::Machine;
use bald_elf_replace_elf::{DYN_SIZE, Dyn, Elf, Rela, STV_DEFAULT, Symbol, made, string, u64_at};
use bald_elf_types::{
    DT_NULL, DT_RELA, DT_RELACOUNT, DT_RELASZ, ET_DYN, PT_DYNAMIC, PT_GNU_EH_FRAME, PT_LOAD, PT_NULL, PT_TLS,
    SHN_UNDEF, SHT_DYNSYM, SHT_RELA, SHT_SYMTAB, STB_LOCAL,
};
use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::OnceLock;
mod copied;
#[cfg(test)]
mod tests;
/// Whether `.symtab`'s `symbol` was a global definition in its object.
fn eligible(symbol: &Symbol) -> bool {
    !(symbol.binding() == STB_LOCAL && symbol.visibility() == STV_DEFAULT) && symbol.shndx != u32::from(SHN_UNDEF)
}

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
    /// Each procedure linkage entry, by the slot it jumps through.
    entries: OnceLock<FxHashMap<u64, u64>>,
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
    /// What keeps the image's tables as they are, if its link collected
    /// unused sections and knew.
    pub kept: Option<std::sync::Arc<bald_elf_replace_kept::Kept>>,
    /// The current x86 input population remerged to these same properties.
    pub properties_verified: bool,
    /// Lazily test whether a checked GNU PIE proof has old call sources.
    pub has_gnu_hidden_calls: Option<&'a (dyn Fn() -> bool + Sync)>,
    /// What `localized` said of each name asked about.
    asked: std::sync::Mutex<FxHashMap<Vec<u8>, Option<Symbol>>>,
    /// What the table said of each name `globals` looked for: a patch asks
    /// of the same names over and over, and each look reads a million entries.
    looked: std::sync::Mutex<FxHashMap<Vec<u8>, Option<Option<Symbol>>>>,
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
        // (`DT_RELR`'s are re-placed: `bald_elf_replace_relr`. Android's are not.)
        if dynamic.as_ref().is_some_and(|d| d.get(0x6000000f).is_some() || d.get(0x60000011).is_some()) {
            return Err("packed dynamic relocations are not re-placed".into());
        }
        let machine = Machine::of(elf.header.machine);
        // GNU_PROPERTY_X86_FEATURE_1_AND's IBT; on AArch64,
        // GNU_PROPERTY_AARCH64_FEATURE_1_AND's BTI; on RISC-V,
        // GNU_PROPERTY_RISCV_FEATURE_1_AND's landing pads and shadow stack.
        let (guard, features) = match machine {
            Some(Machine::Aarch64) => (0xc0000000, 1),
            Some(Machine::Riscv64) => (0xc0000000, 3),
            Some(Machine::X86_64) | None => (0xc0000002, 1),
        };
        let ibt = elf
            .find(b".note.gnu.property")
            .and_then(|i| {
                bald_elf_types::parse_gnu_properties(elf.bytes(i)?, false, false, elf.sections[i].align, |_| true).ok()
            })
            .is_some_and(|properties| properties.iter().any(|&(kind, value)| kind == guard && value & features != 0));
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
            entries: OnceLock::new(),
            copied: OnceLock::new(),
            localized: None,
            pinned: FxHashMap::default(),
            imported: OnceLock::new(),
            folds: None,
            kept: None,
            properties_verified: false,
            has_gnu_hidden_calls: None,
            asked: std::sync::Mutex::default(),
            looked: std::sync::Mutex::default(),
        })
    }
    /// `.symtab`'s entries, decoded once.
    pub fn symbols(&self) -> Option<&[Symbol]> {
        made(&self.symbols, || self.elf.symbols(self.symtab?)).as_deref()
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
        let table = self.symtab.and_then(|table| self.elf.sections.get(table));
        let strings = table.and_then(|table| self.elf.bytes(usize::try_from(table.link).ok()?));
        let (Some(symbols), Some(strings)) = (self.symbols(), strings) else {
            return found;
        };
        // A large image has a million symbols and few are asked for: each
        // is told from all of them by the first bytes of its name. Mangled
        // names share those by the thousand: one that does is measured.
        // (Not held while the table is read, on every core: one of them may ask too.)
        let looked = || self.looked.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let fresh: Vec<&[u8]> = {
            let looked = looked();
            names.iter().copied().filter(|name| !name.contains(&0) && !looked.contains_key(*name)).collect()
        };
        let named = fresh.clone();
        let (long, short): (Vec<&[u8]>, Vec<&[u8]>) = named.into_iter().partition(|name| name.len() >= 8);
        let mut headed: FxHashMap<&[u8], FxHashSet<&[u8]>> = FxHashMap::default();
        // And of those, most are of no length that is asked for: a name's
        // end is found a word at a time, and it is hashed only then.
        let mut lengths = [false; 1024];
        long.iter().for_each(|name| lengths[name.len().min(1023)] = true);
        long.into_iter().for_each(|name| _ = headed.entry(&name[..8]).or_default().insert(name));
        let hit = |symbol: &Symbol| {
            let rest = strings.get(symbol.name as usize..).filter(|_| eligible(symbol))?;
            let is = |name: &&&[u8]| rest.get(name.len()) == Some(&0) && rest.starts_with(name);
            let long = rest.get(..8).and_then(|head| headed.get(head));
            let long = long.and_then(|named| {
                let name = &rest[..memchr::memchr(0, rest)?];
                lengths[name.len().min(1023)].then(|| named.get(name).copied()).flatten()
            });
            long.or_else(|| short.iter().find(is).copied()).map(|name| (name, self.addressed(*symbol)))
        };
        let hits: Vec<(&[u8], Symbol)> = if fresh.is_empty() {
            Vec::new()
        } else if symbols.len() < 1 << 16 {
            symbols.iter().filter_map(hit).collect()
        } else {
            symbols.par_iter().filter_map(hit).collect()
        };
        let mut said: FxHashMap<&[u8], Option<Symbol>> = FxHashMap::default();
        for (name, symbol) in hits {
            said.entry(name).and_modify(|seen| *seen = None).or_insert(Some(symbol));
        }
        let mut looked = looked();
        looked.extend(fresh.iter().map(|name| (name.to_vec(), said.get(name).copied())));
        found.extend(names.iter().filter_map(|name| Some((name.to_vec(), (*looked.get(*name)?)?))));
        drop(looked);
        self.add_copied_globals(names, &mut found);
        self.add_folded(names, &mut found);
        self.add_localized(names, &mut found);
        for (name, symbol) in found.iter_mut().filter(|_| !self.pinned.is_empty()) {
            if let (Some(symbol), Some(&address)) = (symbol.as_mut(), self.pinned.get(name)) {
                symbol.value = address;
            }
        }
        found
    }
    /// A previous `globals` query's proof of regular-global provenance for a local name.
    /// `None` leaves unqueried names conservative; false excludes a regular-global origin.
    pub fn localized_provenance(&self, name: &[u8]) -> Option<bool> {
        self.asked.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(name).map(Option::is_some)
    }
    /// The globals of sections the link folded, which its `.symtab` leaves
    /// out: each is where the section its own was folded into is.
    fn add_folded(&self, names: &FxHashSet<&[u8]>, found: &mut FxHashMap<Vec<u8>, Option<Symbol>>) {
        let Some(folds) = self.folds.as_deref().filter(|folds| !folds.names.is_empty()) else {
            return;
        };
        for name in names.iter().filter(|name| !found.contains_key(**name)).copied().collect::<Vec<_>>() {
            if let Some(named) = folds.named(name) {
                let within = |section: &&bald_elf_replace_elf::Section| {
                    section.flags & bald_elf_types::SHF_ALLOC != 0
                        && section.addr <= named.address
                        && named.address - section.addr < section.size.max(1)
                };
                let shndx = self.elf.sections.iter().position(|section| within(&section));
                let shndx = shndx.map_or(u32::from(bald_elf_types::SHN_ABS), |index| index as u32);
                let symbol = Symbol {
                    name: 0,
                    info: named.info,
                    other: named.other,
                    shndx,
                    value: named.address,
                    size: named.size,
                };
                found.insert(name.to_vec(), Some(symbol));
            }
        }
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
        let imported = made(&self.imported, || self.import_names());
        let fresh: Vec<&[u8]> = (names.iter().copied())
            .filter(|name| !found.contains_key(*name) && !asked.contains_key(*name) && !imported.contains(name))
            .collect();
        if !fresh.is_empty() {
            asked.extend(fresh.iter().map(|name| (name.to_vec(), None)));
            let mut places: FxHashMap<u64, Vec<Vec<u8>>> = FxHashMap::default();
            for (name, address) in resolve(&fresh) {
                places.entry(address).or_default().push(name);
            }
            let local = |s: &&Symbol| !places.is_empty() && s.binding() == STB_LOCAL && s.shndx != u32::from(SHN_UNDEF);
            for symbol in symbols.iter().filter(local) {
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
        made(&self.named, || self.name_globals()).as_deref().unwrap_or_default()
    }

    fn name_globals(&self) -> Option<Named<'a>> {
        let symbols = self.symbols()?;
        let strings = self.elf.bytes(usize::try_from(self.elf.sections.get(self.symtab?)?.link).ok()?)?;
        let name = |symbol: &Symbol| Some((string(strings, symbol.name)?, self.addressed(*symbol)));
        Some(symbols.par_iter().filter(|symbol| eligible(symbol)).filter_map(name).collect())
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
    pub fn bound_exports(&self, gone: &dyn Fn(u64) -> bool) -> Vec<&'a [u8]> {
        let Some(table) = self.dynsym else {
            return Vec::new();
        };
        let symbols = self.elf.symbols(table).unwrap_or_default();
        // Each once, by its place in the table: the bindings are tens of
        // thousands, and telling names apart by their bytes took 10 ms.
        let mut seen = vec![false; symbols.len()];
        let mut first = |sym: u32| seen.get_mut(sym as usize).is_some_and(|seen| !std::mem::replace(seen, true));
        let defined = |sym: u32| symbols.get(sym as usize).filter(|s| sym != 0 && s.shndx != u32::from(SHN_UNDEF));
        (self.dynamic_relocations().iter())
            .filter(|rela| rela.sym != 0 && !gone(rela.offset) && first(rela.sym))
            .filter_map(|rela| self.elf.symbol_name(table, *defined(rela.sym)?))
            .collect()
    }

    /// Where `.dynsym` has the definition called `name`, by the table the
    /// loader finds one by; `Some(None)` if it has none. None if the image
    /// has no such table, or the name twice: the entries are read in turn.
    pub fn exported(&self, name: &[u8]) -> Option<Option<usize>> {
        let table = self.dynsym?;
        let (symbols, names) = (self.elf.bytes(table)?, self.elf.bytes(self.elf.sections[table].link as usize)?);
        bald_elf_replace_elf::hashed(self.elf.bytes(self.elf.find(b".gnu.hash")?)?, symbols, names, name)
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
        let strings = self.elf.sections[table].link as usize;
        let (Some(symbols), Some(strings)) = (self.elf.bytes(table), self.elf.bytes(strings)) else {
            return found;
        };
        let count = symbols.len() / bald_elf_replace_elf::SYMBOL_SIZE;
        // By the table the loader reads, where the image has one: each
        // definition by its name, and the imports among the entries before
        // the first that table hashes. A shared library's exports are a
        // hundred thousand, and a patch asks this half a dozen times.
        let hash = self.elf.find(b".gnu.hash").and_then(|index| self.elf.bytes(index));
        let quick: Option<Vec<usize>> = hash.and_then(|hash| match defined {
            true => (names.iter().map(|name| bald_elf_replace_elf::hashed(hash, symbols, strings, name)))
                .collect::<Option<Vec<_>>>()
                .map(|found| found.into_iter().flatten().collect()),
            false => bald_elf_replace_elf::u32_at(hash, 4).map(|first| (1..count.min(first as usize)).collect()),
        });
        let mut by_index = FxHashMap::default();
        for index in quick.unwrap_or_else(|| (1..count).collect()) {
            let Some(symbol) = Symbol::read(symbols, index * bald_elf_replace_elf::SYMBOL_SIZE) else {
                continue;
            };
            let exported = symbol.visibility() == STV_DEFAULT
                && symbol.binding() != STB_LOCAL
                && !matches!(symbol.kind(), bald_elf_types::STT_TLS | bald_elf_types::STT_SECTION);
            if (symbol.shndx != u32::from(SHN_UNDEF)) != defined || defined && !exported {
                continue;
            }
            let Some(name) = bald_elf_replace_elf::string(strings, symbol.name) else {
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
        let machine = self.machine.unwrap_or(Machine::X86_64);
        let kinds = machine.kinds();
        // Where a GOT slot's relocation is any pointer's (RISC-V), a slot
        // is one in the GOT: a variable that holds the address is the
        // program's to change.
        let table = self.elf.find(b".got").map(|index| self.elf.sections[index]);
        let slot = |rela: &Rela| {
            kinds.glob_dat != kinds.symbolic
                || rela.addend == 0
                    && table.is_some_and(|got| got.addr <= rela.offset && rela.offset - got.addr < got.size)
        };
        for rela in self.dynamic_relocations() {
            let Some(name) = by_index.get(&rela.sym) else {
                continue;
            };
            let Some(import) = found.get_mut(*name) else {
                continue;
            };
            if rela.kind == kinds.glob_dat {
                if slot(rela) {
                    import.got = Some(rela.offset);
                }
            } else if rela.kind == kinds.thread_offset {
                import.thread_got = Some(rela.offset);
            } else if rela.kind == kinds.jump_slot {
                import.plt_got = Some(rela.offset);
            }
        }
        // Match the image's self-contained PLT entries to their slots:
        // once, for a shared library has tens of thousands.
        let plt_slots = made(&self.entries, || {
            let mut plt_slots = FxHashMap::default();
            for name in [b".plt".as_slice(), b".plt.sec", b".plt.got"] {
                let Some(index) = self.elf.find(name) else {
                    continue;
                };
                let section = self.elf.sections[index];
                let Some(bytes) = self.elf.bytes(index) else {
                    continue;
                };
                for (i, entry) in bytes.as_chunks::<16>().0.iter().enumerate() {
                    let at = section.addr + i as u64 * 16;
                    if let Some(slot) = machine.entry_slot(entry, at) {
                        plt_slots.insert(slot, at);
                    }
                }
            }
            plt_slots
        });
        for import in found.values_mut() {
            import.plt = import.plt_got.or(import.got).and_then(|slot| plt_slots.get(&slot).copied());
            // A slot bound on the first call is its own entry's alone.
            if machine.lazy_slots_are_private() {
                import.plt_got = None;
            }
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
    pub fn check_metadata(&self, object: &Elf<'_>, had: Option<u64>) -> Result<(), String> {
        bald_elf_replace_notes::check(&self.elf, object, had, self.properties_verified)
    }
    /// Accept a remerge only when every property payload is unchanged.
    pub fn verify_properties(&mut self, merged: &[(u32, Vec<u8>)]) -> Result<(), String> {
        bald_elf_replace_notes::verify(&self.elf, merged)?;
        self.properties_verified = true;
        Ok(())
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

    /// The records of the `SHT_RELA` sections the dynamic loader reads that
    /// say something of a symbol, of a slot of the global offset table, or
    /// of anything but a plain address: a position-independent image has a
    /// million records that only add the load address to a word of data,
    /// which no patch asks about here (`rela_dyn` reads them all).
    pub fn dynamic_relocations(&self) -> &[Rela] {
        made(&self.relocations, || {
            let dynsym = self.dynsym.map(|i| i as u32);
            let kinds = self.machine.unwrap_or(Machine::X86_64).kinds();
            let tables =
                [b".got".as_slice(), b".got.plt"].map(|name| self.elf.find(name).map(|i| self.elf.sections[i]));
            let slot = |at: u64| tables.iter().flatten().any(|table| table.addr <= at && at - table.addr < table.size);
            let told = |rela: &Rela| rela.sym != 0 || rela.kind != kinds.relative || slot(rela.offset);
            let mut indirect = Vec::new();
            let mut records = Vec::new();
            for (i, section) in self.elf.sections.iter().enumerate() {
                if section.kind != SHT_RELA || section.flags & bald_elf_types::SHF_ALLOC == 0 {
                    continue;
                }
                let table = self.elf.bytes(i).unwrap_or_default();
                let read = |record: &[u8]| Rela::read(record, 0).filter(told);
                use rayon::slice::ParallelSlice as _;
                let size = bald_elf_replace_elf::RELA_SIZE;
                let relas: Vec<Rela> = if table.len() < size << 16 {
                    table.chunks_exact(size).filter_map(read).collect()
                } else {
                    table.par_chunks_exact(size).filter_map(read).collect()
                };
                for rela in relas {
                    if rela.kind == kinds.irelative {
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

/// A hash of an object's loaded note sections.
pub fn notes(object: &Elf<'_>) -> u64 {
    bald_elf_replace_notes::notes(object)
}
