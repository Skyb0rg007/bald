//! A changed relocatable object as a re-placing patch lays it out: its
//! sections, symbols, relocations and COMDAT groups, and which sections a
//! `--gc-sections` link keeps.

pub mod aliases;
pub mod folded;
pub mod trim;

use bald_elf_replace_elf::{Elf, Rela, Symbol, u32_at};
use bald_elf_types::{
    EM_AARCH64, EM_RISCV, EM_X86_64, ET_REL, SHF_ALLOC, SHF_LINK_ORDER, SHT_FINI_ARRAY, SHT_GROUP, SHT_INIT_ARRAY,
    SHT_NOTE, SHT_PREINIT_ARRAY, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, STT_SECTION,
};

pub struct Object<'a> {
    pub elf: Elf<'a>,
    pub symtab: usize,
    pub symbols: Vec<Symbol>,
    /// Each section's relocation table, if it has one.
    pub relocations: Vec<Option<usize>>,
    /// Each section's group, an index into `groups`.
    pub group_of: Vec<Option<usize>>,
    pub groups: Vec<Group<'a>>,
    /// Where the input's bytes are mapped: what tells this object from the
    /// link's other inputs. `elf.data` is elsewhere for an object read in
    /// another form than its file's ([`Object::parse_in`]).
    pub identity: usize,
}

/// The copies of the objects a patch reads in another form than their
/// files' ([`trim`]), kept while the objects are.
#[derive(Default)]
pub struct Copies(std::sync::OnceLock<Box<Kept>>);

struct Kept {
    bytes: Vec<u8>,
    next: std::sync::OnceLock<Box<Kept>>,
}

impl Copies {
    fn keep(&self, bytes: Vec<u8>) -> &[u8] {
        let mut copy = Box::new(Kept { bytes, next: std::sync::OnceLock::new() });
        let mut slot = &self.0;
        loop {
            // Taken already: the next one, then.
            copy = match slot.set(copy) {
                Ok(()) => return slot.get().map_or(&[], |kept| kept.bytes.as_slice()),
                Err(copy) => copy,
            };
            if let Some(taken) = slot.get() {
                slot = &taken.next;
            }
        }
    }
}

/// A `SHT_GROUP` section: its signature and members.
pub struct Group<'a> {
    pub signature: &'a [u8],
    pub comdat: bool,
    pub members: Vec<usize>,
}

/// A relocatable object that holds and defines nothing: what an archive
/// member that went away is now, whatever the image's machine.
pub fn empty() -> &'static [u8] {
    static EMPTY: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
        let names = b"\0.symtab\0.strtab\0.shstrtab\0";
        let mut out = vec![0u8; 64];
        out[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
        out[16..18].copy_from_slice(&ET_REL.to_le_bytes());
        out[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        out[52..54].copy_from_slice(&64u16.to_le_bytes());
        out[58..60].copy_from_slice(&64u16.to_le_bytes());
        out[60..62].copy_from_slice(&4u16.to_le_bytes());
        out[62..64].copy_from_slice(&3u16.to_le_bytes());
        // The null symbol, an empty string table, the section names.
        out.extend_from_slice(&[0; 25]);
        out.extend_from_slice(names);
        out.resize(out.len().div_ceil(8) * 8, 0);
        let shoff = out.len() as u64;
        out[40..48].copy_from_slice(&shoff.to_le_bytes());
        let sections: [(u32, u32, u64, u64, u32, u32, u64); 4] = [
            (0, 0, 0, 0, 0, 0, 0),
            (1, SHT_SYMTAB, 64, 24, 2, 1, 24),
            (9, SHT_STRTAB, 88, 1, 0, 0, 0),
            (17, SHT_STRTAB, 89, names.len() as u64, 0, 0, 0),
        ];
        for (name, kind, offset, size, link, info, entsize) in sections {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&link.to_le_bytes());
            out.extend_from_slice(&info.to_le_bytes());
            out.extend_from_slice(&1u64.to_le_bytes());
            out.extend_from_slice(&entsize.to_le_bytes());
        }
        out
    });
    &EMPTY
}

impl<'a> Object<'a> {
    /// The object as a patch lays it out, or why it cannot: a RISC-V
    /// object without the alignment padding a link trims, in a copy
    /// `copies` keeps.
    pub fn parse_in(data: &'a [u8], copies: &'a Copies) -> Result<Self, String> {
        match trim::trimmed(data)? {
            Some(copy) => Ok(Self { identity: data.as_ptr() as usize, ..Self::parse(copies.keep(copy))? }),
            None => Self::parse(data),
        }
    }

    /// The object as its file has it, or why a patch cannot read it.
    pub fn parse(data: &'a [u8]) -> Result<Self, String> {
        let elf = Elf::parse(data).ok_or("a changed object is not ELF64 little-endian")?;
        if elf.header.kind != ET_REL || !matches!(elf.header.machine, EM_X86_64 | EM_AARCH64 | EM_RISCV) {
            return Err("a changed object is not an x86-64, AArch64 or RISC-V relocatable object".into());
        }
        let symtab = (0..elf.sections.len())
            .find(|&i| elf.sections[i].kind == SHT_SYMTAB)
            .ok_or("a changed object has no symbol table")?;
        let symbols = elf.symbols(symtab).ok_or("a changed object's symbols are malformed")?;
        for (index, symbol) in symbols.iter().enumerate() {
            if symbol.shndx < 0xff00 && symbol.shndx as usize >= elf.sections.len() {
                return Err(format!(
                    "symbol {index} section index {} exceeds {} sections",
                    symbol.shndx,
                    elf.sections.len()
                ));
            }
        }
        let mut relocations = vec![None; elf.sections.len()];
        let mut group_of = vec![None; elf.sections.len()];
        let mut groups = Vec::new();
        for (i, section) in elf.sections.iter().enumerate() {
            match section.kind {
                SHT_REL => return Err("a changed object has REL relocations".into()),
                SHT_RELA | bald_elf_types::SHT_CREL => {
                    // A compact table may leave its addends in the section.
                    let explicit = || elf.bytes(i).and_then(|table| bald_elf_crel::has_addends(table).ok());
                    if section.kind != SHT_RELA && (explicit() != Some(true) || elf.relas(i).is_none()) {
                        return Err("a changed object has relocations without addends".into());
                    }
                    let target = usize::try_from(section.info).map_err(|_| "bad relocation target")?;
                    let slot = relocations.get_mut(target).ok_or("a relocation table names no section")?;
                    if slot.replace(i).is_some() {
                        return Err("a section has two relocation tables".into());
                    }
                }
                SHT_GROUP => {
                    let body = elf.bytes(i).ok_or("a group is malformed")?;
                    let flags = u32_at(body, 0).ok_or("a group is empty")?;
                    let signature = symbols
                        .get(usize::try_from(section.info).map_err(|_| "bad group signature")?)
                        .and_then(|&symbol| {
                            // A section symbol's group is named after the section.
                            if symbol.kind() == STT_SECTION {
                                elf.section_name(usize::try_from(symbol.shndx).ok()?)
                            } else {
                                elf.symbol_name(symtab, symbol)
                            }
                        })
                        .ok_or("a group's signature is malformed")?;
                    let members = (1..body.len() / 4)
                        .map(|k| u32_at(body, k * 4).and_then(|m| usize::try_from(m).ok()))
                        .collect::<Option<Vec<_>>>()
                        .ok_or("a group's members are malformed")?;
                    for &member in &members {
                        *group_of.get_mut(member).ok_or("a group names no section")? = Some(groups.len());
                    }
                    groups.push(Group { signature, comdat: flags & 1 != 0, members });
                }
                _ => {}
            }
        }
        Ok(Self { elf, symtab, symbols, relocations, group_of, groups, identity: data.as_ptr() as usize })
    }

    /// Whether the object is of `machine`, as every object a patch lays
    /// out in an image of that machine must be. The object that stands for
    /// a member that went away holds nothing of any machine.
    pub fn of_machine(&self, machine: u16) -> bool {
        self.elf.header.machine == machine || std::ptr::eq(self.elf.data, empty())
    }

    pub fn section_name(&self, index: usize) -> &'a [u8] {
        self.elf.section_name(index).unwrap_or_default()
    }

    pub fn symbol_name(&self, index: usize) -> &'a [u8] {
        self.symbols.get(index).and_then(|&symbol| self.elf.symbol_name(self.symtab, symbol)).unwrap_or_default()
    }

    /// The relocations against section `index`.
    pub fn relocations_of(&self, index: usize) -> Vec<Rela> {
        self.relocations.get(index).copied().flatten().and_then(|table| self.elf.relas(table)).unwrap_or_default()
    }

    /// The relocations against section `index` a patch applies: all but
    /// the `__tls_get_addr` calls of x86-64's general- and local-dynamic
    /// accesses, which become local-exec in an executable and call nothing.
    pub fn applied_relocations_of(&self, index: usize) -> Vec<Rela> {
        let mut relocations = self.relocations_of(index);
        // The same numbers are other types on other machines. RISC-V's
        // marks of what a link may relax apply nothing.
        if self.elf.header.machine == EM_RISCV {
            relocations.retain(|r| !matches!(r.kind, bald_elf_types::R_RISCV_NONE | bald_elf_types::R_RISCV_RELAX));
        }
        if self.elf.header.machine != EM_X86_64 {
            return relocations;
        }
        let calls: Vec<u64> = (relocations.iter())
            .filter_map(|r| match r.kind {
                // data16 lea x@tlsgd(%rip),%rdi; data16 data16 rex.W call
                bald_elf_types::R_X86_64_TLSGD => Some(r.offset + 8),
                // lea x@tlsld(%rip),%rdi; call
                bald_elf_types::R_X86_64_TLSLD => Some(r.offset + 5),
                _ => None,
            })
            .collect();
        if !calls.is_empty() {
            relocations.retain(|r| !calls.contains(&r.offset));
        }
        relocations
    }

    /// Whether section `index` is one a link places in memory.
    pub fn allocated(&self, index: usize) -> bool {
        self.elf.sections.get(index).is_some_and(|s| s.flags & SHF_ALLOC != 0)
    }

    /// Sections a patch never lays out: they describe the object, not its image.
    pub fn ignored_by_patch(&self, index: usize) -> bool {
        let section = self.elf.sections[index];
        section.flags & SHF_ALLOC == 0
            || section.kind == SHT_GROUP
            || self.section_name(index) == b".eh_frame"
            || (section.kind == SHT_NOTE && self.section_name(index) == b".note.gnu.property")
    }

    /// Sections whose place in their output section is their meaning.
    pub fn ordered(&self, index: usize) -> bool {
        let section = self.elf.sections[index];
        let name = self.section_name(index);
        matches!(section.kind, SHT_INIT_ARRAY | SHT_FINI_ARRAY | SHT_PREINIT_ARRAY)
            || name.starts_with(b".ctors")
            || name.starts_with(b".dtors")
            || name.starts_with(b".init")
            || name.starts_with(b".fini")
            || (section.kind == SHT_NOTE && section.flags & SHF_ALLOC != 0)
    }

    /// The sections a `--gc-sections` link keeps, from `roots`: each kept
    /// section keeps every section its relocations reach, other than those
    /// `skip` names (`.eh_frame`, whose records follow their functions, and
    /// sections a discarded group holds).
    pub fn live(&self, roots: impl IntoIterator<Item = usize>, skip: &dyn Fn(usize) -> bool) -> Vec<bool> {
        // Index reverse sh_link edges once, rather than scanning all headers
        // for every newly marked section.
        let mut dependents = vec![Vec::new(); self.elf.sections.len()];
        for (i, header) in self.elf.sections.iter().enumerate() {
            if header.flags & SHF_LINK_ORDER != 0
                && let Some(targets) = dependents.get_mut(header.link as usize)
            {
                targets.push(i);
            }
        }
        let mut expanded_groups = vec![false; self.groups.len()];
        let mut live = vec![false; self.elf.sections.len()];
        let mut pending: Vec<usize> = Vec::new();
        for root in roots {
            if let Some(slot) = live.get_mut(root)
                && !*slot
            {
                *slot = true;
                pending.push(root);
            }
        }
        while let Some(section) = pending.pop() {
            let siblings =
                self.group_of[section].filter(|&group| !std::mem::replace(&mut expanded_groups[group], true));
            for target in dependents[section]
                .iter()
                .copied()
                .chain(siblings.into_iter().flat_map(|group| self.groups[group].members.iter().copied()))
            {
                if !skip(target) && !live[target] {
                    live[target] = true;
                    pending.push(target);
                }
            }
            for rela in self.relocations_of(section) {
                let Some(symbol) = self.symbols.get(rela.sym as usize) else {
                    continue;
                };
                if !symbol.in_section() {
                    continue;
                }
                let target = symbol.shndx as usize;
                if skip(target) {
                    continue;
                }
                if let Some(slot) = live.get_mut(target)
                    && !*slot
                {
                    *slot = true;
                    pending.push(target);
                }
            }
        }
        live
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_follows_groups_and_reverse_link_order_transitively() {
        let mut object = Object::parse(empty()).unwrap();
        object.elf.sections = vec![bald_elf_replace_elf::Section::default(); 6];
        object.elf.sections[3].flags = SHF_LINK_ORDER;
        object.elf.sections[3].link = 2;
        object.elf.sections[4].flags = SHF_LINK_ORDER;
        object.elf.sections[4].link = 3;
        object.groups = vec![Group { signature: b"g", comdat: true, members: vec![1, 2] }];
        object.group_of = vec![None, Some(0), Some(0), None, None, None];
        object.relocations = vec![None; 6];
        assert_eq!(object.live([1], &|_| false), [false, true, true, true, true, false]);
        assert_eq!(object.live([1], &|i| i == 3), [false, true, true, false, false, false]);
    }

    #[test]
    fn rejects_invalid_local_section_before_live_roots() {
        let mut bytes = empty().to_vec();
        bytes[70..72].copy_from_slice(&0x800du16.to_le_bytes());
        let error = Object::parse(&bytes).err().expect("invalid local symbol accepted");
        assert!(error.contains("section index 32781 exceeds 4 sections"));
    }

    #[test]
    fn the_empty_object_defines_nothing() {
        let object = Object::parse(empty()).unwrap();
        assert_eq!(object.symbols.len(), 1);
        assert_eq!(object.section_name(1), b".symtab");
    }
}

pub mod identity;
