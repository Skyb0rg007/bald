//! A canonical, order-insensitive model of a linked ELF64 file.
//!
//! Addresses are replaced by `symbol+offset` (or a section name) so that two
//! outputs whose cosmetic orders differ produce the same model. Orders a
//! program can observe stay ordered: `DT_NEEDED`, init/fini arrays and
//! IRELATIVE relocations.
use anyhow::{Context, Result, bail, ensure};
use bald_elf_abi::{Dyn, Ehdr, Rela, Shdr, Sym, Verdaux, Verdef, Vernaux, Verneed};
use bald_elf_types::Arch;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher};
use std::collections::BTreeMap;
use std::hash::Hasher;

const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHT_DYNAMIC: u32 = 6;
const SHT_DYNSYM: u32 = 11;
const SHT_SYMTAB: u32 = 2;
const SHT_INIT_ARRAY: u32 = 14;
const SHT_FINI_ARRAY: u32 = 15;
const SHT_PREINIT_ARRAY: u32 = 16;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
const SHF_ALLOC: u64 = 2;
const SHF_TLS: u64 = 0x400;
const DT_NEEDED: i64 = 1;
const DT_SONAME: i64 = 14;
const DT_RPATH: i64 = 15;
const DT_RUNPATH: i64 = 29;
const DT_FLAGS: i64 = 30;
const DT_FLAGS_1: i64 = 0x6fff_fffb;
const STT_SECTION: u8 = 3;

/// A multiset of canonical strings.
pub type Bag = BTreeMap<String, usize>;

fn add(bag: &mut Bag, key: String) {
    *bag.entry(key).or_default() += 1;
}

/// The canonical facts of one output.
#[derive(Default)]
pub struct Model {
    pub(crate) sections: BTreeMap<String, String>,
    pub(crate) segments: Bag,
    pub(crate) ordered: BTreeMap<&'static str, Vec<String>>,
    pub(crate) dynamic: Bag,
    pub(crate) dynsym: Bag,
    pub(crate) symtab: Bag,
    pub(crate) dyn_relocs: Bag,
    /// Per named symbol: its bytes with relocated fields masked, and its
    /// relocations as targets (only when the output carries `--emit-relocs`).
    pub(crate) contents: Bag,
    pub notes: Vec<String>,
}

struct Elf<'a> {
    data: &'a [u8],
    arch: Option<Arch>,
    sections: Vec<Shdr>,
    names: Vec<String>,
}

fn read<T: bytemuck::Pod>(data: &[u8], at: usize) -> Result<T> {
    let bytes = data.get(at..at + size_of::<T>()).context("truncated ELF structure")?;
    Ok(bytemuck::pod_read_unaligned(bytes))
}

fn c_str(data: &[u8], at: usize) -> String {
    let rest = data.get(at..).unwrap_or_default();
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).into_owned()
}

impl<'a> Elf<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        ensure!(data.get(..4) == Some(b"\x7fELF"), "not an ELF file");
        ensure!(data.get(4) == Some(&2) && data.get(5) == Some(&1), "only little-endian ELF64 is supported");
        let ehdr: Ehdr = read(data, 0)?;
        let (shoff, shnum) = (ehdr.e_shoff as usize, usize::from(ehdr.e_shnum));
        let sections: Vec<Shdr> =
            (0..shnum).map(|i| read::<Shdr>(data, shoff + i * size_of::<Shdr>())).collect::<Result<_>>()?;
        let shstr = sections.get(usize::from(ehdr.e_shstrndx)).context("missing section-name table")?;
        let names = sections.iter().map(|s| c_str(data, shstr.sh_offset as usize + s.sh_name as usize)).collect();
        Ok(Self { data, arch: Arch::from_machine(ehdr.e_machine), sections, names })
    }

    fn bytes(&self, s: &Shdr) -> &'a [u8] {
        if s.sh_type == SHT_NOBITS {
            return &[];
        }
        self.data.get(s.sh_offset as usize..(s.sh_offset + s.sh_size) as usize).unwrap_or_default()
    }

    fn table<T: bytemuck::Pod>(&self, s: &Shdr) -> Vec<T> {
        let bytes = self.bytes(s);
        (0..bytes.len() / size_of::<T>()).filter_map(|i| read(bytes, i * size_of::<T>()).ok()).collect()
    }

    fn find(&self, kind: u32) -> Option<usize> {
        self.sections.iter().position(|s| s.sh_type == kind)
    }
}

/// Defined symbols by address, for turning an address into `name+offset`.
struct Places {
    /// (start, end, name), sorted by start; covering symbols only.
    symbols: Vec<(u64, u64, String)>,
    /// (start, end, name) of allocated sections.
    sections: Vec<(u64, u64, String)>,
}

impl Places {
    fn name(&self, address: u64) -> String {
        let at = self.symbols.partition_point(|s| s.0 <= address);
        // The innermost covering symbol: scan back over a few that start earlier.
        for (start, end, name) in self.symbols[..at].iter().rev().take(8) {
            if address < *end || (address == *start && start == end) {
                return format!("{name}+{:#x}", address - start);
            }
        }
        let at = self.sections.partition_point(|s| s.0 <= address);
        match at.checked_sub(1).map(|i| &self.sections[i]) {
            Some((start, end, name)) if address < *end || start == end => format!("[{name}]"),
            _ => format!("[{address:#x}]"),
        }
    }
}

struct Symbols {
    syms: Vec<Sym>,
    names: Vec<String>,
    versions: Vec<String>,
}

fn symbols(elf: &Elf<'_>, index: usize) -> Symbols {
    let section = &elf.sections[index];
    let syms: Vec<Sym> = elf.table(section);
    let strtab = elf.sections.get(section.sh_link as usize).map_or(&[][..], |s| elf.bytes(s));
    let names = syms.iter().map(|s| c_str(strtab, s.st_name as usize)).collect();
    let versions = if section.sh_type == SHT_DYNSYM { versions(elf, syms.len()) } else { Vec::new() };
    Symbols { syms, names, versions }
}

/// `@VERSION` (or `@@VERSION` for a default definition) per dynamic symbol.
fn versions(elf: &Elf<'_>, count: usize) -> Vec<String> {
    let Some(versym) = elf.find(SHT_GNU_VERSYM) else {
        return Vec::new();
    };
    let indices: Vec<u16> = elf.table(&elf.sections[versym]);
    let mut names: FxHashMap<u16, String> = FxHashMap::default();
    let strtab_of = |s: &Shdr| elf.sections.get(s.sh_link as usize).map_or(&[][..], |t| elf.bytes(t));
    if let Some(i) = elf.find(SHT_GNU_VERNEED) {
        let (bytes, strtab) = (elf.bytes(&elf.sections[i]), strtab_of(&elf.sections[i]));
        let mut at = 0usize;
        while let Ok(need) = read::<Verneed>(bytes, at) {
            let mut aux = at + need.vn_aux as usize;
            for _ in 0..need.vn_cnt {
                let Ok(entry) = read::<Vernaux>(bytes, aux) else { break };
                names.insert(entry.vna_other & 0x7fff, c_str(strtab, entry.vna_name as usize));
                aux += entry.vna_next as usize;
            }
            if need.vn_next == 0 {
                break;
            }
            at += need.vn_next as usize;
        }
    }
    if let Some(i) = elf.find(SHT_GNU_VERDEF) {
        let (bytes, strtab) = (elf.bytes(&elf.sections[i]), strtab_of(&elf.sections[i]));
        let mut at = 0usize;
        while let Ok(def) = read::<Verdef>(bytes, at) {
            if let Ok(aux) = read::<Verdaux>(bytes, at + def.vd_aux as usize) {
                names.insert(def.vd_ndx, c_str(strtab, aux.vda_name as usize));
            }
            if def.vd_next == 0 {
                break;
            }
            at += def.vd_next as usize;
        }
    }
    (0..count)
        .map(|i| match indices.get(i) {
            Some(&v) if v & 0x7fff > 1 => {
                let name = names.get(&(v & 0x7fff)).cloned().unwrap_or_else(|| format!("#{}", v & 0x7fff));
                if v & 0x8000 != 0 { format!("@{name}") } else { format!("@@{name}") }
            }
            _ => String::new(),
        })
        .collect()
}

fn symbol_key(elf: &Elf<'_>, table: &Symbols, i: usize) -> String {
    let s = &table.syms[i];
    if s.st_info & 0xf == STT_SECTION {
        let section = elf.names.get(usize::from(s.st_shndx)).map_or("?", String::as_str);
        return format!("SECTION {section}");
    }
    let section = match s.st_shndx {
        0 => "UND".to_owned(),
        0xfff1 => "ABS".to_owned(),
        0xfff2 => "COM".to_owned(),
        n => elf.names.get(usize::from(n)).cloned().unwrap_or_else(|| format!("#{n}")),
    };
    let version = table.versions.get(i).map_or("", String::as_str);
    format!(
        "{}{} type={} bind={} vis={} sec={} size={}",
        table.names[i],
        version,
        s.st_info & 0xf,
        s.st_info >> 4,
        s.st_other & 3,
        section,
        { s.st_size }
    )
}

/// Extract the canonical model of `data`.
pub(crate) fn model(data: &[u8]) -> Result<Model> {
    let elf = Elf::parse(data)?;
    let mut m = Model::default();
    let mut seen: FxHashMap<&str, usize> = FxHashMap::default();
    for (s, name) in elf.sections.iter().zip(&elf.names).skip(1) {
        let n = seen.entry(name).or_default();
        let key = if *n == 0 { name.clone() } else { format!("{name}#{n}") };
        *n += 1;
        m.sections.insert(
            key,
            format!(
                "type={:#x} flags={:#x} size={:#x} align={} entsize={}",
                { s.sh_type },
                { s.sh_flags },
                { s.sh_size },
                { s.sh_addralign },
                { s.sh_entsize }
            ),
        );
    }
    let ehdr: Ehdr = read(data, 0)?;
    for i in 0..usize::from(ehdr.e_phnum) {
        let p: bald_elf_abi::Phdr = read(data, ehdr.e_phoff as usize + i * size_of::<bald_elf_abi::Phdr>())?;
        add(&mut m.segments, format!("type={:#x} flags={} align={:#x}", p.p_type, p.p_flags, p.p_align));
    }
    let symtab = elf.find(SHT_SYMTAB).map(|i| symbols(&elf, i));
    let dynsym = elf.find(SHT_DYNSYM).map(|i| symbols(&elf, i));
    let mut places = Places { symbols: Vec::new(), sections: Vec::new() };
    for (s, name) in elf.sections.iter().zip(&elf.names) {
        // `.tbss` occupies no addresses of its own; it overlaps what follows.
        let tbss = s.sh_type == SHT_NOBITS && s.sh_flags & SHF_TLS != 0;
        if s.sh_flags & SHF_ALLOC != 0 && !tbss {
            places.sections.push((s.sh_addr, s.sh_addr + s.sh_size, name.clone()));
        }
    }
    places.sections.sort();
    for table in symtab.iter().chain(&dynsym) {
        for (s, name) in table.syms.iter().zip(&table.names) {
            // Only sized functions and objects name places: both linkers
            // keep those, while assembler locals (`.LC*`) and TLS offsets
            // (not addresses) would name the same place differently.
            let kind = s.st_info & 0xf;
            if s.st_shndx != 0 && s.st_shndx < 0xff00 && matches!(kind, 1 | 2 | 10) && s.st_size > 0 && !name.is_empty()
            {
                places.symbols.push((s.st_value, s.st_value + s.st_size, name.clone()));
            }
        }
    }
    places.symbols.sort();
    places.symbols.dedup();
    for (table, bag) in [(&dynsym, &mut m.dynsym), (&symtab, &mut m.symtab)] {
        if let Some(table) = table {
            for i in 1..table.syms.len() {
                let local = table.syms[i].st_info >> 4 == 0;
                if local && table.names[i].starts_with(".L") {
                    continue;
                }
                add(bag, symbol_key(&elf, table, i));
            }
        }
    }
    if let Some(i) = elf.find(SHT_DYNAMIC) {
        let strtab = elf.sections.get(elf.sections[i].sh_link as usize).map_or(&[][..], |s| elf.bytes(s));
        let mut needed = Vec::new();
        for d in elf.table::<Dyn>(&elf.sections[i]) {
            match d.d_tag {
                0 => break,
                DT_NEEDED => needed.push(c_str(strtab, d.d_val as usize)),
                DT_SONAME | DT_RPATH | DT_RUNPATH => {
                    add(&mut m.dynamic, format!("{}={}", d.d_tag, c_str(strtab, d.d_val as usize)))
                }
                DT_FLAGS | DT_FLAGS_1 => add(&mut m.dynamic, format!("{}={:#x}", d.d_tag, d.d_val)),
                tag => add(&mut m.dynamic, format!("{tag:#x}")),
            }
        }
        m.ordered.insert("DT_NEEDED", needed);
    }
    let dynamic_fields = relocations(&elf, &places, dynsym.as_ref(), symtab.as_ref(), &mut m)?;
    for (kind, label) in
        [(SHT_INIT_ARRAY, "init_array"), (SHT_FINI_ARRAY, "fini_array"), (SHT_PREINIT_ARRAY, "preinit_array")]
    {
        let mut entries = Vec::new();
        for s in elf.sections.iter().filter(|s| s.sh_type == kind) {
            let bytes = elf.bytes(s);
            for i in 0..bytes.len() / 8 {
                // A position-independent entry may be filled only at load time.
                let place = s.sh_addr + (i * 8) as u64;
                entries.push(
                    dynamic_fields
                        .get(&place)
                        .cloned()
                        .unwrap_or_else(|| places.name(read::<u64>(bytes, i * 8).unwrap_or_default())),
                );
            }
        }
        m.ordered.insert(label, entries);
    }
    Ok(m)
}

/// Returns the dynamic relocation target at each relocated place.
fn relocations(
    elf: &Elf<'_>,
    places: &Places,
    dynsym: Option<&Symbols>,
    symtab: Option<&Symbols>,
    m: &mut Model,
) -> Result<FxHashMap<u64, String>> {
    let mut fields = FxHashMap::default();
    let irelative = match elf.arch {
        Some(Arch::X86_64) => 37,
        Some(Arch::Aarch64) => 1032,
        _ => u32::MAX,
    };
    let mut iplt = Vec::new();
    // Static relocations kept by --emit-relocs: (place, width, mask, target).
    let mut kept: Vec<(u64, usize, u64, String)> = Vec::new();
    for s in &elf.sections {
        if s.sh_type != SHT_RELA {
            continue;
        }
        let linked = elf.sections.get(s.sh_link as usize).map(|t| t.sh_type);
        let table = match linked {
            Some(SHT_DYNSYM) => dynsym,
            Some(SHT_SYMTAB) => symtab,
            _ => None,
        };
        let dynamic = s.sh_flags & SHF_ALLOC != 0;
        let relas: Vec<Rela> = elf.table(s);
        for r in &relas {
            let (kind, index) = ((r.r_info & 0xffff_ffff) as u32, (r.r_info >> 32) as usize);
            let symbol = match table {
                Some(t) if index != 0 => Some(match t.syms.get(index) {
                    Some(sym) if sym.st_info & 0xf == STT_SECTION => {
                        let base = elf.sections.get(usize::from(sym.st_shndx)).map_or(0, |s| s.sh_addr);
                        places.name(base.wrapping_add_signed(r.r_addend))
                    }
                    // A defined local (or unsized) symbol names an address,
                    // which another linker may reach through a section
                    // symbol. Globals keep their names.
                    Some(sym)
                        if !dynamic
                            && sym.st_shndx != 0
                            && sym.st_shndx < 0xff00
                            && sym.st_info & 0xf != 6
                            && (sym.st_info >> 4 == 0 || sym.st_size == 0) =>
                    {
                        // A PC-relative addend is biased by the field's end.
                        let bias = if relocation_class_pc(elf.arch, kind) { 4 } else { 0 };
                        places.name(sym.st_value.wrapping_add_signed(r.r_addend + bias))
                    }
                    _ => {
                        let name = t.names.get(index).map_or("?", String::as_str);
                        let version = t.versions.get(index).map_or("", String::as_str);
                        format!("{name}{version}{:+}", { r.r_addend })
                    }
                }),
                _ => None,
            };
            if dynamic {
                let target = symbol.unwrap_or_else(|| places.name(r.r_addend as u64));
                if kind == irelative {
                    iplt.push(target.clone());
                }
                // The field's bytes depend on --apply-dynamic-relocs; its
                // meaning is this relocation, compared below.
                kept.push((r.r_offset, 8, 0, String::new()));
                fields.insert(r.r_offset, target.clone());
                add(&mut m.dyn_relocs, format!("{kind} at={} -> {target}", places.name(r.r_offset)));
            } else if let Some(arch) = elf.arch {
                let (width, mask) = bald_icf_relocations::field(arch, kind);
                let class = relocation_class(arch, kind);
                let target = symbol.unwrap_or_else(|| format!("{:+}", { r.r_addend }));
                kept.push((r.r_offset, width, mask, format!("{class}:{target}")));
            }
        }
    }
    m.ordered.insert("IRELATIVE", iplt);
    contents(elf, symtab, &mut kept, m)?;
    Ok(fields)
}

fn relocation_class_pc(arch: Option<Arch>, kind: u32) -> bool {
    matches!((arch, kind), (Some(Arch::X86_64), 2 | 4 | 9 | 41 | 42))
}

/// An emitted relocation's type, folding the x86-64 PC-relative family: a
/// linker may record a relaxed GOT load as PC32, or keep its original type.
/// The relaxed instruction's opcode, outside the field, still differs.
fn relocation_class(arch: Arch, kind: u32) -> u32 {
    match (arch, kind) {
        (Arch::X86_64, 2 | 4 | 9 | 41 | 42) => 2,
        _ => kind,
    }
}

/// Each named function's and object's bytes, relocated fields masked, plus
/// its relocations' targets relative to its start.
fn contents(
    elf: &Elf<'_>,
    symtab: Option<&Symbols>,
    kept: &mut [(u64, usize, u64, String)],
    m: &mut Model,
) -> Result<()> {
    let Some(table) = symtab else {
        m.notes.push("no .symtab: symbol contents not compared".to_owned());
        return Ok(());
    };
    if kept.iter().all(|k| k.3.is_empty()) {
        m.notes.push("no --emit-relocs relocations: contents compared byte for byte".to_owned());
    }
    kept.par_sort_unstable_by(|a, b| (a.0, &a.3).cmp(&(b.0, &b.3)));
    let kept = &*kept;
    let keys: Vec<String> = (1..table.syms.len())
        .into_par_iter()
        .filter_map(|i| {
            let s = &table.syms[i];
            let kind = s.st_info & 0xf;
            if !(kind == 1 || kind == 2) || s.st_size == 0 || s.st_shndx == 0 || s.st_shndx >= 0xff00 {
                return None;
            }
            let section = elf.sections.get(usize::from(s.st_shndx))?;
            if section.sh_type == SHT_NOBITS || section.sh_flags & SHF_ALLOC == 0 {
                return None;
            }
            let start = s.st_value.checked_sub(section.sh_addr)? as usize;
            let mut bytes = elf.bytes(section).get(start..start + s.st_size as usize)?.to_vec();
            let mut hash = FxHasher::default();
            let first = kept.partition_point(|k| k.0 < s.st_value);
            for (place, width, mask, target) in kept[first..].iter().take_while(|k| k.0 < s.st_value + s.st_size) {
                let at = (place - s.st_value) as usize;
                let end = (at + width).min(bytes.len());
                if *mask != 0 && *width <= 8 {
                    let mut word = [0u8; 8];
                    word[..end - at].copy_from_slice(&bytes[at..end]);
                    let value = u64::from_le_bytes(word) & !mask;
                    bytes[at..end].copy_from_slice(&value.to_le_bytes()[..end - at]);
                } else {
                    bytes[at..end].fill(0);
                }
                hash.write_usize(at);
                hash.write(target.as_bytes());
            }
            hash.write(&bytes);
            if std::env::var_os("BALD_EQUIV_EXPLAIN")
                .is_some_and(|name| name.as_encoded_bytes() == table.names[i].as_bytes())
            {
                let relocs: Vec<_> = kept[first..]
                    .iter()
                    .take_while(|k| k.0 < s.st_value + s.st_size)
                    .map(|k| (k.0 - s.st_value, &k.3))
                    .collect();
                eprintln!("explain {}: relocs {relocs:?}\n  bytes {bytes:02x?}", table.names[i]);
            }
            Some(format!("{} {:016x}", table.names[i], hash.finish()))
        })
        .collect();
    for key in keys {
        add(&mut m.contents, key);
    }
    Ok(())
}

/// Read and model the file at `path`.
pub fn model_file(path: &std::path::Path) -> Result<Model> {
    let file = std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    // SAFETY: a read-only private mapping of a file this tool does not write.
    let map = unsafe { memmap2::Mmap::map(&file) }.with_context(|| format!("cannot map {}", path.display()))?;
    if map.len() < 64 {
        bail!("{}: too small for ELF", path.display());
    }
    model(&map).with_context(|| path.display().to_string())
}
