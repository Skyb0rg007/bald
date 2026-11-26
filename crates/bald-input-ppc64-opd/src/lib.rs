//! Prepare a big-endian ppc64 ELFv1 object for the ELFv2-shaped link.
//!
//! In ELFv1 a function's symbol names its *descriptor* — three words in
//! `.opd`: the code address, the TOC pointer and an environment word — and
//! the compiler emits one per function, each described by an
//! `R_PPC64_ADDR64` against the code and an `R_PPC64_TOC`. Keeping the
//! descriptors as ordinary data gives every function pointer, `.dynsym`
//! entry, `e_entry` and `DT_INIT` its descriptor without further work, and
//! a call reads the code address out of the descriptor's relocation.
//!
//! Two things are rewritten, once, on the transcoded image, before the
//! parser sees it:
//!
//! * An `.opd` holding several descriptors is split into one input section
//!   per descriptor (sharing the bytes, each with its slice of `.rela.opd`).
//!   Otherwise a reference to any function of the object would keep every
//!   function of it alive through their shared `.opd`, and garbage
//!   collection would find nothing to collect. This is the job mold does by
//!   discarding `.opd` and synthesizing descriptors, done with sections so
//!   GC, ICF and `-r` need no special case: a descriptor lives while
//!   something names the function, and keeps its code alive. References to
//!   `.opd`'s section symbol are moved to the function symbol at that
//!   descriptor.
//! * `R_PPC64_TOC` names no symbol ("this module's TOC pointer"). It is
//!   pointed at `.TOC.`, which bald defines, so the descriptor's second word
//!   is an absolute reference like any other — relocated, and given a
//!   `RELATIVE` record in a position-independent output, by the same code.

use anyhow::{Context, Result};
use bald_elf_abi::{Ehdr, Rela, Shdr, Sym};
use bald_elf_ppc64_abi::{EF_PPC64_ABI, R_PPC64_ADDR64, R_PPC64_TOC};
use bald_elf_types::{
    ET_REL, SHF_GROUP, SHF_LINK_ORDER, SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX, SHT_PROGBITS, SHT_RELA, SHT_STRTAB,
    SHT_SYMTAB, SHT_SYMTAB_SHNDX, STB_GLOBAL, STT_NOTYPE, STT_SECTION,
};
use bytemuck::Pod;

fn read<T: Pod>(data: &[u8], at: usize) -> Option<T> {
    data.get(at..at.checked_add(size_of::<T>())?).map(bytemuck::pod_read_unaligned)
}

fn table<T: Pod>(data: &[u8], header: &Shdr, name: &str) -> Result<Vec<T>> {
    let (offset, size) = (header.sh_offset as usize, header.sh_size as usize);
    let bytes = data
        .get(offset..offset.saturating_add(size))
        .with_context(|| format!("{name}: a section is outside the file"))?;
    Ok(bytes.chunks_exact(size_of::<T>()).map(bytemuck::pod_read_unaligned).collect())
}

fn store<T: Pod>(data: &mut [u8], at: usize, items: &[T]) {
    for (i, item) in items.iter().enumerate() {
        let at = at + i * size_of::<T>();
        data[at..at + size_of::<T>()].copy_from_slice(bytemuck::bytes_of(item));
    }
}

/// Append `bytes` 8-byte aligned after the image's first `len` bytes, in
/// the room `growth_bound` reserved; returns where they start.
fn append(out: &mut [u8], len: &mut usize, bytes: &[u8]) -> Result<usize> {
    let at = len.next_multiple_of(8);
    let end = at + bytes.len();
    out.get_mut(*len..end).context("ppc64 .opd rewrite outgrew its reserved room")?.fill(0);
    out[at..end].copy_from_slice(bytes);
    *len = end;
    Ok(at)
}

/// Move a section's bytes, plus `suffix`, to the end of the image.
fn extend_section(out: &mut [u8], len: &mut usize, header: &mut Shdr, suffix: &[u8]) -> Result<()> {
    let (offset, size) = (header.sh_offset as usize, header.sh_size as usize);
    let mut bytes = out
        .get(offset..offset.checked_add(size).context("ppc64 .opd rewrite: a section is outside the file")?)
        .context("ppc64 .opd rewrite: a section is outside the file")?
        .to_vec();
    bytes.extend_from_slice(suffix);
    header.sh_offset = append(out, len, &bytes)? as u64;
    header.sh_size = bytes.len() as u64;
    Ok(())
}

/// How many bytes `prepare` may append to this object, from its (already
/// little-endian) section headers and the raw file, whose strings read the
/// same in either byte order. The transcoded image is allocated this much
/// larger so the rewrite happens in place; the unused room is handed back.
pub fn growth_bound(headers: &[Shdr], shstrndx: usize, data: &[u8]) -> usize {
    let names = headers
        .get(shstrndx)
        .and_then(|h| {
            let at = usize::try_from(h.sh_offset).ok()?;
            data.get(at..at.checked_add(usize::try_from(h.sh_size).ok()?)?)
        })
        .unwrap_or_default();
    // Sizes are untrusted until the parser checks them; none can usefully
    // exceed the file.
    let size = |h: &Shdr| usize::try_from(h.sh_size).map_or(data.len(), |s| s.min(data.len()));
    let (mut tables, mut descriptors) = (0usize, 0usize);
    for h in headers {
        match h.sh_type {
            // Rewritten copies of the symbol table, its strings and its
            // extended indices, each one entry longer and 8-aligned.
            SHT_SYMTAB | SHT_STRTAB | SHT_SYMTAB_SHNDX => tables += 3 * size(h) + 8 + 24,
            SHT_PROGBITS if c_str(names, h.sh_name as usize) == b".opd" => {
                descriptors += size(h) / 8;
            }
            _ => {}
        }
    }
    // The header table moves to the end with two headers per descriptor;
    // `split` refuses to go past the reserved section indices.
    let count = (headers.len() + 2 * descriptors).min(headers.len() + usize::from(SHN_LORESERVE));
    tables + count * size_of::<Shdr>() + 8
}

fn c_str(data: &[u8], at: usize) -> &[u8] {
    let tail = data.get(at..).unwrap_or_default();
    &tail[..tail.iter().position(|&b| b == 0).unwrap_or(tail.len())]
}

/// A relocation table where it lies in the image (a trailing partial record
/// is ignored, as the parser's own reading does).
fn in_place<'a>(data: &'a [u8], header: &Shdr, name: &str) -> Result<&'a [Rela]> {
    let (offset, size) = (header.sh_offset as usize, header.sh_size as usize);
    let size = size - size % size_of::<Rela>();
    let bytes = data
        .get(offset..offset.saturating_add(size))
        .with_context(|| format!("{name}: a section is outside the file"))?;
    Ok(bytemuck::cast_slice(bytes))
}

struct Object {
    headers: Vec<Shdr>,
    added: Vec<Shdr>,
    syms: Vec<Sym>,
    /// The relocation tables the rewrite may change, by section index,
    /// parsed once.
    relas: Vec<(usize, Vec<Rela>)>,
    /// The other relocation tables' sections, read in the image.
    others: Vec<usize>,
}

#[cfg(test)]
/// Rewrite a transcoded (little-endian) ELFv1 relocatable object in place;
/// see the crate documentation. Anything else is left alone. The image is
/// `out[..len]`, followed by at least `growth_bound` bytes of room; returns
/// the rewritten image's length.
fn prepare(out: &mut [u8], len: usize, name: &str) -> Result<usize> {
    prepare_for(out, len, name, true, false)
}
pub fn prepare_for(out: &mut [u8], mut len: usize, name: &str, code_aliases: bool, lld: bool) -> Result<usize> {
    let mut ehdr: Ehdr = read(out, 0).context("truncated ELF header")?;
    if ehdr.e_type != ET_REL || ehdr.e_machine != bald_elf_types::EM_PPC64 {
        return Ok(len);
    }
    let shoff = ehdr.e_shoff as usize;
    let first: Shdr = read(out, shoff).with_context(|| format!("{name}: no section headers"))?;
    let shnum = match ehdr.e_shnum {
        0 => first.sh_size as usize,
        n => n as usize,
    };
    let headers: Vec<Shdr> = (0..shnum)
        .map(|i| read(out, shoff + i * 64))
        .collect::<Option<_>>()
        .with_context(|| format!("{name}: section header table is outside the file"))?;
    let shstrndx = match ehdr.e_shstrndx {
        SHN_XINDEX => first.sh_link as usize,
        n => n as usize,
    };
    let Some(symtab) = headers.iter().position(|h| h.sh_type == SHT_SYMTAB) else {
        return Ok(len);
    };
    let syms: Vec<Sym> = table(out, &headers[symtab], name)?;
    let original_symbols = syms.len();
    // `.TOC.` is named in, and appended to, the symbol table's strings.
    headers
        .get(headers[symtab].sh_link as usize)
        .and_then(|h| {
            let offset = usize::try_from(h.sh_offset).ok()?;
            out[..len].get(offset..offset.checked_add(usize::try_from(h.sh_size).ok()?)?)
        })
        .with_context(|| format!("{name}: bad symbol-table string-table link"))?;
    let names = headers[shstrndx.min(headers.len() - 1)].sh_offset as usize;
    // GNU infers ELFv1 from .opd. LLD keeps an ABI-zero object's .opd as
    // ordinary data and links it as ELFv2, so every call lands in a
    // descriptor; LLD mode marks the object ELFv1, which it then refuses
    // as LLD refuses declared ELFv1. A relocatable output stays as LLD has it.
    if ehdr.e_flags & EF_PPC64_ABI == 0
        && (!lld || code_aliases)
        && headers.iter().any(|h| h.sh_size != 0 && c_str(out, names.saturating_add(h.sh_name as usize)) == b".opd")
    {
        ehdr.e_flags |= 1;
        out[..size_of::<Ehdr>()].copy_from_slice(bytemuck::bytes_of(&ehdr));
    }
    let descriptors = !lld;
    let opds: Vec<usize> = (1..headers.len())
        .filter(|&i| {
            let h = &headers[i];
            descriptors
                && ehdr.e_flags & EF_PPC64_ABI != 2
                && h.sh_type == SHT_PROGBITS
                && h.sh_flags & SHF_GROUP == 0
                && c_str(out, names.saturating_add(h.sh_name as usize)) == b".opd"
        })
        .collect();
    // Only a table the rewrite may change is parsed (and written back): one
    // that `.opd`'s descriptors own, or that names an `.opd` by its section
    // symbol, or has a symbol-less `R_PPC64_TOC`. Every other one — nearly
    // all of an object's relocations — is only read, where it lies.
    let opd_section_symbol: Vec<bool> =
        syms.iter().map(|s| s.st_info & 0xf == STT_SECTION && opds.contains(&usize::from(s.st_shndx))).collect();
    let (mut relas, mut others) = (Vec::new(), Vec::new());
    for (i, h) in headers.iter().enumerate() {
        if h.sh_type != SHT_RELA {
            continue;
        }
        let list = in_place(out, h, name)?;
        let changes = opds.contains(&(h.sh_info as usize))
            || list.iter().any(|r| {
                (r.rtype() == R_PPC64_TOC) || opd_section_symbol.get(r.sym() as usize).copied().unwrap_or(false)
            });
        if changes {
            relas.push((i, list.to_vec()));
        } else {
            others.push(i);
        }
    }
    let mut object = Object { syms, relas, others, added: Vec::new(), headers };
    // Extended symbol section indices would need their own table rewritten;
    // such an object keeps its `.opd` whole, which is only coarser.
    let xindex = object.headers.iter().any(|h| h.sh_type == SHT_SYMTAB_SHNDX);
    let aliases = code_aliases && object.dot_entries(out, symtab, &opds, &mut len)?;
    let mut split = false;
    if !xindex {
        for &opd in &opds {
            split |= object.split(out, opd, name)?;
        }
    }
    let (toc, added) = object.point_toc_at_symbol(out, symtab);
    let toc_added = added;
    let added = added || aliases;
    if !split && !toc && !aliases {
        return Ok(len);
    }
    for (section, list) in &object.relas {
        // Split tables keep their bytes where they were; their headers
        // slice them.
        store(out, object.headers[*section].sh_offset as usize, list);
    }
    if added {
        let strtab = object.headers[symtab].sh_link as usize;
        if toc_added {
            extend_section(out, &mut len, &mut object.headers[strtab], b".TOC.\0")?;
        }
        let bytes: &[u8] = bytemuck::cast_slice(&object.syms);
        let at = append(out, &mut len, bytes)?;
        object.headers[symtab].sh_offset = at as u64;
        object.headers[symtab].sh_size = bytes.len() as u64;
        // An extended-index table has a word per symbol: one more.
        if let Some(shndx) =
            object.headers.iter().position(|h| h.sh_type == SHT_SYMTAB_SHNDX && h.sh_link as usize == symtab)
        {
            let extra = vec![0; 4 * (object.syms.len() - original_symbols)];
            extend_section(out, &mut len, &mut object.headers[shndx], &extra)?;
        }
    } else {
        store(out, object.headers[symtab].sh_offset as usize, &object.syms);
    }
    let mut headers = object.headers;
    headers.extend(object.added);
    if ehdr.e_shnum == 0 {
        headers[0].sh_size = headers.len() as u64;
    }
    let at = append(out, &mut len, bytemuck::cast_slice(&headers))?;
    ehdr.e_shoff = at as u64;
    if ehdr.e_shnum != 0 {
        ehdr.e_shnum = headers.len() as u16;
    }
    out[..size_of::<Ehdr>()].copy_from_slice(bytemuck::bytes_of(&ehdr));
    Ok(len)
}

impl Object {
    /// Old ELFv1 callers name the descriptor's code entry with a leading dot.
    /// Preserve the descriptor binding for cross-object calls, but keep these
    /// implementation aliases hidden: only the descriptor is a public ABI symbol.
    /// Explicit code entries retain their original visibility.
    fn dot_entries(&mut self, out: &mut [u8], symtab: usize, opds: &[usize], len: &mut usize) -> Result<bool> {
        if opds.is_empty() {
            return Ok(false);
        }
        let strings = self.headers[symtab].sh_link as usize;
        let base = self.headers[strings].sh_offset as usize;
        let existing: std::collections::HashSet<&[u8]> = self
            .syms
            .iter()
            .filter(|s| s.st_shndx != SHN_UNDEF)
            .map(|s| c_str(out, base.saturating_add(s.st_name as usize)))
            .collect();
        let headers = &self.headers;
        let entries: std::collections::HashMap<_, _> = self
            .relas
            .iter()
            .flat_map(|(i, rs)| {
                rs.iter().filter(|r| r.rtype() == R_PPC64_ADDR64).map(move |r| ((headers[*i].sh_info, r.r_offset), r))
            })
            .collect();
        let mut suffix = Vec::new();
        let mut aliases = Vec::new();
        for symbol in &self.syms {
            if symbol.st_info >> 4 == 0 || !opds.contains(&usize::from(symbol.st_shndx)) {
                continue;
            }
            let name = c_str(out, base.saturating_add(symbol.st_name as usize));
            if name.is_empty() || name[0] == b'.' {
                continue;
            }
            let mut dot = vec![b'.'];
            dot.extend_from_slice(name);
            if existing.contains(dot.as_slice()) {
                continue;
            }
            let entry = entries.get(&(u32::from(symbol.st_shndx), symbol.st_value)).copied();
            let Some(entry) = entry else {
                continue;
            };
            let Some(code) = self.syms.get(entry.sym() as usize) else {
                continue;
            };
            if code.st_shndx == SHN_UNDEF {
                continue;
            }
            let mut alias = *code;
            alias.st_name = (self.headers[strings].sh_size as usize + suffix.len()) as u32;
            alias.st_value = code.st_value.wrapping_add(entry.r_addend as u64);
            alias.st_info = (symbol.st_info & 0xf0) | bald_elf_types::STT_FUNC;
            alias.st_size = 0;
            alias.st_other = (symbol.st_other & !3) | 2; // STV_HIDDEN: never export a synthetic code entry.
            aliases.push(alias);
            suffix.extend_from_slice(&dot);
            suffix.push(0);
        }
        if aliases.is_empty() {
            return Ok(false);
        }
        extend_section(out, len, &mut self.headers[strings], &suffix)?;
        self.syms.extend(aliases);
        Ok(true)
    }

    fn descriptor_group(&self, list: &[Rela], start: u64) -> Option<u32> {
        let rela = list.iter().find(|rela| rela.r_offset == start && rela.rtype() == R_PPC64_ADDR64)?;
        let section = u32::from(self.syms.get(rela.sym() as usize)?.st_shndx);
        (self.headers.get(section as usize)?.sh_flags & SHF_GROUP != 0).then_some(section)
    }

    fn is_section_symbol_of(&self, sym: usize, section: usize) -> bool {
        self.syms.get(sym).is_some_and(|s| s.st_info & 0xf == STT_SECTION && usize::from(s.st_shndx) == section)
    }

    /// Split `.opd` section `opd` into one section per descriptor, when its
    /// relocations and symbols say unambiguously where each starts.
    fn split(&mut self, out: &[u8], opd: usize, name: &str) -> Result<bool> {
        let mut owners = self
            .relas
            .iter()
            .enumerate()
            .filter(|(_, (section, _))| self.headers[*section].sh_info as usize == opd)
            .map(|(i, _)| i);
        let (Some(own), None) = (owners.next(), owners.next()) else {
            return Ok(false);
        };
        let size = self.headers[opd].sh_size;
        let rela_section = self.relas[own].0;
        self.relas[own].1.sort_by_key(|r| r.r_offset);
        let list = &self.relas[own].1;
        // A descriptor starts at each code-address relocation.
        let mut starts: Vec<u64> = list.iter().filter(|r| r.rtype() == R_PPC64_ADDR64).map(|r| r.r_offset).collect();
        starts.dedup();
        if starts.len() == 1
            && starts[0] == 0
            && let Some(code) = self.descriptor_group(list, 0)
        {
            self.headers[opd].sh_flags |= SHF_LINK_ORDER;
            self.headers[opd].sh_link = code;
            return Ok(true);
        }
        if starts.len() < 2 || starts[0] != 0 || starts.iter().any(|&s| s % 8 != 0 || s >= size) {
            return Ok(false);
        }
        let entry_of = |offset: u64| starts.partition_point(|&s| s <= offset) - 1;
        let end_of = |entry: usize| starts.get(entry + 1).copied().unwrap_or(size);
        // Every symbol in `.opd` must name a descriptor; the first one at
        // each start stands for it when a section-symbol reference moves.
        let mut named: Vec<Option<u32>> = vec![None; starts.len()];
        for (i, sym) in self.syms.iter().enumerate() {
            if usize::from(sym.st_shndx) != opd || sym.st_info & 0xf == STT_SECTION {
                continue;
            }
            if starts.binary_search(&{ sym.st_value }).is_err() {
                return Ok(false);
            }
            named[entry_of(sym.st_value)].get_or_insert(i as u32);
        }
        let others = self.others.iter().map(|&i| in_place(out, &self.headers[i], name)).collect::<Result<Vec<_>>>()?;
        let lists = self.relas.iter().filter(|(section, _)| *section != rela_section).map(|(_, list)| &list[..]);
        for list in lists.chain(others) {
            for rela in list {
                let sym = rela.sym() as usize;
                let Some(symbol) = self.syms.get(sym) else {
                    continue;
                };
                if usize::from(symbol.st_shndx) != opd {
                    continue;
                }
                if self.is_section_symbol_of(sym, opd) {
                    let at = rela.r_addend;
                    if at < 0 || at as u64 >= size || (entry_of(at as u64) > 0 && named[entry_of(at as u64)].is_none())
                    {
                        return Ok(false);
                    }
                } else {
                    // A reference past its descriptor would cross sections.
                    let at = symbol.st_value.wrapping_add(rela.r_addend as u64);
                    if at < symbol.st_value || at >= end_of(entry_of(symbol.st_value)) {
                        return Ok(false);
                    }
                }
            }
        }
        let base = self.headers.len() + self.added.len();
        if base + 2 * starts.len() >= usize::from(SHN_LORESERVE) {
            return Ok(false);
        }
        // Descriptor `e` (from 1) becomes section `base + 2(e - 1)`, its
        // relocations the section after it.
        let index = |entry: usize| base + 2 * (entry - 1);
        let bound = |offset: u64| list.partition_point(|r| r.r_offset < offset);
        let slices: Vec<(usize, usize)> = (0..starts.len()).map(|e| (bound(starts[e]), bound(end_of(e)))).collect();
        for e in 1..starts.len() {
            let mut section = self.headers[opd];
            if let Some(code) = self.descriptor_group(&list[slices[e].0..slices[e].1], starts[e]) {
                section.sh_flags |= SHF_LINK_ORDER;
                section.sh_link = code;
            }
            section.sh_offset += starts[e];
            section.sh_size = end_of(e) - starts[e];
            let mut relocations = self.headers[rela_section];
            relocations.sh_offset += 24 * slices[e].0 as u64;
            relocations.sh_size = 24 * (slices[e].1 - slices[e].0) as u64;
            relocations.sh_info = index(e) as u32;
            self.added.push(section);
            self.added.push(relocations);
        }
        let first_group = self.descriptor_group(&list[..slices[0].1], 0);
        let list = &mut self.relas[own].1;
        for (e, &(lo, hi)) in slices.iter().enumerate().skip(1) {
            for rela in &mut list[lo..hi] {
                rela.r_offset -= starts[e];
            }
        }
        self.headers[opd].sh_size = starts[1];
        if let Some(code) = first_group {
            self.headers[opd].sh_flags |= SHF_LINK_ORDER;
            self.headers[opd].sh_link = code;
        }
        self.headers[rela_section].sh_size = 24 * slices[0].1 as u64;
        for sym in &mut self.syms {
            if usize::from(sym.st_shndx) != opd || sym.st_info & 0xf == STT_SECTION {
                continue;
            }
            let e = entry_of(sym.st_value);
            if e > 0 {
                sym.st_shndx = index(e) as u16;
                sym.st_value -= starts[e];
            }
        }
        let section_symbols: Vec<bool> = (0..self.syms.len()).map(|sym| self.is_section_symbol_of(sym, opd)).collect();
        for (section, list) in &mut self.relas {
            if *section == rela_section {
                continue;
            }
            for rela in list {
                if !section_symbols.get(rela.sym() as usize).copied().unwrap_or(false) {
                    continue;
                }
                let e = entry_of(rela.r_addend as u64);
                if let (true, Some(sym)) = (e > 0, named[e]) {
                    rela.r_info = (u64::from(sym) << 32) | u64::from(rela.rtype());
                    rela.r_addend -= starts[e] as i64;
                }
            }
        }
        Ok(true)
    }

    /// Point every symbol-less `R_PPC64_TOC` at `.TOC.`, adding an undefined
    /// global of that name (the symbol table's last) if the object has none.
    /// Returns whether anything was rewritten, and whether a symbol was added.
    fn point_toc_at_symbol(&mut self, data: &[u8], symtab: usize) -> (bool, bool) {
        let uses = |list: &Vec<Rela>| list.iter().any(|r| r.rtype() == R_PPC64_TOC);
        if !self.relas.iter().any(|(_, list)| uses(list)) {
            return (false, false);
        }
        let strtab = &self.headers[self.headers[symtab].sh_link as usize];
        let first_global = self.headers[symtab].sh_info as usize;
        let existing = self
            .syms
            .iter()
            .enumerate()
            .skip(first_global)
            .find(|(_, s)| c_str(data, (strtab.sh_offset as usize).saturating_add(s.st_name as usize)) == b".TOC.");
        let (index, added) = match existing {
            Some((index, _)) => (index, false),
            None => {
                self.syms.push(Sym {
                    st_name: strtab.sh_size as u32,
                    st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
                    st_other: 0,
                    st_shndx: SHN_UNDEF,
                    st_value: 0,
                    st_size: 0,
                });
                (self.syms.len() - 1, true)
            }
        };
        for (_, list) in &mut self.relas {
            for rela in list {
                if rela.rtype() == R_PPC64_TOC {
                    rela.r_info = ((index as u64) << 32) | u64::from(R_PPC64_TOC);
                }
            }
        }
        (true, added)
    }
}

/// Native-endian PPC64 inputs also need TOC references normalized before
/// summaries and parsing agree on their symbol tables. Other targets take
/// only this fixed-header check; PPC64 scans its relocation tables in place.
pub fn needs_toc_normalization(data: &[u8]) -> bool {
    use bald_elf_types::{ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EM_PPC64};
    if data.len() < 64 || data[..4] != ELF_MAGIC || data[4] != ELFCLASS64 || data[5] != ELFDATA2LSB {
        return false;
    }
    let Some(ehdr) = read::<Ehdr>(data, 0) else {
        return false;
    };
    if ehdr.e_machine != EM_PPC64 || ehdr.e_type != ET_REL {
        return false;
    }
    let Some(first) = read::<Shdr>(data, ehdr.e_shoff as usize) else {
        return false;
    };
    let count = if ehdr.e_shnum == 0 { first.sh_size as usize } else { ehdr.e_shnum as usize };
    if count > data.len() / 64 {
        return false;
    }
    for index in 0..count {
        let Some(header) = read::<Shdr>(data, (ehdr.e_shoff as usize).saturating_add(index * 64)) else {
            return false;
        };
        if header.sh_type == SHT_RELA {
            let at = header.sh_offset as usize;
            if let Some(bytes) = data.get(at..at.saturating_add(header.sh_size as usize))
                && bytes
                    .as_chunks::<{ size_of::<Rela>() }>()
                    .0
                    .iter()
                    .any(|bytes| bytemuck::pod_read_unaligned::<Rela>(bytes).rtype() == R_PPC64_TOC)
            {
                return true;
            }
        }
    }
    false
}

/// Normalize the native-endian input selected by `needs_toc_normalization`.
pub fn normalize_native<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    name: &str,
    data: &[u8],
) -> Result<&'link [u8]> {
    let ehdr: Ehdr = read(data, 0).context("truncated PPC64 ELF header")?;
    let first: Shdr = read(data, ehdr.e_shoff as usize).context("missing PPC64 section header")?;
    let count = if ehdr.e_shnum == 0 { first.sh_size as usize } else { ehdr.e_shnum as usize };
    let headers: Vec<Shdr> = (0..count)
        .map(|i| read(data, (ehdr.e_shoff as usize).saturating_add(i * 64)))
        .collect::<Option<_>>()
        .context("truncated PPC64 section headers")?;
    let names = if ehdr.e_shstrndx == SHN_XINDEX { first.sh_link as usize } else { ehdr.e_shstrndx as usize };
    anyhow::ensure!(names < headers.len(), "{name}: invalid PPC64 section string table");
    for header in &headers {
        if matches!(header.sh_type, SHT_RELA | SHT_SYMTAB | SHT_STRTAB | SHT_SYMTAB_SHNDX) {
            let at = usize::try_from(header.sh_offset)?;
            let size = usize::try_from(header.sh_size)?;
            anyhow::ensure!(
                at.checked_add(size).is_some_and(|end| end <= data.len()),
                "{name}: PPC64 table outside the file"
            );
            if matches!(header.sh_type, SHT_RELA | SHT_SYMTAB) {
                anyhow::ensure!(at.is_multiple_of(8) && size.is_multiple_of(24), "{name}: misaligned PPC64 table");
            }
            anyhow::ensure!((header.sh_link as usize) < headers.len(), "{name}: invalid PPC64 table link");
        }
    }
    let room = growth_bound(&headers, names, data);
    let mut out = vec![0; data.len().checked_add(room).context("PPC64 normalization size overflow")?];
    out[..data.len()].copy_from_slice(data);
    let len = prepare_for(&mut out, data.len(), name, !storage.relocatable_output(), storage.lld_input_validation())?;
    out.truncate(len);
    Ok(storage.retain(out).as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_elf_types::{EM_S390, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, STB_LOCAL, STT_FUNC};

    fn rela(offset: u64, sym: u64, rtype: u32, addend: i64) -> Rela {
        Rela { r_offset: offset, r_info: (sym << 32) | u64::from(rtype), r_addend: addend }
    }

    fn sym(name: u32, info: u8, shndx: u16, value: u64) -> Sym {
        Sym { st_name: name, st_info: info, st_other: 0, st_shndx: shndx, st_value: value, st_size: 0 }
    }

    fn header(name: u32, sh_type: u32, flags: u64, at: (usize, usize), link: u32, info: u32) -> Shdr {
        Shdr {
            sh_name: name,
            sh_type,
            sh_flags: flags,
            sh_addr: 0,
            sh_offset: at.0 as u64,
            sh_size: at.1 as u64,
            sh_link: link,
            sh_info: info,
            sh_addralign: 8,
            sh_entsize: 0,
        }
    }

    /// Append `bytes` 8-byte aligned; returns where they start.
    fn push(out: &mut Vec<u8>, bytes: &[u8]) -> usize {
        out.resize(out.len().next_multiple_of(8), 0);
        let at = out.len();
        out.extend_from_slice(bytes);
        at
    }

    /// `prepare` as the transcoder runs it: in the room `growth_bound`
    /// reserves, which must be enough.
    fn run(out: &mut Vec<u8>) {
        let ehdr: Ehdr = read(out, 0).unwrap();
        let bound = growth_bound(&headers(out), ehdr.e_shstrndx.into(), out);
        let len = out.len();
        out.resize(len + bound, 0);
        let len = prepare(out, len, "t").unwrap();
        out.truncate(len);
    }

    /// `.text`, a two-descriptor `.opd` and its relocations (out of order,
    /// as nothing promises otherwise), `.data` naming the second descriptor
    /// through `.opd`'s section symbol, and the tables.
    fn object() -> Vec<u8> {
        let syms = [
            sym(0, 0, 0, 0),
            sym(0, (STB_LOCAL << 4) | STT_SECTION, 1, 0),
            sym(0, (STB_LOCAL << 4) | STT_SECTION, 2, 0),
            sym(1, (STB_GLOBAL << 4) | STT_FUNC, 2, 0),
            sym(3, (STB_GLOBAL << 4) | STT_FUNC, 2, 24),
        ];
        let opd_relas = [
            rela(24, 1, R_PPC64_ADDR64, 16),
            rela(32, 0, R_PPC64_TOC, 0),
            rela(0, 1, R_PPC64_ADDR64, 0),
            rela(8, 0, R_PPC64_TOC, 0),
        ];
        let data_relas = [rela(0, 2, R_PPC64_ADDR64, 24)];
        let mut out = vec![0u8; 64];
        let mut place = |bytes: &[u8]| (push(&mut out, bytes), bytes.len());
        let text = place(&[0x60; 32]);
        let opd = place(&[0; 48]);
        let opd_rel = place(bytemuck::cast_slice(&opd_relas));
        let data = place(&[0; 8]);
        let data_rel = place(bytemuck::cast_slice(&data_relas));
        let symtab = place(bytemuck::cast_slice(&syms));
        let strings = place(b"\0f\0g\0");
        let names = place(b"\0.text\0.opd\0.rela.opd\0.data\0.rela.data\0.symtab\0.strtab\0.shstrtab\0");
        let headers = [
            header(0, 0, 0, (0, 0), 0, 0),
            header(1, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text, 0, 0),
            header(7, SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, opd, 0, 0),
            header(12, SHT_RELA, 0, opd_rel, 6, 2),
            header(22, SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data, 0, 0),
            header(28, SHT_RELA, 0, data_rel, 6, 4),
            header(39, SHT_SYMTAB, 0, symtab, 7, 3),
            header(47, SHT_STRTAB, 0, strings, 0, 0),
            header(55, SHT_STRTAB, 0, names, 0, 0),
        ];
        let shoff = push(&mut out, bytemuck::cast_slice(&headers));
        let ehdr = Ehdr {
            e_ident: *b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\x02\0",
            e_type: ET_REL,
            e_machine: bald_elf_types::EM_PPC64,
            e_version: 1,
            e_entry: 0,
            e_phoff: 0,
            e_shoff: shoff as u64,
            e_flags: 1,
            e_ehsize: 64,
            e_phentsize: 0,
            e_phnum: 0,
            e_shentsize: 64,
            e_shnum: headers.len() as u16,
            e_shstrndx: 8,
        };
        out[..64].copy_from_slice(bytemuck::bytes_of(&ehdr));
        out
    }

    fn headers(out: &[u8]) -> Vec<Shdr> {
        let ehdr: Ehdr = read(out, 0).unwrap();
        (0..ehdr.e_shnum as usize).map(|i| read(out, ehdr.e_shoff as usize + i * 64).unwrap()).collect()
    }

    #[test]
    fn each_descriptor_becomes_a_section_and_toc_names_a_symbol() {
        let mut out = object();
        run(&mut out);
        let headers = headers(&out);
        // A descriptor section and its relocations were added.
        assert_eq!(headers.len(), 11);
        assert_eq!((headers[2].sh_size, headers[9].sh_size), (24, 24));
        assert_eq!({ headers[9].sh_offset }, headers[2].sh_offset + 24);
        assert_eq!((headers[10].sh_info, headers[10].sh_size), (9, 48));
        assert_eq!({ headers[3].sh_size }, 48);
        // `g` moved into it, at its start; `.TOC.` was added last.
        let syms: Vec<Sym> = table(&out, &headers[6], "t").unwrap();
        let g = syms[4];
        assert_eq!(({ g.st_shndx }, { g.st_value }), (9, 0));
        let toc = syms.len() as u32 - 1;
        let name = c_str(&out, (headers[7].sh_offset + u64::from(syms[toc as usize].st_name)) as usize);
        assert_eq!(name, b".TOC.");
        for (name, value) in [(b".f".as_slice(), 0), (b".g".as_slice(), 16)] {
            let alias = syms
                .iter()
                .find(|s| c_str(&out, (headers[7].sh_offset + u64::from(s.st_name)) as usize) == name)
                .unwrap();
            assert_eq!((alias.st_shndx, alias.st_value), (1, value));
            assert_eq!(alias.st_other & 3, 2);
        }

        // Its relocations are sorted, rebased, and name `.TOC.`.
        let second: Vec<(u64, u32, u32)> =
            table::<Rela>(&out, &headers[10], "t").unwrap().iter().map(|r| (r.r_offset, r.sym(), r.rtype())).collect();
        assert_eq!(second, [(0, 1, R_PPC64_ADDR64), (8, toc, R_PPC64_TOC)]);
        // `.opd + 24` in `.data` now names `g`.
        let data: Vec<Rela> = table(&out, &headers[5], "t").unwrap();
        assert_eq!((data[0].sym(), { data[0].r_addend }), (4, 0));
    }

    #[test]
    fn a_missing_string_table_is_an_error_not_a_panic() {
        let section = |out: &[u8], i: usize| {
            let ehdr: Ehdr = read(out, 0).unwrap();
            ehdr.e_shoff as usize + i * 64
        };
        // The symbol table names a string table that does not exist, in
        // an object whose `R_PPC64_TOC`s need `.TOC.` named in it.
        let mut out = object();
        let at = section(&out, 6) + 40;
        out[at..at + 4].copy_from_slice(&99u32.to_le_bytes());
        let len = out.len();
        out.resize(len + 4096, 0);
        assert!(prepare(&mut out, len, "t").is_err());
    }

    #[test]
    fn out_of_file_name_tables_are_not_a_panic() {
        // Section and symbol names read from tables placed past the address
        // space: no `.opd` is found and nothing overflows.
        for (index, field) in [(8, 24), (7, 24)] {
            let mut out = object();
            let ehdr: Ehdr = read(&out, 0).unwrap();
            let at = ehdr.e_shoff as usize + index * 64 + field;
            out[at..at + 8].copy_from_slice(&(u64::MAX - 0x10).to_le_bytes());
            out[48..52].copy_from_slice(&0u32.to_le_bytes());
            let len = out.len();
            out.resize(len + 4096, 0);
            let _ = prepare(&mut out, len, "t");
        }
    }

    #[test]
    fn an_out_of_file_section_is_an_error_when_moved() {
        let mut out = vec![0u8; 64];
        let mut len = 32;
        let mut header = header(0, SHT_SYMTAB_SHNDX, 0, (0, 0), 0, 0);
        header.sh_offset = 0xffff_ffff_0000_0000;
        assert!(extend_section(&mut out, &mut len, &mut header, &[0; 4]).is_err());
        header.sh_offset = u64::MAX;
        header.sh_size = 2;
        assert!(extend_section(&mut out, &mut len, &mut header, &[0; 4]).is_err());
    }

    #[test]
    fn lld_abi_zero_opd_stays_data_while_gnu_infers_descriptors() {
        for (lld, abi, flags, count) in [(false, 0u32, 1, 11), (false, 1, 1, 11), (true, 0, 0, 9), (true, 2, 2, 9)] {
            for code_aliases in [false, true] {
                let mut out = object();
                out[48..52].copy_from_slice(&abi.to_le_bytes());
                let ehdr: Ehdr = read(&out, 0).unwrap();
                let bound = growth_bound(&headers(&out), ehdr.e_shstrndx.into(), &out);
                let len = out.len();
                out.resize(len + bound, 0);
                let len = prepare_for(&mut out, len, "t", code_aliases, lld).unwrap();
                out.truncate(len);
                let ehdr: Ehdr = read(&out, 0).unwrap();
                // A final LLD-mode link marks it ELFv1, to be refused.
                let flags = if lld && abi == 0 && code_aliases { 1 } else { flags };
                assert_eq!({ ehdr.e_flags }, flags);
                let sections = headers(&out);
                assert_eq!(sections.len(), count);
                let syms: Vec<Sym> = table(&out, &sections[6], "t").unwrap();
                let aliases = syms
                    .iter()
                    .filter(|s| {
                        matches!(c_str(&out, (sections[7].sh_offset + u64::from(s.st_name)) as usize), b".f" | b".g")
                    })
                    .count();
                assert_eq!(aliases, if count == 11 && code_aliases { 2 } else { 0 });
                if count == 9 {
                    assert_eq!({ sections[2].sh_size }, 48);
                    assert_eq!((syms[4].st_shndx, syms[4].st_value), (2, 24));
                    let relocs: Vec<Rela> = table(&out, &sections[5], "t").unwrap();
                    assert_eq!((relocs[0].sym(), relocs[0].r_addend), (2, 24));
                }
            }
        }
    }

    #[test]
    fn other_objects_are_left_alone() {
        let mut out = object();
        out[18..20].copy_from_slice(&EM_S390.to_le_bytes());
        out[48..52].copy_from_slice(&2u32.to_le_bytes());
        let before = out.clone();
        run(&mut out);
        assert_eq!(out, before, "a non-PPC64 object is not rewritten");
    }
}
