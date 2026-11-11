//! Queried dynamic definitions and references for replacement admission.
use bald_elf_replace_elf::{Elf, string, u16_at, u32_at};
use bald_elf_types::{ET_DYN, SHN_UNDEF, SHT_DYNSYM, STB_LOCAL};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Default)]
pub struct Facts {
    /// A plain name maps to its default version, if any. Explicit @V names
    /// are present too, including nondefault version definitions.
    pub defined: FxHashMap<Vec<u8>, Option<Vec<u8>>>,
    pub undefined: FxHashSet<Vec<u8>>,
    /// The libraries that define each plain name, by `DT_SONAME` (empty
    /// for a library without one), with the symbol type there.
    pub definers: FxHashMap<Vec<u8>, Vec<(Vec<u8>, u8)>>,
    /// The other default versions later libraries give a name: which one
    /// binds is the order of the link's.
    pub alternatives: FxHashMap<Vec<u8>, Vec<Option<Vec<u8>>>>,
}

pub fn scan(data: &[u8], names: &FxHashSet<Vec<u8>>) -> Result<Option<Facts>, String> {
    let Some(elf) = Elf::parse(data).filter(|e| e.header.kind == ET_DYN) else {
        return Ok(None);
    };
    let table = elf.sections.iter().position(|s| s.kind == SHT_DYNSYM).ok_or("a DSO has no dynamic symbols")?;
    let symbols = elf.symbols(table).ok_or("a DSO's dynamic symbols are unreadable")?;
    let versions =
        elf.find(b".gnu.version").map(|i| elf.bytes(i).ok_or("a DSO's symbol versions are unreadable")).transpose()?;
    let mut definitions = FxHashMap::default();
    if let Some(i) = elf.find(b".gnu.version_d") {
        let bytes = elf.bytes(i).ok_or("a DSO's version definitions are unreadable")?;
        let strings = elf.bytes(elf.sections[i].link as usize).ok_or("a DSO's version strings are unreadable")?;
        let mut at = 0;
        while at < bytes.len() {
            let index = u16_at(bytes, at + 4).ok_or("a DSO's version definition is truncated")?;
            let aux = u32_at(bytes, at + 12).ok_or("a DSO's version definition is truncated")? as usize;
            let next = u32_at(bytes, at + 16).ok_or("a DSO's version definition is truncated")? as usize;
            let aux = at.checked_add(aux).ok_or("a DSO's version auxiliary overflows")?;
            let name =
                u32_at(bytes, aux).and_then(|n| string(strings, n)).ok_or("a DSO's version name is unreadable")?;
            definitions.insert(index & 0x7fff, name);
            if next == 0 {
                break;
            }
            if next < 20 {
                return Err("a DSO's version chain overlaps itself".into());
            }
            at = at.checked_add(next).ok_or("a DSO's version chain overflows")?;
        }
    }
    let bases: FxHashSet<&[u8]> = names.iter().map(|n| n.split(|&c| c == b'@').next().unwrap()).collect();
    let mut facts = Facts::default();
    for (index, symbol) in symbols.into_iter().enumerate().skip(1) {
        if symbol.binding() == STB_LOCAL || matches!(symbol.visibility(), 1 | 2) {
            continue;
        }
        let name = elf.symbol_name(table, symbol).ok_or("a DSO's dynamic name is unreadable")?;
        if !bases.contains(name) {
            continue;
        }
        if symbol.shndx == u32::from(SHN_UNDEF) {
            if names.contains(name) {
                facts.undefined.insert(name.to_vec());
            }
            continue;
        }
        let version = versions
            .map(|v| u16_at(v, index * 2).ok_or("a DSO's symbol version is truncated"))
            .transpose()?
            .unwrap_or(1);
        let version_name = if version & 0x7fff > 1 {
            Some(*definitions.get(&(version & 0x7fff)).ok_or("a DSO's symbol has no version definition")?)
        } else {
            None
        };
        if version & 0x8000 == 0 && names.contains(name) {
            facts.defined.insert(name.to_vec(), version_name.map(<[u8]>::to_vec));
            let library = elf.soname().unwrap_or_default().to_vec();
            facts.definers.entry(name.to_vec()).or_default().push((library, symbol.kind()));
        }
        if let Some(version_name) = version_name {
            let mut explicit = name.to_vec();
            explicit.push(b'@');
            explicit.extend_from_slice(version_name);
            if names.contains(&explicit) {
                facts.defined.insert(explicit, Some(version_name.to_vec()));
            }
        }
    }
    Ok(Some(facts))
}
