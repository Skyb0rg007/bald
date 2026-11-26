//! What the image exports after a re-placing patch. When the changed
//! objects define an exported name more or fewer, `.dynsym`, `.dynstr`,
//! `.gnu.hash` and `.gnu.version` are rebuilt in the tail of the patch's
//! read-only reserve, and `.dynamic` names them there. Ordinary patches
//! leave that room available to constants until these tables need it.
//!
//! Imports keep their indices: only the hashed entries, which the loader
//! finds by name, are put in order again. The names the image has stay
//! where they are in `.dynstr`, whose other users index it too.

use bald_elf_replace_elf::{RELA_SIZE, Rela, Symbol, Writes, string};
use bald_elf_replace_image::Image;
use bald_elf_replace_state::State;
use bald_elf_types::{DT_GNU_HASH, DT_RELA, DT_STRSZ, DT_STRTAB, DT_SYMTAB, DT_VERSYM, SHF_ALLOC, SHN_UNDEF, SHT_RELA};
use rustc_hash::{FxHashMap, FxHashSet};

mod arena;
mod hash;
pub mod imports;
use imports::NewImport;

/// The moved sections, in the order of [`State::dynamic`].
pub const NAMES: [&[u8]; 5] = [b".dynsym", b".dynstr", b".gnu.hash", b".gnu.version", b".gnu.version_r"];

/// An index for an entry the patch removed.
pub const GONE: u32 = u32::MAX;

/// The end of the room constants can use without overwriting moved tables.
pub fn rodata_limit(state: &State) -> Result<u64, String> {
    arena::limit(state)
}

pub struct Exports<'a> {
    /// The names the changed objects defined in the image before the patch.
    pub retired: FxHashSet<&'a [u8]>,
    /// Their global definitions now, as the patch writes them to `.symtab`.
    pub defined: &'a [(Vec<u8>, Symbol)],
    /// The names among them the link exports that the image did not have,
    /// when a patch may add any.
    pub added: Option<&'a FxHashSet<Vec<u8>>>,
    /// The names the changed objects may stop defining.
    pub unused: &'a FxHashSet<Vec<u8>>,
    /// Exports that go whatever defines them (among `retired`).
    pub unexported: &'a [Vec<u8>],
    /// The link is LLD's, which marks a version only weak imports need.
    pub lld: bool,
    /// The names of `added` that relocations name already, by numbers past
    /// the image's entries and the new imports', in this order.
    pub numbered: &'a [Vec<u8>],
}

/// A moved section: its name, then its address, file offset and size.
pub type Moved = (&'static [u8], (u64, u64, u64));

pub struct Rebuilt {
    pub sections: Vec<Moved>,
    /// Where each entry of the image's `.dynsym` is now, or [`GONE`].
    pub index: Vec<u32>,
    /// The exported names that went.
    pub removed: Vec<Vec<u8>>,
    /// How many libraries `.gnu.version_r` names, if it was rebuilt.
    pub versioned: Option<u32>,
    /// Where the image had the imports that went.
    pub unimported: Vec<u32>,
}

struct Entry {
    /// For a name of `Exports::numbered`, its place there.
    numbered: Option<usize>,
    old: Option<usize>,
    symbol: Symbol,
    hash: u32,
}

/// The first entry of `.dynsym` that the image's `.gnu.hash` hashes, each
/// hashed entry's hash as the table keeps it, and the entries that are
/// names the changed objects defined (`Exports::retired`), by their place:
/// if the table tells all of that.
type Told<'a> = (usize, Vec<u32>, FxHashMap<usize, &'a [u8]>);
fn told<'a>(image: &Image<'_>, exports: &Exports<'a>, count: usize) -> Option<Told<'a>> {
    let (first, hashes) = hash::stored(image.elf.bytes(image.elf.find(NAMES[2])?)?, count)?;
    let mut retired = FxHashMap::default();
    for &name in &exports.retired {
        if let Some(at) = image.exported(name)? {
            retired.insert(at, name);
        }
    }
    // (An added name the image has twice is told by reading them all.)
    let defined = exports.defined.iter().filter(|(name, _)| exports.added.is_some_and(|added| added.contains(name)));
    defined.map(|(name, _)| image.exported(name)).collect::<Option<Vec<_>>>()?;
    Some((first, hashes, retired))
}

/// Where the patch exports the names the image does, the entries whose
/// definitions changed: each with what it is now. Most patches are of
/// those, and what tells one is the changed objects' few names, each found
/// by the table the loader finds a name by, not by reading the exports in turn.
/// None where a name comes or goes, or the image has no such table.
fn same_names(
    image: &Image<'_>,
    table: usize,
    exports: &Exports<'_>,
    defined: &FxHashMap<&[u8], Symbol>,
) -> Option<Vec<(usize, Symbol)>> {
    let hash = image.elf.find(NAMES[2]).and_then(|index| image.elf.bytes(index))?;
    let (symbols, names) = (image.elf.bytes(table)?, image.elf.bytes(image.elf.sections[table].link as usize)?);
    let at = |name: &[u8]| bald_elf_replace_elf::hashed(hash, symbols, names, name);
    for (name, _) in exports.defined.iter().filter(|(name, _)| exports.added.is_some_and(|added| added.contains(name)))
    {
        at(name)??;
    }
    let mut resized = Vec::new();
    for name in &exports.retired {
        let Some(i) = at(name)? else { continue };
        if exports.unexported.iter().any(|goes| goes == name) {
            return None;
        }
        let had = Symbol::read(symbols, i * bald_elf_replace_elf::SYMBOL_SIZE)?;
        match defined.get(name) {
            Some(now) => {
                let symbol = Symbol { name: had.name, other: had.other, ..*now };
                resized.extend((symbol != had).then_some((i, symbol)));
            }
            None if exports.added.is_some() && exports.unused.contains(*name) => return None,
            // An object the patch only adds sections to defines it still.
            None => {}
        }
    }
    Some(resized)
}

/// Rebuild the tables if the patch changes what the image exports, imports
/// a name more (`imports`, numbered from [`imports::provisional`]) or stops
/// importing one (`unimported`).
pub fn rewrite(
    image: &Image<'_>,
    state: &mut State,
    exports: &Exports<'_>,
    (imports, unimported): (&[NewImport], &[Vec<u8>]),
    writes: &mut Writes,
) -> Result<Option<Rebuilt>, String> {
    let Some(table) = image.dynsym else {
        return Ok(None);
    };
    let section = image.elf.sections[table];
    let symbols = image.elf.symbols(table).ok_or("the image's .dynsym is malformed")?;
    let names_at = usize::try_from(section.link).map_err(|_| "bad .dynsym")?;
    let names = image.elf.bytes(names_at).ok_or("the image's .dynstr is malformed")?;
    let defined: FxHashMap<&[u8], Symbol> = exports.defined.iter().map(|(name, s)| (name.as_slice(), *s)).collect();
    if let Some(resized) =
        same_names(image, table, exports, &defined).filter(|_| imports.is_empty() && unimported.is_empty())
    {
        for (i, symbol) in resized {
            writes.put(section.offset + (i * bald_elf_replace_elf::SYMBOL_SIZE) as u64, symbol.encode().to_vec());
        }
        return Ok(None);
    }
    // What the image's own table tells of its exports without their names
    // read: each one's hash, and which of them the changed objects defined.
    let told = told(image, exports, symbols.len());
    let mut entries: Vec<Entry> = Vec::with_capacity(symbols.len() + exports.defined.len());
    let mut present: FxHashSet<&[u8]> = FxHashSet::default();
    let mut removed = Vec::new();
    let mut resized = Vec::new();
    let mut hashed = None;
    // The imports that stay, and those that go, by their place in the image.
    let (mut stay, mut gone) = (Vec::new(), Vec::new());
    // A non-PIE executable's canonical PLT entries are imports it hashes.
    let first = image.elf.find(NAMES[2]).and_then(|at| hash::Shape::read(image.elf.bytes(at)?)).map(|s| s.first);
    for (i, symbol) in symbols.iter().enumerate() {
        let canonical = symbol.value != 0 && first.is_some_and(|first| i >= first as usize);
        if symbol.shndx == u32::from(SHN_UNDEF) && !canonical {
            if hashed.is_some() {
                return Err("the image's .dynsym has an import among its exports".into());
            }
            let name = string(names, symbol.name).ok_or("an imported name is malformed")?;
            if i != 0 && unimported.iter().any(|goes| goes == name) {
                gone.push(i as u32)
            } else {
                stay.push(i)
            }
            continue;
        }
        hashed.get_or_insert(i);
        let known = told.as_ref().and_then(|(first, hashes, retired)| {
            Some((*hashes.get(i.checked_sub(*first)?)?, retired.get(&i).copied()))
        });
        let (stored, name) = match known {
            // (Its name is read only if a changed object defined it.)
            Some((stored, Some(name))) => (stored, name),
            Some((stored, None)) => {
                entries.push(Entry { numbered: None, old: Some(i), symbol: *symbol, hash: stored });
                continue;
            }
            None => {
                let name = string(names, symbol.name).ok_or("an exported name is malformed")?;
                present.insert(name);
                (hash::of(name), name)
            }
        };
        let had = *symbol;
        let mut symbol = had;
        if exports.unexported.iter().any(|goes| goes == name) {
            removed.push(name.to_vec());
            continue;
        }
        if exports.retired.contains(name) {
            match defined.get(name) {
                Some(now) => {
                    symbol = Symbol { name: symbol.name, other: symbol.other, ..*now };
                    if symbol != had {
                        resized.push((i, symbol));
                    }
                }
                None if exports.added.is_some() && exports.unused.contains(name) => {
                    removed.push(name.to_vec());
                    continue;
                }
                // An object the patch only adds sections to defines it still.
                None => {}
            }
        }
        entries.push(Entry { numbered: None, old: Some(i), symbol, hash: stored });
    }
    let kept = entries.len();
    let mut appended = Vec::new();
    for (name, symbol) in exports.defined {
        // (Where the names were not read, the image's table tells one it has.)
        let had = || told.as_ref().is_some_and(|_| image.exported(name) != Some(None));
        if exports.added.is_some_and(|added| added.contains(name)) && !had() && present.insert(name) {
            let at = u32::try_from(names.len() + appended.len()).map_err(|_| ".dynstr is too large")?;
            appended.extend_from_slice(name);
            appended.push(0);
            let numbered = exports.numbered.iter().position(|numbered| numbered == name);
            entries.push(Entry { numbered, old: None, symbol: Symbol { name: at, ..*symbol }, hash: hash::of(name) });
        }
    }
    if removed.is_empty() && entries.len() == kept && imports.is_empty() && gone.is_empty() {
        // The same names: an entry whose size or type changed is written
        // where the table is.
        for (i, symbol) in resized {
            writes.put(section.offset + (i * bald_elf_replace_elf::SYMBOL_SIZE) as u64, symbol.encode().to_vec());
        }
        return Ok(None);
    }
    let first = hashed.unwrap_or(symbols.len());
    if image.elf.find(b".hash").is_some() {
        return Err("a changed export needs the image's SysV hash table rebuilt".into());
    }
    let mut requirements =
        imports::Requirements::read(image).ok_or("the image's version requirements cannot be extended")?;
    let imported = imports::entries(image, names, imports, &mut requirements, &mut appended)?;
    // The exports follow the imports, the new ones last among those.
    let exported = stay.len() + imported.len();
    let shape = match image.elf.find(NAMES[2]) {
        Some(at) => {
            let mut shape = hash::Shape::read(image.elf.bytes(at).ok_or("the image's .gnu.hash is malformed")?)
                .filter(|shape| shape.first as usize == first)
                .ok_or("the image's .gnu.hash does not match its .dynsym")?;
            shape.first = u32::try_from(exported).map_err(|_| "too many dynamic symbols")?;
            entries.sort_by_key(|entry| entry.hash % shape.buckets);
            Some(shape)
        }
        None if entries.is_empty() => None,
        None => return Err("a changed export needs a .gnu.hash table".into()),
    };
    let mut index = vec![GONE; symbols.len()];
    for (n, &old) in stay.iter().enumerate() {
        index[old] = n as u32;
    }
    for (n, entry) in entries.iter().enumerate() {
        if let Some(old) = entry.old {
            index[old] = u32::try_from(exported + n).map_err(|_| "too many dynamic symbols")?;
        }
    }
    index.extend((stay.len()..exported).map(|at| at as u32));
    // A numbered name the patch does not export after all is gone.
    let mut numbered = vec![GONE; exports.numbered.len()];
    for (n, entry) in entries.iter().enumerate() {
        if let Some(place) = entry.numbered {
            numbered[place] = u32::try_from(exported + n).map_err(|_| "too many dynamic symbols")?;
        }
    }
    index.extend(numbered);
    let mut dynsym: Vec<u8> = stay.iter().flat_map(|&i| symbols[i].encode()).collect();
    dynsym.extend(imported.iter().flat_map(|(symbol, _)| symbol.encode()));
    dynsym.extend(entries.iter().flat_map(|entry| entry.symbol.encode()));
    let versions = match image.elf.find(NAMES[3]) {
        Some(at) => {
            let old = image.elf.bytes(at).filter(|old| old.len() == symbols.len() * 2);
            let old = old.ok_or("the image's .gnu.version is malformed")?;
            let had = old.as_chunks::<2>().0.iter().map(|v| u16::from_le_bytes(*v));
            requirements.had(&had.chain(imported.iter().map(|&(_, version)| version)).map(|v| v & 0x7fff).collect());
            let mut versions: Vec<u8> = stay.iter().flat_map(|&i| [old[i * 2], old[i * 2 + 1]]).collect();
            versions.extend(imported.iter().flat_map(|(_, version)| version.to_le_bytes()));
            for entry in &entries {
                // A name the patch adds is of the base version, as the rest.
                versions.extend_from_slice(entry.old.map_or(&[1, 0], |i| &old[i * 2..i * 2 + 2]));
            }
            versions
        }
        None if imported.iter().any(|&(_, version)| version != 1) => {
            return Err("a versioned import needs the image's .gnu.version".into());
        }
        None => Vec::new(),
    };
    // A version only an import that goes required goes with it. The table
    // moves when a patch changes it, and not otherwise.
    if !gone.is_empty() && !versions.is_empty() {
        requirements.keep(&versions.as_chunks::<2>().0.iter().map(|v| u16::from_le_bytes(*v) & 0x7fff).collect());
    }
    if exports.lld && !versions.is_empty() {
        // The versions a strong import has: the loader insists on those.
        let bound = stay.iter().map(|&i| symbols[i]).chain(imported.iter().map(|&(symbol, _)| symbol));
        let strong = (bound.zip(versions.as_chunks::<2>().0))
            .filter(|(symbol, _)| symbol.binding() != bald_elf_types::STB_WEAK)
            .map(|(_, version)| u16::from_le_bytes(*version) & 0x7fff);
        requirements.weaken(&strong.collect());
    }
    let (required, versioned) = if requirements.changed { requirements.encode() } else { (Vec::new(), 0) };
    let hashes: Vec<u32> = entries.iter().map(|entry| entry.hash).collect();
    let table_bytes = shape.map(|shape| shape.build(&hashes)).unwrap_or_default();
    let strings = names.len() as u64 + appended.len() as u64;
    let sizes = [dynsym.len() as u64, strings, table_bytes.len() as u64, versions.len() as u64, required.len() as u64];
    arena::reserve(state, sizes)?;
    relocations(image, table, &index, writes)?;
    // The names the image has are in the file: they move once.
    let strings_at = state.dynamic[1];
    if strings_at.used == 0 {
        writes.copy(image.elf.sections[names_at].offset, strings_at.offset, names.len() as u64);
    } else if image.elf.sections[names_at].offset != strings_at.offset {
        return Err("the moved .dynstr is not where the last patch left it".into());
    }
    writes.put(strings_at.offset + names.len() as u64, appended);
    writes.put(state.dynamic[0].offset, dynsym);
    writes.put(state.dynamic[2].offset, table_bytes);
    writes.put(state.dynamic[3].offset, versions);
    writes.put(state.dynamic[4].offset, required);
    let dynamic = image.dynamic.as_ref().ok_or("the image has no .dynamic")?;
    let mut set = |tag: i64, value: u64, required: bool| -> Result<(), String> {
        match dynamic.get(tag as u64) {
            Some((at, _)) => writes.put(at + 8, value.to_le_bytes().to_vec()),
            None if required => return Err("a dynamic entry is missing".into()),
            None => {}
        }
        Ok(())
    };
    set(DT_SYMTAB, state.dynamic[0].vaddr, true)?;
    set(DT_STRTAB, state.dynamic[1].vaddr, true)?;
    set(DT_STRSZ, strings, true)?;
    set(DT_GNU_HASH, state.dynamic[2].vaddr, sizes[2] != 0)?;
    set(DT_VERSYM, state.dynamic[3].vaddr, sizes[3] != 0)?;
    if sizes[4] != 0 {
        set(bald_elf_types::DT_VERNEED, state.dynamic[4].vaddr, true)?;
        set(bald_elf_types::DT_VERNEEDNUM, u64::from(versioned), true)?;
    }
    let mut sections = Vec::with_capacity(NAMES.len());
    for (n, size) in sizes.into_iter().enumerate().filter(|&(n, size)| n != 4 || size != 0) {
        state.dynamic[n].used = size;
        if size != 0 {
            sections.push((NAMES[n], (state.dynamic[n].vaddr, state.dynamic[n].offset, size)));
        }
    }
    let versioned = (sizes[4] != 0).then_some(versioned);
    Ok(Some(Rebuilt { sections, index, removed, versioned, unimported: gone }))
}

/// `sym` as `index` renumbers it.
pub fn renumbered(index: &[u32], sym: u32) -> Result<u32, String> {
    match index.get(sym as usize).copied() {
        Some(GONE) | None => Err("a dynamic relocation names an export that goes".into()),
        Some(now) => Ok(now),
    }
}

/// Renumber the symbols of the dynamic relocations that stay where they
/// are; the patch rewrites `.rela.dyn` itself.
fn relocations(image: &Image<'_>, table: usize, index: &[u32], writes: &mut Writes) -> Result<(), String> {
    let rewritten = image.dynamic.as_ref().and_then(|dynamic| dynamic.get(DT_RELA as u64)).map(|(_, at)| at);
    for (i, section) in image.elf.sections.iter().enumerate() {
        if section.kind != SHT_RELA
            || section.flags & SHF_ALLOC == 0
            || section.link as usize != table
            || Some(section.addr) == rewritten
        {
            continue;
        }
        let bytes = image.elf.bytes(i).ok_or("a dynamic relocation table is malformed")?;
        for at in (0..bytes.len() / RELA_SIZE).map(|n| n * RELA_SIZE) {
            let rela = Rela::read(bytes, at).ok_or("a dynamic relocation is malformed")?;
            let sym = renumbered(index, rela.sym)?;
            if sym != rela.sym {
                let info = (u64::from(sym) << 32) | u64::from(rela.kind);
                writes.put(section.offset + at as u64 + 8, info.to_le_bytes().to_vec());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{GONE, renumbered};

    #[test]
    fn a_relocation_follows_its_symbol_or_fails_with_it() {
        let index = [0, 1, 4, GONE, 2];
        assert_eq!(renumbered(&index, 1), Ok(1));
        assert_eq!(renumbered(&index, 2), Ok(4));
        assert!(renumbered(&index, 3).is_err());
        assert!(renumbered(&index, 9).is_err());
    }
}
