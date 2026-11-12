//! Which shared libraries a full link of the edited objects would need.
//!
//! A link that takes libraries only as needed (`--as-needed`, which some
//! compiler drivers ask of every library) names one in `DT_NEEDED` while
//! an object it loads refers strongly to a name the library defines, in a
//! section the link keeps or not. So an edit that drops such a reference
//! can drop the library, with the versions of its names that weak
//! references ask for; and one that adds the first can bring a library in.
//! A patch changes neither: it is made only where the libraries are
//! certainly what they were.
use bald_elf_replace::Changed;
use bald_elf_replace_elf::{Elf, string, u16_at};
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::Shelf;
use bald_elf_types::{SHN_UNDEF, STB_LOCAL, STB_WEAK};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// A name as the cache keeps it: its length and its keyed hash.
type Key = (u32, u64);

/// As `bald_elf_replace_demand` tells a strong reference in a record.
fn strong(meta: &bald_input_types::GsymMeta) -> bool {
    use bald_input_types::GsymMeta;
    let other = GsymMeta::GROUPED_DEFINITION | GsymMeta::REPLACE_FULL_LINK | GsymMeta::PLUGIN_IR_DEFINITION;
    meta.flags & (other | 1 << 19 | 1 << 20) == 0
}

/// Fail unless the strong references the changed objects had and have no
/// longer, or have now and had not, leave each shared library needed or
/// not as the image has it: a reference that goes, while the image keeps
/// a strong import only that library defines; one that comes, to a
/// library the image names.
pub fn unchanged(image: &Image<'_>, shelf: &Shelf<'_, '_, '_>, changed: &[Changed<'_>]) -> Result<(), String> {
    let Some(table) = image.dynsym else {
        return Ok(());
    };
    let key = |name: &[u8]| (name.len() as u32, bald_input_name::name_confirm(shelf.keys, name));
    let whole: Vec<&Changed<'_>> = changed.iter().filter(|c| c.old.present.is_none()).collect();
    let wanted: FxHashSet<&str> = whole.iter().map(|c| c.key.as_str()).collect();
    let recorded: Vec<_> = shelf.loaded.index.iter().collect();
    let entries: FxHashMap<String, _> = recorded
        .par_iter()
        .filter_map(|&(key, entry)| {
            let key = bald_elf_replace_old::stable(std::str::from_utf8(key).ok()?);
            wanted.contains(key.as_str()).then_some((key, entry))
        })
        .collect();
    let (mut before, mut now): (FxHashSet<Key>, FxHashSet<Key>) = Default::default();
    for c in &whole {
        let asks = |(i, symbol): (usize, &bald_elf_replace_elf::Symbol)| {
            let strong = symbol.binding() != STB_LOCAL && symbol.binding() != STB_WEAK;
            (strong && symbol.shndx == u32::from(SHN_UNDEF)).then(|| key(c.object.symbol_name(i)))
        };
        now.extend(c.object.symbols.iter().enumerate().filter_map(asks));
        let placed = shelf.state.and_then(|state| state.objects.iter().find(|object| object.key == c.key));
        match (placed, entries.get(&c.key)) {
            (Some(object), _) => {
                let weak: FxHashSet<&[u8]> = object.weak_undefined.iter().map(Vec::as_slice).collect();
                before.extend(
                    object.undefined.iter().filter(|name| !weak.contains(name.as_slice())).map(|name| key(name)),
                );
            }
            (None, Some(entry)) => before.extend(entry.meta.iter().filter(|m| strong(m)).map(|m| (m.len, m.c))),
            (None, None) => {}
        }
    }
    let (went, came): (FxHashSet<Key>, FxHashSet<Key>) =
        (before.difference(&now).copied().collect(), now.difference(&before).copied().collect());
    if went.is_empty() && came.is_empty() {
        return Ok(());
    }
    let lengths: FxHashSet<u32> = went.iter().chain(&came).map(|key| key.0).collect();
    // The image's strong imports, each with the libraries that define it.
    let symbols = image.elf.symbols(table).ok_or("the image's .dynsym is malformed")?;
    let imported = |symbol: &bald_elf_replace_elf::Symbol| {
        (symbol.shndx == u32::from(SHN_UNDEF) && symbol.binding() != STB_WEAK)
            .then(|| image.elf.symbol_name(table, *symbol))
            .flatten()
    };
    let mut imports: FxHashMap<&[u8], Vec<usize>> =
        symbols.iter().skip(1).filter_map(imported).map(|name| (name, Vec::new())).collect();
    let strings = image.elf.find(b".dynstr").and_then(|index| image.elf.bytes(index)).unwrap_or_default();
    let entries = image.dynamic.iter().flat_map(|dynamic| &dynamic.entries);
    let needed: FxHashSet<&[u8]> = (entries.filter(|(_, entry)| entry.tag == 1))
        .filter_map(|(_, entry)| string(strings, u32::try_from(entry.value).ok()?))
        .collect();
    // The libraries, each once whatever paths a search found it by, with
    // whether the image names it; and of each name that went or came, the
    // libraries that define it.
    let mut known: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let mut named: Vec<bool> = Vec::new();
    let (mut goes, mut comes): (FxHashMap<Key, FxHashSet<usize>>, FxHashMap<Key, FxHashSet<usize>>) =
        Default::default();
    // Of the image's class, byte order and machine: a link's search
    // passes the others over.
    let kind = |data: &[u8]| Some((data.get(4..6)?.to_vec(), data.get(18..20)?.to_vec()));
    let ours = kind(image.elf.data);
    let libraries = shelf.others.all()?.iter().filter_map(|(path, data)| Some((path, (*data)?)));
    for (path, data) in libraries.filter(|(_, data)| data.get(16..18) == Some(&[3, 0]) && kind(data) == ours) {
        let unreadable = || format!("{path} has dynamic symbols a patch cannot read");
        let elf = Elf::parse(data).ok_or_else(unreadable)?;
        let table = elf.find(b".dynsym").ok_or_else(unreadable)?;
        // A library with no name of its own is named as the link was given it.
        let file = std::path::Path::new(path).file_name().map(|name| name.as_encoded_bytes());
        let is_named = match elf.soname() {
            Some(name) => needed.contains(name),
            None => needed.iter().any(|name| name.rsplit(|&c| c == b'/').next() == file),
        };
        let identity = elf.soname().map_or_else(|| path.as_bytes().to_vec(), <[u8]>::to_vec);
        let library = *known.entry(identity).or_insert(named.len());
        if library == named.len() {
            named.push(is_named);
        }
        let versions = elf.find(b".gnu.version").and_then(|index| elf.bytes(index));
        for (index, symbol) in elf.symbols(table).ok_or_else(unreadable)?.into_iter().enumerate().skip(1) {
            // A name's other versions bind only what asks for them by name.
            let hidden =
                versions.and_then(|versions| u16_at(versions, index * 2)).is_some_and(|version| version & 0x8000 != 0);
            if symbol.binding() == STB_LOCAL || symbol.shndx == u32::from(SHN_UNDEF) || hidden {
                continue;
            }
            let name = elf.symbol_name(table, symbol).ok_or_else(unreadable)?;
            if let Some(definers) = imports.get_mut(name)
                && !definers.contains(&library)
            {
                definers.push(library);
            }
            if lengths.contains(&(name.len() as u32)) {
                let key = key(name);
                if went.contains(&key) {
                    goes.entry(key).or_default().insert(library);
                }
                if came.contains(&key) {
                    comes.entry(key).or_default().insert(library);
                }
            }
        }
    }
    // A reference that comes binds to a library the image names, if one
    // defines the name: the first of them in the link's order, which is
    // taken for a named one.
    if comes.values().any(|definers| !definers.iter().any(|&library| named[library])) {
        return Err("a new reference may have a link take a shared library it left out".into());
    }
    let held: FxHashSet<usize> =
        imports.values().filter(|definers| definers.len() == 1).map(|definers| definers[0]).collect();
    if goes.values().flatten().any(|library| named[*library] && !held.contains(library)) {
        return Err("a reference that goes may be the last a shared library was linked for".into());
    }
    Ok(())
}
