//! What a link that collects unused sections would drop with a definition
//! an edit leaves unused.
//!
//! A patch leaves an unchanged object's sections where they are. Where an
//! edit takes the last use of one's definition, a full link drops the
//! section, and whatever only it kept: that shows in the image a loader
//! reads only if something dropped is thread-local data, or was the last
//! user of an import. So the sections that would go are followed from the
//! definition, through the objects that define what they use, as far as a
//! name that another kept section uses too: there a full link keeps what
//! the patch keeps.
use bald_elf_replace_elf::{Elf, Symbol};
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::Shelf;
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHN_UNDEF, SHT_CREL, SHT_RELA, SHT_SYMTAB, STB_GLOBAL, STB_LOCAL};
use bald_input_name::{name_bytes_hash, name_confirm};
use rustc_hash::FxHashSet;

/// The objects followed before the link runs in full instead.
const MOST: usize = 8;

fn lossy(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// The bytes of the object the cache records as `key`.
pub fn object<'link>(shelf: &Shelf<'_, '_, 'link>, key: &str) -> Option<&'link [u8]> {
    let member = key.strip_suffix(')').and_then(|key| key.rsplit_once('('));
    let path = shelf.others.now(member.map_or(key, |(archive, _)| archive));
    let (_, file) = bald_elf_replace_others::mapped(shelf.others.context, path);
    match member {
        Some((_, name)) => {
            let members = bald_elf_archive_patch::regular_members(file?)?;
            members.into_iter().find(|&(member, _)| member == name).map(|(_, data)| data)
        }
        None => file,
    }
}

/// Fail unless a full link's image, without the sections that go once
/// nothing uses `names` (what unchanged objects define, which the edit
/// stops using), is to a loader what the patch's is. `bound` holds the
/// names the image imports or binds, `skip` and `keys` tell the
/// changed objects, and `known` the sections known to be kept.
pub fn harmless(
    image: &Image<'_>,
    shelf: &Shelf<'_, '_, '_>,
    names: Vec<Vec<u8>>,
    bound: &FxHashSet<&[u8]>,
    (skip, keys, known): (&FxHashSet<usize>, &FxHashSet<&str>, &bald_elf_replace_inputs::live::Kept<'_>),
) -> Result<(), String> {
    // The sections that go with what is followed, by their objects' keys:
    // the objects' other sections still use what they did (`core`'s
    // `panic_fmt` its panic handler, when a `Duration` printed no longer
    // is). A whole object left out made that handler's last use go.
    let going = std::cell::RefCell::new(rustc_hash::FxHashMap::<String, Vec<usize>>::default());
    let still = |key: &str, section: usize| {
        !going.borrow().get(key).is_some_and(|sections| sections.contains(&section)) && known(key, section)
    };
    let (mut pending, mut followed) = (names, FxHashSet::default());
    while let Some(name) = pending.pop() {
        let untold = || format!("{} loses its last use, and what a full link drops with it is not told", lossy(&name));
        if !followed.insert(name.clone()) {
            continue;
        }
        if followed.len() > MOST {
            return Err(untold());
        }
        // The object whose definition the image has: its section is placed.
        let key = (name.len() as u32, name_bytes_hash(&name), name_confirm(shelf.keys, &name));
        let mut found = false;
        for (path, entry) in shelf.loaded.index.iter() {
            if !entry.meta.iter().any(|meta| meta.flags & 1 << 20 != 0 && (meta.len, meta.h, meta.c) == key) {
                continue;
            }
            let path = std::str::from_utf8(path).map_err(|_| untold())?;
            let stable = bald_elf_replace_old::stable(path);
            if keys.contains(stable.as_str()) {
                continue;
            }
            // An object a patch laid out again does not record its
            // sections; one it added sections to records them all.
            let record = shelf.state.and_then(|state| state.objects.iter().find(|object| object.key == stable));
            let present = record.map(|record| record.present.as_ref().ok_or_else(untold)).transpose()?;
            let data = object(shelf, path).ok_or_else(untold)?;
            let elf = Elf::parse(data).ok_or_else(untold)?;
            let table = elf.sections.iter().position(|section| section.kind == SHT_SYMTAB).ok_or_else(untold)?;
            let symbols = elf.symbols(table).ok_or_else(untold)?;
            let blob = bald_input_cache_fingerprint::decode_patch_blob(entry.patch).ok_or_else(untold)?;
            let kept = |section: usize| match present {
                Some(present) => present.iter().any(|&(index, _)| index as usize == section),
                None => blob.jobs.keys().any(|job| job.index() == section),
            };
            let defined = |symbol: &&Symbol| {
                let global = symbol.binding() != STB_LOCAL && symbol.in_section() && kept(symbol.shndx as usize);
                global && elf.symbol_name(table, **symbol) == Some(&name[..])
            };
            let Some(symbol) = symbols.iter().find(defined) else {
                continue;
            };
            found = true;
            let sections = reached((&elf, &symbols), symbol.shndx as usize, &kept);
            if sections.iter().any(|&section| elf.sections[section].flags & SHF_TLS != 0) {
                return Err(format!("{} loses its last use, and thread-local data with it", lossy(&name)));
            }
            // What they use that other objects or the loader define.
            let mut uses: FxHashSet<Vec<u8>> = FxHashSet::default();
            for index in relocations(&elf, &sections) {
                let global = symbols.get(index as usize).filter(|symbol| symbol.binding() != STB_LOCAL);
                let outside = global.filter(|symbol| symbol.shndx == u32::from(SHN_UNDEF));
                uses.extend(outside.and_then(|symbol| elf.symbol_name(table, *symbol)).map(<[u8]>::to_vec));
            }
            let held = image.globals(&uses.iter().map(Vec::as_slice).collect());
            uses.retain(|used| bound.contains(used.as_slice()) || held.contains_key(used));
            going.borrow_mut().entry(path.to_owned()).or_default().extend(sections.iter().copied());
            let live = shelf.live_users(&uses, (skip, keys, &still)).ok_or_else(untold)?;
            for used in uses.into_iter().filter(|used| !live.contains(used)) {
                if bound.contains(used.as_slice()) {
                    return Err(format!("{} loses its last use, and {} with it", lossy(&name), lossy(&used)));
                }
                pending.push(used);
            }
            break;
        }
        if !found {
            return Err(untold());
        }
    }
    Ok(())
}

/// Whether one of `users`, unchanged objects that name `name` (each by the
/// key the cache records it under, and its bytes), refers to it in a
/// section the image has: a relocation there names it. An object that
/// defines a name refers to it too where its own code reads it (a C++
/// class's table of virtual functions, which every object that uses the
/// class defines and no object leaves undefined), and a shared library
/// binds such a reference as it does one to an import. Only the first few
/// are read; one a patch laid out again does not record its sections.
pub fn refers(shelf: &Shelf<'_, '_, '_>, users: &[(String, &[u8])], name: &[u8]) -> bool {
    let refers = |(path, data): &(String, &[u8])| -> Option<bool> {
        let stable = bald_elf_replace_old::stable(path);
        let record = shelf.state.and_then(|state| state.objects.iter().find(|object| object.key == stable));
        let present = match record {
            Some(record) => Some(record.present.as_ref()?),
            None => None,
        };
        let entry = shelf.loaded.index.get(path.as_bytes())?;
        let blob = bald_input_cache_fingerprint::decode_patch_blob(entry.patch)?;
        let kept = |section: usize| match present {
            Some(present) => present.iter().any(|&(index, _)| index as usize == section),
            None => blob.jobs.keys().any(|job| job.index() == section),
        };
        let elf = Elf::parse(data)?;
        let table = elf.sections.iter().position(|section| section.kind == SHT_SYMTAB)?;
        let named = |symbol: &Symbol| symbol.binding() != STB_LOCAL && elf.symbol_name(table, *symbol) == Some(name);
        let index = elf.symbols(table)?.iter().position(named)? as u32;
        let tables = (0..elf.sections.len()).filter(|&i| matches!(elf.sections[i].kind, SHT_RELA | SHT_CREL));
        let mut placed = tables.filter(|&i| kept(elf.sections[i].info as usize));
        Some(placed.any(|i| elf.relas(i).unwrap_or_default().iter().any(|rela| rela.sym == index)))
    };
    users.iter().take(4 * MOST).any(|user| refers(user) == Some(true))
}

/// The symbols the relocation records of `sections` name.
fn relocations(elf: &Elf<'_>, sections: &[usize]) -> Vec<u32> {
    let tables = (0..elf.sections.len()).filter(|&i| matches!(elf.sections[i].kind, SHT_RELA | SHT_CREL));
    let of = tables.filter(|&i| sections.contains(&(elf.sections[i].info as usize)));
    of.flat_map(|i| elf.relas(i).unwrap_or_default()).map(|rela| rela.sym).collect()
}

/// The loaded sections of an object the link placed (`kept`) that are
/// reached from `start` through what the object defines itself.
fn reached((elf, symbols): (&Elf<'_>, &[Symbol]), start: usize, kept: &dyn Fn(usize) -> bool) -> Vec<usize> {
    let mut sections = vec![start];
    let mut next = 0;
    while let Some(&section) = sections.get(next) {
        next += 1;
        for symbol in relocations(elf, &[section]) {
            let to =
                symbols.get(symbol as usize).filter(|symbol| symbol.in_section()).map(|symbol| symbol.shndx as usize);
            let loaded = |&to: &usize| elf.sections.get(to).is_some_and(|section| section.flags & SHF_ALLOC != 0);
            if let Some(to) = to.filter(loaded).filter(|&to| kept(to) && !sections.contains(&to)) {
                sections.push(to);
            }
        }
    }
    sections
}

/// What a patch asks of an unchanged object whose section's chain on
/// record does not hold: the names each section defines strongly (a weak
/// definition may have lost to another's), and the loaded sections that
/// refer to each.
pub struct Facts {
    pub defines: rustc_hash::FxHashMap<usize, Vec<Vec<u8>>>,
    pub referred: rustc_hash::FxHashMap<usize, Vec<usize>>,
}

impl Facts {
    pub fn of(shelf: &Shelf<'_, '_, '_>, key: &str) -> Option<Self> {
        let elf = bald_elf_replace_elf::Elf::parse(object(shelf, key)?)?;
        let table = elf.sections.iter().position(|section| section.kind == bald_elf_types::SHT_SYMTAB)?;
        let symbols = elf.symbols(table)?;
        let mut defines: rustc_hash::FxHashMap<usize, Vec<Vec<u8>>> = rustc_hash::FxHashMap::default();
        for symbol in symbols.iter().filter(|symbol| symbol.binding() == STB_GLOBAL && symbol.in_section()) {
            defines.entry(symbol.shndx as usize).or_default().push(elf.symbol_name(table, *symbol)?.to_vec());
        }
        let mut referred: rustc_hash::FxHashMap<usize, Vec<usize>> = rustc_hash::FxHashMap::default();
        let relocations = (0..elf.sections.len()).filter(|&i| {
            let section = elf.sections[i];
            let from = elf.sections.get(section.info as usize);
            matches!(section.kind, bald_elf_types::SHT_RELA | bald_elf_types::SHT_CREL)
                && from.is_some_and(|from| from.flags & bald_elf_types::SHF_ALLOC != 0)
        });
        for i in relocations {
            let from = elf.sections[i].info as usize;
            for rela in elf.relas(i)? {
                let to = symbols.get(rela.sym as usize).filter(|symbol| symbol.in_section()).map(|s| s.shndx as usize);
                if let Some(to) = to.filter(|&to| to != from) {
                    referred.entry(to).or_default().push(from);
                }
            }
        }
        Some(Self { defines, referred })
    }
}
