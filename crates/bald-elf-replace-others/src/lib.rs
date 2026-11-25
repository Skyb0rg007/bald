//! The inputs of a link that its cache keeps no names of: scripts, archives,
//! shared libraries, and objects it loads only when asked for. A patch
//! reads them for what a script provides, what a library defines or uses,
//! and what such an object would bring.
use bald_elf_types::ET_REL;
use bald_fast_relink_plan::ForeignChanges;
use bald_input_cache_format::Loaded;
use bald_input_cache_notes::DecodedCacheNotes;
use bald_input_load::InputContext;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::OnceCell;
mod lazy;

/// An input's path and its bytes, if it could be read.
pub type Mapped<'a> = (String, Option<&'a [u8]>);

pub fn mapped<'link>(context: &InputContext<'link>, path: &str) -> Mapped<'link> {
    (path.to_owned(), bald_input_load::shared::read_raw(context, std::path::Path::new(path)).ok())
}

/// Whether the file at `path` is a thin archive.
pub fn thin(path: &std::path::Path) -> bool {
    use std::io::Read as _;
    let mut magic = [0; 8];
    std::fs::File::open(path).is_ok_and(|mut file| file.read_exact(&mut magic).is_ok() && &magic == b"!<thin>\n")
}

pub struct Others<'l, 'c, 'link> {
    pub(crate) loaded: &'l Loaded<'l>,
    pub changes: &'c ForeignChanges,
    pub context: &'c InputContext<'link>,
    /// The image's `e_machine`, once known: the link passed over every
    /// library of another machine that its search for a needed one met.
    pub machine: Option<u16>,
    /// The inputs the command line names outright, by their stable names
    /// (`bald_input_name::stable_input_name`): an object among them is no
    /// `--start-lib` one, whether the cache records it or not.
    pub outright: FxHashSet<String>,
    /// With the paths of the relocatable objects among them, left unmapped.
    read: OnceCell<(Vec<Mapped<'link>>, Vec<String>)>,
    noted: OnceCell<Option<FxHashSet<&'l str>>>,
}

impl<'l, 'c, 'link> Others<'l, 'c, 'link> {
    pub fn new(loaded: &'l Loaded<'l>, changes: &'c ForeignChanges, context: &'c InputContext<'link>) -> Self {
        let outright = FxHashSet::default();
        Self { loaded, changes, context, machine: None, outright, read: OnceCell::new(), noted: OnceCell::new() }
    }
}

impl<'l> Others<'l, '_, '_> {
    /// The paths of the link's inputs, which its manifest notes: the cache
    /// keeps the records of codegen units a relink dropped too. `None`
    /// where the manifest is unreadable. Decoded once: a large link's has
    /// twenty thousand.
    pub fn noted(&self) -> Option<&FxHashSet<&'l str>> {
        // Directory listings were proved by the foreign probe; they have
        // no object bytes or symbol table to scan.
        let file =
            |note: &bald_input_cache_notes::CacheNoteView<'l>| note.size != bald_input_cache_notes::directory::SIZE;
        let decode = || {
            let notes = DecodedCacheNotes::decode(self.loaded.notes, self.loaded.notes_off)?;
            Some(notes.into_notes().filter(file).map(|note| note.path).collect())
        };
        self.noted.get_or_init(decode).as_ref()
    }
}

impl<'link> Others<'_, '_, 'link> {
    /// The link's inputs the cache keeps no names of (scripts, archives,
    /// shared libraries, objects it loads only when asked for), each where
    /// it is now and mapped. A large link has thousands: they are opened
    /// together.
    pub fn all(&self) -> Result<&[Mapped<'link>], String> {
        if self.read.get().is_none() {
            let notes = DecodedCacheNotes::decode(self.loaded.notes, self.loaded.notes_off)
                .ok_or("the input manifest is unreadable")?;
            // An input rustc renamed is where it is now; a codegen unit
            // that went is no input.
            let renamed: FxHashMap<&str, &str> = (self.changes.cache.rename.iter())
                .flat_map(|rename| &rename.renamed)
                .map(|(cached, now)| (cached.as_str(), now.as_str()))
                .collect();
            let gone: FxHashSet<&str> =
                (self.changes.churn.iter()).flat_map(|c| c.removed.iter().map(String::as_str)).collect();
            let other = |note: &bald_input_cache_notes::CacheNoteView<'_>| {
                note.size != bald_input_cache_notes::directory::SIZE
                    && !gone.contains(note.path)
                    && !self.loaded.index.contains_key(note.path.as_bytes())
            };
            let paths: Vec<&str> = notes
                .into_notes()
                .filter(other)
                .map(|note| renamed.get(note.path).copied().unwrap_or(note.path))
                .collect();
            // A relocatable object among them (one between `--start-lib`
            // and `--end-lib`) is told by its header and mapped only when
            // asked for: mapping thousands at once held the address
            // space's lock for a tenth of a second of a large patch.
            let (context, outright) = (self.context, &self.outright);
            // A thin archive, of which a large link has thousands, holds
            // nothing itself: its members are inputs of their own.
            let read = |path: &str| {
                use std::io::Read;
                let mut head = [0; 18];
                let whole = std::fs::File::open(path).and_then(|mut file| file.read_exact(&mut head)).is_ok();
                if whole && head.starts_with(b"!<thin>\n") {
                    return None;
                }
                let relocatable = whole && head.starts_with(b"\x7fELF") && head[16..] == ET_REL.to_le_bytes();
                // A codegen unit a re-placing patch added is in the manifest
                // and not the cache's records, and is no object loaded when asked.
                if relocatable && outright.contains(bald_input_name::stable_input_name(path).as_ref()) {
                    return None;
                }
                Some((!relocatable).then(|| mapped(context, path)).ok_or_else(|| path.to_owned()))
            };
            let read: Vec<Result<Mapped<'link>, String>> = paths.into_par_iter().filter_map(read).collect();
            let (mut mapped, mut loose) = (Vec::new(), Vec::new());
            read.into_iter().for_each(|one| match one {
                Ok(one) => mapped.push(one),
                Err(path) => loose.push(path),
            });
            let _ = self.read.set((mapped, loose));
        }
        Ok(self.read.get().map_or(&[], |(mapped, _)| mapped.as_slice()))
    }
    /// The relocatable objects among [`Self::all`], mapped, without those
    /// that surely define no name `defines` holds of: a large link has
    /// thousands it never loaded, and each is asked through its symbol
    /// table alone, read from its file.
    pub fn loose_defining(&self, defines: &(dyn Fn(&[u8]) -> bool + Sync)) -> Result<Vec<Mapped<'link>>, String> {
        self.all()?;
        let paths = self.read.get().map_or(&[][..], |(_, loose)| loose.as_slice());
        let context = self.context;
        let machine = self.machine;
        let may = |path: &&String| defines_none(path, machine, defines) != Some(true);
        Ok(paths.par_iter().filter(may).map(|path| mapped(context, path)).collect())
    }
    /// Where the input the cache records at `cached` is now: rustc names a
    /// session's codegen units anew.
    pub fn now<'a>(&'a self, cached: &'a str) -> &'a str {
        let renamed = self.changes.cache.rename.iter().flat_map(|rename| &rename.renamed);
        renamed.into_iter().find(|(from, _)| from == cached).map_or(cached, |(_, now)| now.as_str())
    }
    /// The input at `path`, mapped.
    pub fn mapped(&self, path: &str) -> Mapped<'link> {
        mapped(self.context, path)
    }
    /// Script definitions are conditional bindings, not object-owned pins.
    pub fn script_names(&self) -> Result<FxHashSet<Vec<u8>>, String> {
        let mut names = FxHashSet::default();
        for (path, data) in self.all()? {
            let data = data.ok_or_else(|| format!("script dependency {path} is unreadable"))?;
            // Non-script dependencies (loader configuration, archives, DSOs)
            // cannot introduce PROVIDE bindings. Avoid parsing their syntax.
            if data.starts_with(b"\x7fELF")
                || data.contains(&0)
                || !data.windows(7).any(|w| w.eq_ignore_ascii_case(b"PROVIDE"))
            {
                continue;
            }
            let script = bald_input_script::parse(data, None).map_err(|e| format!("script dependency {path}: {e}"))?;
            if let Some(sections) = script.and_then(|s| s.sections) {
                names.extend(
                    sections.symbols().into_iter().filter(|(_, provide, _)| *provide).map(|(name, ..)| name.to_vec()),
                );
            }
        }
        Ok(names)
    }
    /// Fail if a shared library uses one of `names`, which the image stops
    /// exporting: a full link fails for it.
    pub fn none_wanted(&self, names: &[Vec<u8>]) -> Result<(), String> {
        if names.is_empty() {
            return Ok(());
        }
        match self.dsos(&names.iter().cloned().collect())?.undefined.iter().next() {
            Some(name) => Err(format!("a shared library uses {}, which goes", String::from_utf8_lossy(name))),
            None => Ok(()),
        }
    }
    /// DSOs already mapped for this link; malformed tables force a cold link.
    pub fn dsos(&self, names: &FxHashSet<Vec<u8>>) -> Result<bald_elf_replace_dso::Facts, String> {
        let mut facts = bald_elf_replace_dso::Facts::default();
        for (path, data) in self.all()? {
            let data = data.ok_or_else(|| format!("{path} is unreadable"))?;
            // Told from the objects by its header alone: there are thousands.
            if data.get(16..18) != Some(&bald_elf_types::ET_DYN.to_le_bytes()[..]) {
                continue;
            }
            // A cross link's search finds the host's libraries first.
            if self.machine.is_some_and(|machine| data.get(18..20) != Some(&machine.to_le_bytes()[..])) {
                continue;
            }
            if let Some(found) = bald_elf_replace_dso::scan(data, names)? {
                for (name, version) in found.defined {
                    if facts.defined.get(&name).is_some_and(|previous| previous != &version) {
                        facts.alternatives.entry(name).or_default().push(version);
                    } else {
                        facts.defined.insert(name, version);
                    }
                }
                facts.undefined.extend(found.undefined);
                for (name, mut definers) in found.definers {
                    // A library without a name of its own is needed by its file's.
                    let file = path.rsplit('/').next().unwrap_or(path).as_bytes();
                    definers.iter_mut().filter(|(library, _)| library.is_empty()).for_each(|d| d.0 = file.to_vec());
                    facts.definers.entry(name).or_default().append(&mut definers);
                }
            }
        }
        Ok(facts)
    }
}

/// Whether the relocatable object at `path` surely defines no global that
/// `defines` holds of (or is another machine's than `machine`); `None`
/// where reading its symbol table alone does not tell.
fn defines_none(path: &str, machine: Option<u16>, defines: &dyn Fn(&[u8]) -> bool) -> Option<bool> {
    use bald_elf_replace_elf::{SECTION_SIZE, SYMBOL_SIZE, Section, Symbol, string};
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let mut read = |at: u64, size: usize| {
        let mut bytes = vec![0; size];
        file.seek(SeekFrom::Start(at)).ok()?;
        file.read_exact(&mut bytes).ok().map(|()| bytes)
    };
    let head = read(0, 64)?;
    if head[..6] != *b"\x7fELF\x02\x01" {
        return None;
    }
    if machine.is_some_and(|machine| head[18..20] != machine.to_le_bytes()) {
        return Some(true);
    }
    let count = usize::from(u16::from_le_bytes([head[60], head[61]]));
    let headers = read(u64::from_le_bytes(head[40..48].try_into().ok()?), count * SECTION_SIZE)?;
    let section = |i: usize| Section::read(&headers, i.checked_mul(SECTION_SIZE)?);
    // An object with no symbol table (`crtn.o`) defines nothing. One with
    // more sections than the header counts says so in none of these.
    let sections: Vec<Section> = (0..count).map(section).collect::<Option<_>>().filter(|_| count != 0)?;
    let Some(symtab) = sections.iter().find(|section| section.kind == bald_elf_types::SHT_SYMTAB) else {
        return Some(true);
    };
    let strtab = section(usize::try_from(symtab.link).ok()?)?;
    // Past this, the object is mapped and read as any other.
    let small = |size: u64| usize::try_from(size).ok().filter(|&size| size <= 1 << 28);
    let symbols = read(symtab.offset, small(symtab.size)?)?;
    let strings = read(strtab.offset, small(strtab.size)?)?;
    let defined = |i: usize| {
        let symbol = Symbol::read(&symbols, i * SYMBOL_SIZE)?;
        let global = symbol.binding() != bald_elf_types::STB_LOCAL && symbol.in_section();
        Some(global && defines(string(&strings, symbol.name).unwrap_or_default()))
    };
    Some(!(0..symbols.len() / SYMBOL_SIZE).any(|i| defined(i) != Some(false)))
}

#[test]
fn an_object_with_no_symbol_table_defines_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("crtn.o");
    // A header, and one section header that is no symbol table.
    let mut object = vec![0u8; 128];
    object[..6].copy_from_slice(b"\x7fELF\x02\x01");
    object[16] = 1;
    object[18] = 62;
    object[40] = 64;
    object[58] = 64;
    object[60] = 1;
    std::fs::write(&path, &object).unwrap();
    let path = path.to_str().unwrap();
    assert_eq!(defines_none(path, Some(62), &|_| true), Some(true));
    // One whose header does not count its sections may have one.
    object[60] = 0;
    std::fs::write(path, &object).unwrap();
    assert_eq!(defines_none(path, Some(62), &|_| true), None);
}
