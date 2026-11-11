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

/// An input's path and its bytes, if it could be read.
pub type Mapped<'a> = (String, Option<&'a [u8]>);

pub fn mapped<'link>(context: &InputContext<'link>, path: &str) -> Mapped<'link> {
    (path.to_owned(), bald_input_load::shared::read_raw(context, std::path::Path::new(path)).ok())
}

pub struct Others<'l, 'c, 'link> {
    pub loaded: &'l Loaded<'l>,
    pub changes: &'c ForeignChanges,
    pub context: &'c InputContext<'link>,
    /// The image's `e_machine`, once known: the link passed over every
    /// library of another machine that its search for a needed one met.
    pub machine: Option<u16>,
    /// With the paths of the relocatable objects among them, left unmapped.
    read: OnceCell<(Vec<Mapped<'link>>, Vec<String>)>,
}

impl<'l, 'c, 'link> Others<'l, 'c, 'link> {
    pub fn new(loaded: &'l Loaded<'l>, changes: &'c ForeignChanges, context: &'c InputContext<'link>) -> Self {
        Self { loaded, changes, context, machine: None, read: OnceCell::new() }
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
            let context = self.context;
            let read = |path: &str| {
                use std::io::Read;
                let mut head = [0; 18];
                let relocatable = std::fs::File::open(path).and_then(|mut file| file.read_exact(&mut head)).is_ok()
                    && head.starts_with(b"\x7fELF")
                    && head[16..] == ET_REL.to_le_bytes();
                (!relocatable).then(|| mapped(context, path)).ok_or_else(|| path.to_owned())
            };
            let read: Vec<Result<Mapped<'link>, String>> = paths.into_par_iter().map(read).collect();
            let (mut mapped, mut loose) = (Vec::new(), Vec::new());
            read.into_iter().for_each(|one| match one {
                Ok(one) => mapped.push(one),
                Err(path) => loose.push(path),
            });
            let _ = self.read.set((mapped, loose));
        }
        Ok(self.read.get().map_or(&[], |(mapped, _)| mapped.as_slice()))
    }
    /// The relocatable objects among [`Self::all`], mapped.
    pub fn loose(&self) -> Result<Vec<Mapped<'link>>, String> {
        self.all()?;
        let paths = self.read.get().map_or(&[][..], |(_, loose)| loose.as_slice());
        let context = self.context;
        Ok(paths.par_iter().map(|path| mapped(context, path)).collect())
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
