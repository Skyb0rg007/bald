//! Unchanged objects' references and definitions for names affected by a relink.
mod live;
mod selection;
mod users;
use bald_elf_archive_units::AllRecordedKeys;
use bald_elf_replace_elf::{SYMBOL_SIZE, Symbol, string};
use bald_elf_replace_index::{Global, Lookup, Symbols, name_hash};
use bald_elf_replace_state::State;
use bald_elf_types::{ET_REL, SHN_UNDEF, SHT_SYMTAB, STB_LOCAL};
use bald_fast_relink_plan::ForeignChanges;
use bald_input_cache_format::Loaded;
use bald_input_cache_notes::DecodedCacheNotes;
use bald_input_load::InputContext;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::OnceCell;
/// An object the relink is not changing that defines a name asked about.
pub struct Held<'a> {
    /// The key the cache records it under, or for an archive member the
    /// link did not select, `archive(member)`.
    pub key: String,
    pub selected: bool,
    pub data: &'a [u8],
}
/// What the unchanged objects say about some names.
#[derive(Default)]
pub struct Seen {
    /// The names the objects the link has use.
    pub used: FxHashSet<Vec<u8>>,
    /// The object each name's definition is in, an index into the held
    /// objects: one the link has if any does.
    pub defined: FxHashMap<Vec<u8>, usize>,
    /// An input that could not be read, so `used` may miss a use.
    pub incomplete: Option<String>,
    pub competing: FxHashSet<Vec<u8>>,
}
type Mapped<'a> = (String, Option<&'a [u8]>);
fn mapped<'link>(context: &InputContext<'link>, path: &str) -> Mapped<'link> {
    (path.to_owned(), bald_input_load::shared::read_raw(context, std::path::Path::new(path)).ok())
}
/// The relink's unchanged objects, mapped on first use.
pub struct Shelf<'l, 'c, 'link> {
    loaded: &'l Loaded<'l>,
    changes: &'c ForeignChanges,
    state: Option<&'l State>,
    keys: &'l bald_input_name::NameHashKeys,
    context: &'c InputContext<'link>,
    maps: OnceCell<Vec<Mapped<'link>>>,
    /// With the paths of the relocatable objects among them, left unmapped.
    others: OnceCell<(Vec<Mapped<'link>>, Vec<String>)>,
    /// The image's `e_machine`, once known: the link passed over every
    /// library of another machine that its search for a needed one met.
    machine: Option<u16>,
    /// The copies of the objects the patch reads in another form than
    /// their files', kept as long as the inputs.
    pub copies: bald_elf_replace_object::Copies,
}
/// Every object's symbol tables, read once for a patch, and an input that
/// could not be read.
pub struct Tables<'a> {
    tables: Vec<Table<'a>>,
    incomplete: Option<String>,
    lookup: OnceCell<Lookup>,
}
impl Tables<'_> {
    fn lookup(&self) -> &Lookup {
        self.lookup.get_or_init(|| {
            Lookup::new(self.tables.par_iter().map(|table| Symbols {
                symtab: table.symtab,
                strtab: table.strtab,
                first_global: table.first_global,
                archive: table.member.name.is_some(),
            }))
        })
    }
    /// The globals named by `hash`: each table, and the global.
    fn named(&self, hash: u64) -> impl Iterator<Item = (usize, Global)> + '_ {
        self.lookup().named(hash)
    }
    /// References from selected, unchanged objects. A binding-only query needs
    /// neither definitions nor the globals of unselected archive members.
    /// Reuse the full index if another proof already needed it.
    pub fn references(&self, names: &FxHashSet<Vec<u8>>, skip: &FxHashSet<usize>) -> Option<FxHashSet<Vec<u8>>> {
        self.reference_strength(names, skip, false)
    }
    /// Restrict the existing lazy reference scan to strong references when requested.
    pub fn reference_strength(
        &self,
        names: &FxHashSet<Vec<u8>>,
        skip: &FxHashSet<usize>,
        strong: bool,
    ) -> Option<FxHashSet<Vec<u8>>> {
        if self.incomplete.is_some() {
            return None;
        }
        let mut used = FxHashSet::default();
        if let Some(lookup) = self.lookup.get() {
            if lookup.unreadable.iter().any(|&k| !skip.contains(&(self.tables[k].member.data.as_ptr() as usize))) {
                return None;
            }
            for name in names {
                for (k, global) in self.named(name_hash(name)) {
                    let table = &self.tables[k];
                    if global.defined
                        || table.member.recorded.is_none()
                        || skip.contains(&(table.member.data.as_ptr() as usize))
                    {
                        continue;
                    }
                    let symbol = Symbol::read(table.symtab, global.symbol as usize * SYMBOL_SIZE)?;
                    if (!strong || !global.weak) && string(table.strtab, symbol.name) == Some(name.as_slice()) {
                        used.insert(name.clone());
                    }
                }
            }
        } else {
            // A longer name cannot match. Include the terminator so a name
            // exactly as long as the longest query still matches.
            let limit = names.iter().map(Vec::len).max().unwrap_or(0).saturating_add(1);
            for table in self.tables.iter().filter(|table| {
                table.member.recorded.is_some() && !skip.contains(&(table.member.data.as_ptr() as usize))
            }) {
                let count = table.symtab.len() / SYMBOL_SIZE;
                for i in table.first_global.min(count)..count {
                    let symbol = Symbol::read(table.symtab, i * SYMBOL_SIZE)?;
                    if symbol.binding() == STB_LOCAL
                        || strong && symbol.binding() == bald_elf_types::STB_WEAK
                        || symbol.shndx != u32::from(SHN_UNDEF)
                    {
                        continue;
                    }
                    let end = (symbol.name as usize).saturating_add(limit).min(table.strtab.len());
                    if let Some(name) = string(&table.strtab[..end], symbol.name).filter(|n| names.contains(*n)) {
                        used.insert(name.to_vec());
                    }
                }
            }
        }
        Some(used)
    }
}
/// An object's symbols: the object, its symbol and string tables, and the
/// index of its first global.
struct Table<'a> {
    member: Member<'a>,
    symtab: &'a [u8],
    strtab: &'a [u8],
    first_global: usize,
}
/// What one object says: names it uses, names it defines, and whether it
/// is unreadable.
type Found = (Vec<Vec<u8>>, Vec<(Vec<u8>, bool)>, bool);
/// An unchanged object: the input holding it (an index into the shelf's
/// files, then the changed inputs), its member name if in an archive, its
/// bytes.
struct Member<'a> {
    input: usize,
    name: Option<&'a str>,
    data: &'a [u8],
    /// The key the cache or the state records it under, if the link has it.
    recorded: Option<String>,
}
impl<'l, 'c, 'link> Shelf<'l, 'c, 'link> {
    pub fn new(
        loaded: &'l Loaded<'l>,
        changes: &'c ForeignChanges,
        state: Option<&'l State>,
        keys: &'l bald_input_name::NameHashKeys,
        context: &'c InputContext<'link>,
    ) -> Self {
        let (maps, others, copies) = (OnceCell::new(), OnceCell::new(), bald_elf_replace_object::Copies::default());
        Self { loaded, changes, state, keys, context, maps, others, machine: None, copies }
    }
    /// The shelf of a link whose output is `image`.
    pub fn of_image(mut self, image: &[u8]) -> Self {
        self.machine = image.get(18..20).map(|field| u16::from_le_bytes([field[0], field[1]]));
        self
    }
    /// Whether an input of the cached link may use one of `names`: name it,
    /// other than to define it in a section of its own (bit 20 of a
    /// record). It goes by the hashes the cache keeps of every global name:
    /// a yes can be a collision, a no is certain. It does not know the
    /// objects patches have placed since.
    pub fn may_use(&self, names: &FxHashSet<Vec<u8>>) -> bool {
        let wanted: FxHashSet<(u32, u64, u64)> = (names.iter())
            .map(|n| (n.len() as u32, bald_input_name::name_bytes_hash(n), bald_input_name::name_confirm(self.keys, n)))
            .collect();
        let entries: Vec<_> = self.loaded.index.values().collect();
        let used = |m: &bald_input_types::GsymMeta| m.flags & 1 << 20 == 0 && wanted.contains(&(m.len, m.h, m.c));
        entries.into_par_iter().any(|entry| entry.meta.iter().any(used))
    }
    /// A cached name or a reference introduced by an earlier patch may bind.
    pub fn may_reference(&self, names: &FxHashSet<Vec<u8>>) -> bool {
        self.state.is_some_and(|state| {
            state.objects.iter().any(|object| object.undefined.iter().any(|name| names.contains(name)))
        }) || self.may_use(names)
    }
    pub fn previously_named(&self, key: &str, name: &[u8]) -> bool {
        if let Some(record) = self.state.and_then(|s| s.objects.iter().find(|o| o.key == key)) {
            return record.undefined.iter().any(|old| old == name);
        }
        let hash = bald_input_name::name_bytes_hash(name);
        let confirm = bald_input_name::name_confirm(self.keys, name);
        self.loaded.index.get(key.as_bytes()).is_some_and(|entry| {
            entry.meta.iter().any(|meta| meta.len as usize == name.len() && meta.h == hash && meta.c == confirm)
        })
    }
    /// The unchanged input files the cache records, mapped.
    fn maps(&self) -> &[Mapped<'link>] {
        self.maps.get_or_init(|| {
            let mut changed: FxHashSet<&str> =
                (self.changes.files.iter()).map(|input| input.cache_path.as_str()).collect();
            changed.extend((self.changes.churn.iter()).flat_map(|c| c.removed.iter().map(String::as_str)));
            // The cache keeps the records of codegen units a relink dropped:
            // the link's inputs are the ones its manifest notes.
            let noted: Option<FxHashSet<&str>> = DecodedCacheNotes::decode(self.loaded.notes, self.loaded.notes_off)
                .map(|notes| {
                    notes
                        .into_notes()
                        // Directory listings were proved by the foreign probe;
                        // they have no object bytes or symbol table to scan.
                        .filter(|note| note.size != bald_input_cache_notes::directory::SIZE)
                        .map(|note| note.path)
                        .collect()
                });
            let mut paths: Vec<String> = (self.loaded.index.keys())
                .filter_map(|key| std::str::from_utf8(key).ok())
                .filter(|key| !key.ends_with(')') && !changed.contains(key))
                .filter(|key| noted.as_ref().is_none_or(|noted| noted.contains(key)))
                .map(str::to_owned)
                .collect();
            paths.sort_unstable();
            // An input rustc renamed is where it is now.
            let renamed: FxHashMap<&str, &str> = (self.changes.cache.rename.iter())
                .flat_map(|rename| &rename.renamed)
                .map(|(cached, now)| (cached.as_str(), now.as_str()))
                .collect();
            paths
                .into_par_iter()
                .map(|path| {
                    let now = renamed.get(path.as_str()).copied().unwrap_or(&path);
                    let map = bald_input_load::shared::read_raw(self.context, std::path::Path::new(now)).ok();
                    (path, map)
                })
                .collect()
        })
    }
    /// Every unchanged object the link has or could select, and any unreadable input.
    fn objects(&self) -> (Vec<Member<'_>>, Option<String>) {
        let maps = self.maps();
        let placed: FxHashSet<&str> = (self.state.iter().flat_map(|s| &s.objects)).map(|o| o.key.as_str()).collect();
        let keys = AllRecordedKeys::new(self.loaded);
        let inputs: Vec<_> = (maps.iter().map(|(path, map)| (path.as_str(), map.as_deref())))
            .chain((self.changes.files.iter()).map(|f| (f.cache_path.as_str(), Some(f.data))))
            .enumerate()
            .collect();
        // Pointer-based exclusion cannot distinguish shared aliases. Check all
        // occurrences before distributing member collection across workers.
        let mut occurrences = FxHashSet::default();
        if let Some((_, (path, _))) =
            inputs.iter().find(|(_, (_, data))| data.is_some_and(|data| !occurrences.insert(data.as_ptr() as usize)))
        {
            return (Vec::new(), Some(format!("{path} shares an input mapping")));
        }
        let read: Vec<_> = inputs
            .into_par_iter()
            .map(|(input, (path, data))| {
                let Some(data) = data else {
                    return (Vec::new(), Some(path.to_owned()));
                };
                if !data.starts_with(b"!<arch>\n") {
                    let objects = (input < maps.len()).then(|| Member {
                        input,
                        name: None,
                        data,
                        recorded: Some(path.to_owned()),
                    });
                    return (objects.into_iter().collect(), None);
                }
                let Some(members) = bald_elf_archive_patch::regular_members(data) else {
                    return (Vec::new(), Some(path.to_owned()));
                };
                // A rebuilt archive's members are renamed: each is its unit.
                let objects = members
                    .into_iter()
                    .map(|(name, data)| {
                        let key = format!("{path}({name})");
                        let recorded = keys
                            .get(&key)
                            .or_else(|| placed.contains(bald_elf_replace_old::stable(&key).as_str()).then_some(key));
                        Member { input, name: Some(name), data, recorded }
                    })
                    .collect();
                (objects, None)
            })
            .collect();
        let mut objects = Vec::new();
        let mut incomplete = None;
        for (members, error) in read {
            objects.extend(members);
            incomplete = error.or(incomplete);
        }
        (objects, incomplete)
    }
    /// `member`'s key: `archive(member)`, or a file's path.
    fn key(&self, member: &Member<'_>) -> String {
        let maps = self.maps();
        let path = match member.input.checked_sub(maps.len()) {
            Some(k) => &self.changes.files[k].cache_path,
            None => &maps[member.input].0,
        };
        match member.name {
            Some(name) => format!("{path}({name})"),
            None => path.clone(),
        }
    }
    /// Every object's symbol tables.
    pub fn tables(&self) -> Tables<'_> {
        let (objects, mut incomplete) = self.objects();
        let read: Vec<Result<Option<Table<'_>>, Member<'_>>> = (objects.into_par_iter())
            .map(|member| {
                if let Some((symtab, strtab, first_global)) = bald_elf_replace_elf::symbol_tables(member.data) {
                    return Ok(Some(Table { member, symtab, strtab, first_global }));
                }
                // An object without a symbol table names nothing; one that
                // is not ELF is not linked. A malformed one may use anything.
                match bald_elf_replace_elf::Elf::parse(member.data) {
                    Some(elf) if !elf.sections.iter().any(|s| s.kind == SHT_SYMTAB) => Ok(None),
                    None if !member.data.starts_with(b"\x7fELF") => Ok(None),
                    Some(_) | None => Err(member),
                }
            })
            .collect();
        let mut tables = Vec::with_capacity(read.len());
        for table in read {
            match table {
                Ok(table) => tables.extend(table),
                Err(member) => incomplete = incomplete.or_else(|| Some(self.key(&member))),
            }
        }
        Tables { tables, incomplete, lookup: OnceCell::new() }
    }
    /// What the objects other than `skip` (by their bytes' address) say
    /// about `names`, and those of them that define one.
    pub fn scan<'t>(
        &self,
        tables: &Tables<'t>,
        names: &FxHashSet<Vec<u8>>,
        skip: &FxHashSet<usize>,
    ) -> (Seen, Vec<Held<'t>>) {
        let incomplete = tables.incomplete.clone();
        // Each name's symbols, by the index.
        let mut found: Vec<Found> = vec![(Vec::new(), Vec::new(), false); tables.tables.len()];
        for name in names {
            for (k, global) in tables.named(name_hash(name)) {
                let table = &tables.tables[k];
                if skip.contains(&(table.member.data.as_ptr() as usize)) {
                    continue;
                }
                let Some(symbol) = Symbol::read(table.symtab, global.symbol as usize * SYMBOL_SIZE) else {
                    continue;
                };
                if string(table.strtab, symbol.name) != Some(name.as_slice()) {
                    continue;
                }
                let found = &mut found[k];
                if global.defined {
                    found.1.push((name.clone(), symbol.binding() != bald_elf_types::STB_WEAK));
                } else {
                    found.0.push(name.clone());
                }
            }
        }
        for &k in &tables.lookup().unreadable {
            found[k].2 = !skip.contains(&(tables.tables[k].member.data.as_ptr() as usize));
        }
        let objects: Vec<&Member<'_>> = tables.tables.iter().map(|t| &t.member).collect();
        let mut seen = Seen { incomplete, ..Seen::default() };
        let mut held = Vec::new();
        let mut strength: FxHashMap<Vec<u8>, bool> = FxHashMap::default();
        for ((used, defined, unreadable), member) in found.into_iter().zip(objects) {
            if unreadable {
                seen.incomplete = Some(format!("{:?}", member.name));
            }
            if used.is_empty() && defined.is_empty() {
                continue;
            }
            // Only the objects the link has use names.
            let key = member.recorded.clone();
            if key.is_some() {
                seen.used.extend(used);
            }
            if defined.is_empty() {
                continue;
            }
            let selected = key.is_some();
            held.push(Held { key: key.unwrap_or_else(|| self.key(member)), selected, data: member.data });
            let index = held.len() - 1;
            for (name, strong) in defined {
                // A selected definition wins over an unselected one, and a
                // strong one over a weak one before it, as a link chooses.
                if seen.defined.contains_key(&name) {
                    seen.competing.insert(name.clone());
                }
                let was = strength.get(&name).copied();
                let slot = seen.defined.entry(name.clone()).or_insert(index);
                let (had, has) = (held[*slot].selected, selected);
                if was.is_none() || (!had && has) || (had == has && strong && was == Some(false)) {
                    *slot = index;
                    strength.insert(name, strong);
                }
            }
        }
        (seen, held)
    }
}
#[cfg(test)]
mod tests;
impl<'link> Shelf<'_, '_, 'link> {
    /// The link's inputs the cache keeps no names of (scripts, archives,
    /// shared libraries, objects it loads only when asked for), each where
    /// it is now and mapped. A large link has thousands: they are opened
    /// together.
    pub fn others(&self) -> Result<&[Mapped<'link>], String> {
        if self.others.get().is_none() {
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
            let _ = self.others.set((mapped, loose));
        }
        Ok(self.others.get().map_or(&[], |(mapped, _)| mapped.as_slice()))
    }
    /// The relocatable objects among [`Self::others`], mapped.
    pub fn loose(&self) -> Result<Vec<Mapped<'link>>, String> {
        self.others()?;
        let paths = self.others.get().map_or(&[][..], |(_, loose)| loose.as_slice());
        let context = self.context;
        Ok(paths.par_iter().map(|path| mapped(context, path)).collect())
    }
    /// Script definitions are conditional bindings, not object-owned pins.
    pub fn script_names(&self) -> Result<FxHashSet<Vec<u8>>, String> {
        let mut names = FxHashSet::default();
        for (path, data) in self.others()? {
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
        for (path, data) in self.others()? {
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
    /// Removing an old archive demand (or defining it in the edit) can unselect
    /// a member. Cached keyed name identities let ordinary body edits avoid
    /// reconstructing whole archive selection graphs.
    pub fn archive_transitions<'s>(
        &'s self,
        changed: &[bald_elf_replace::Changed<'_>],
        tables: &std::cell::OnceCell<Tables<'s>>,
    ) -> Result<(), String> {
        let mut risky = FxHashSet::default();
        // Only the changed objects' records are looked up: naming every
        // record of a large link on one thread took 60 ms.
        let wanted: FxHashSet<&str> =
            changed.iter().filter(|c| c.old.present.is_none()).map(|c| c.key.as_str()).collect();
        let recorded: Vec<_> = self.loaded.index.iter().collect();
        let entries: FxHashMap<String, _> = recorded
            .into_par_iter()
            .filter_map(|(key, entry)| {
                let key = bald_elf_replace_old::stable(std::str::from_utf8(key).ok()?);
                wanted.contains(key.as_str()).then_some((key, entry))
            })
            .collect();
        for c in changed.iter().filter(|c| c.old.present.is_none()) {
            // A new object (a codegen unit or member that came) made no
            // demands before.
            let new = c.old.ranges.is_empty() && c.old.globals.is_empty();
            let placed = self.state.and_then(|s| s.objects.iter().find(|o| o.key == c.key));
            let entry = entries.get(&c.key);
            if placed.is_none() && entry.is_none() {
                if new {
                    continue;
                }
                return Err("an archive selection has no previous name record".into());
            }
            let unchanged: FxHashSet<_> = c
                .old
                .globals
                .keys()
                .map(|n| bald_input_name::name_confirm(self.keys, n))
                .chain(
                    c.object
                        .symbols
                        .iter()
                        .enumerate()
                        .filter(|(_, s)| s.binding() != STB_LOCAL && s.shndx == u32::from(SHN_UNDEF))
                        .map(|(i, _)| bald_input_name::name_confirm(self.keys, c.object.symbol_name(i))),
                )
                .collect();
            if let Some(old) = placed {
                risky.extend(
                    old.undefined
                        .iter()
                        .map(|n| bald_input_name::name_confirm(self.keys, n))
                        .filter(|hash| !unchanged.contains(hash)),
                );
            } else if let Some(entry) = entry {
                // A group's signature, or a weak definition in a group (an
                // archive member records which), names a definition, not a
                // demand, whether the object still defines it or not.
                let grouped: FxHashSet<u64> = entry.sig.iter().map(|m| m.c).collect();
                // Nor is a definition in a section (bit 20 of a record a
                // patching link's cache keeps), which the link may have
                // collected or folded away.
                let demand = |m: &&bald_input_types::GsymMeta| {
                    m.flags & (bald_input_types::GsymMeta::GROUPED_DEFINITION | 1 << 20) == 0 && !grouped.contains(&m.c)
                };
                risky.extend((entry.meta.iter()).filter(demand).filter(|m| !unchanged.contains(&m.c)).map(|m| m.c));
            }
        }
        self.check_archive_demand(&risky, changed, tables, false)
    }
    /// Refusal-only archive selection check, shared with the early demand probe.
    pub fn check_archive_demand<'s>(
        &'s self,
        risky: &FxHashSet<u64>,
        changed: &[bald_elf_replace::Changed<'_>],
        tables: &std::cell::OnceCell<Tables<'s>>,
        provider_only: bool,
    ) -> Result<(), String> {
        if risky.is_empty() {
            return Ok(());
        }
        let tables = tables.get_or_init(|| self.tables());
        if let Some(input) = &tables.incomplete {
            return Err(format!("an archive selection input is unreadable: {input}"));
        }
        // A member a name the edit stops demanding selected stays when a
        // full link would still select it for something else.
        let mut selected = None;
        for (k, table) in tables.tables.iter().enumerate() {
            if table.member.name.is_none() || table.member.recorded.is_none() {
                continue;
            }
            for at in (table.first_global * SYMBOL_SIZE..table.symtab.len()).step_by(SYMBOL_SIZE) {
                let symbol = Symbol::read(table.symtab, at).ok_or("an archive symbol table is unreadable")?;
                if symbol.binding() == STB_LOCAL || symbol.shndx == u32::from(SHN_UNDEF) {
                    continue;
                }
                let name = string(table.strtab, symbol.name).ok_or("an archive symbol name is unreadable")?;
                if !risky.contains(&bald_input_name::name_confirm(self.keys, name)) {
                    continue;
                }
                if selected.is_none() {
                    selected = Some(selection::selected(tables, changed, provider_only)?);
                }
                if selected.as_ref().is_some_and(|s| !s.contains(&k)) {
                    return Err(format!(
                        "{} no longer demands its selected archive member",
                        String::from_utf8_lossy(name)
                    ));
                }
                break;
            }
        }
        Ok(())
    }
}
