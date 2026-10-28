//! What the objects a relink did not change say about the names its changed
//! objects stop defining or start needing: whether one still uses a name
//! that goes, and which defines a name the image dropped.

pub mod dso;
mod selection;

use bald_elf_archive_units::AllRecordedKeys;
use bald_elf_replace_elf::{SYMBOL_SIZE, Symbol, string};
use bald_elf_replace_state::State;
use bald_elf_types::{SHN_UNDEF, SHT_SYMTAB, STB_LOCAL};
use bald_fast_relink_plan::ForeignChanges;
use bald_input_cache_format::Loaded;
use bald_input_cache_notes::DecodedCacheNotes;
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
}

/// The relink's unchanged objects, mapped on first use.
pub struct Shelf<'l, 'c> {
    loaded: &'l Loaded<'l>,
    changes: &'c ForeignChanges,
    state: Option<&'l State>,
    keys: &'l bald_input_name::NameHashKeys,
    maps: OnceCell<Vec<(String, Option<memmap2::Mmap>)>>,
}

/// Every object's symbol tables, read once for a patch, and an input that
/// could not be read.
pub struct Tables<'a> {
    tables: Vec<Table<'a>>,
    incomplete: Option<String>,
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
type Found = (Vec<Vec<u8>>, Vec<Vec<u8>>, bool);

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

impl<'l, 'c> Shelf<'l, 'c> {
    pub fn new(
        loaded: &'l Loaded<'l>,
        changes: &'c ForeignChanges,
        state: Option<&'l State>,
        keys: &'l bald_input_name::NameHashKeys,
    ) -> Self {
        Self {
            loaded,
            changes,
            state,
            keys,
            maps: OnceCell::new(),
        }
    }

    /// The unchanged input files the cache records, mapped.
    fn maps(&self) -> &[(String, Option<memmap2::Mmap>)] {
        self.maps.get_or_init(|| {
            let mut changed: FxHashSet<&str> = (self.changes.files.iter())
                .map(|input| input.cache_path.as_str())
                .collect();
            changed.extend(
                (self.changes.churn.iter()).flat_map(|c| c.removed.iter().map(String::as_str)),
            );
            // The cache keeps the records of codegen units a relink dropped:
            // the link's inputs are the ones its manifest notes.
            let noted: Option<FxHashSet<&str>> =
                DecodedCacheNotes::decode(self.loaded.notes, self.loaded.notes_off)
                    .map(|notes| notes.into_notes().map(|note| note.path).collect());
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
                    // SAFETY: an input of this link, read while it runs.
                    let map = std::fs::File::open(now)
                        .ok()
                        .and_then(|file| unsafe { memmap2::Mmap::map(&file) }.ok());
                    (path, map)
                })
                .collect()
        })
    }

    /// Every unchanged object the link has or could select, and an input
    /// that could not be read. `changed` holds the changed objects' keys.
    fn objects(&self) -> (Vec<Member<'_>>, Option<String>) {
        let mut objects = Vec::new();
        let mut incomplete = None;
        let maps = self.maps();
        let placed: FxHashSet<&str> = (self.state.iter().flat_map(|s| &s.objects))
            .map(|o| o.key.as_str())
            .collect();
        let keys = AllRecordedKeys::new(self.loaded);
        let inputs = (maps
            .iter()
            .map(|(path, map)| (path.as_str(), map.as_deref())))
        .chain((self.changes.files.iter()).map(|f| (f.cache_path.as_str(), Some(f.data))));
        for (input, (path, data)) in inputs.enumerate() {
            let Some(data) = data else {
                incomplete = Some(path.to_owned());
                continue;
            };
            let changed = input >= maps.len();
            if !data.starts_with(b"!<arch>\n") {
                if !changed {
                    objects.push(Member {
                        input,
                        name: None,
                        data,
                        recorded: Some(path.to_owned()),
                    });
                }
                continue;
            }
            let Some(members) = bald_elf_archive_patch::regular_members(data) else {
                incomplete = Some(path.to_owned());
                continue;
            };
            // A rebuilt archive's members are renamed: each is its unit.
            for (name, data) in members {
                let key = format!("{path}({name})");
                let recorded = keys.get(&key).or_else(|| {
                    placed
                        .contains(bald_elf_replace_old::stable(&key).as_str())
                        .then_some(key)
                });
                objects.push(Member {
                    input,
                    name: Some(name),
                    data,
                    recorded,
                });
            }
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

    /// The key the cache records `member` under, if the link has it.
    fn recorded(&self, member: &Member<'_>) -> Option<String> {
        member.recorded.clone()
    }

    /// Every object's symbol tables.
    pub fn tables(&self) -> Tables<'_> {
        let (objects, mut incomplete) = self.objects();
        let read: Vec<Result<Option<Table<'_>>, Member<'_>>> = (objects.into_par_iter())
            .map(|member| {
                if let Some((symtab, strtab, first_global)) =
                    bald_elf_replace_elf::symbol_tables(member.data)
                {
                    return Ok(Some(Table {
                        member,
                        symtab,
                        strtab,
                        first_global,
                    }));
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
        Tables { tables, incomplete }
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
        let tables = &tables.tables;
        // One pass over each object's strings finds whether it names any.
        let Ok(finder) = aho_corasick::AhoCorasick::new(names.iter()) else {
            let seen = Seen {
                incomplete: Some("the names to look for".into()),
                ..Seen::default()
            };
            return (seen, Vec::new());
        };
        let found: Vec<Found> = (tables.par_iter())
            .map(|table| {
                let (mut used, mut defined) = (Vec::new(), Vec::new());
                if skip.contains(&(table.member.data.as_ptr() as usize))
                    || !finder.is_match(table.strtab)
                {
                    return (used, defined, false);
                }
                let count = table.symtab.len() / SYMBOL_SIZE;
                for index in table.first_global.min(count)..count {
                    let Some(symbol) = Symbol::read(table.symtab, index * SYMBOL_SIZE) else {
                        return (used, defined, true);
                    };
                    if symbol.binding() == STB_LOCAL {
                        continue;
                    }
                    let Some(name) =
                        string(table.strtab, symbol.name).filter(|n| names.contains(*n))
                    else {
                        continue;
                    };
                    if symbol.shndx == u32::from(SHN_UNDEF) {
                        used.push(name.to_vec());
                    } else {
                        defined.push(name.to_vec());
                    }
                }
                (used, defined, false)
            })
            .collect();
        let objects: Vec<&Member<'_>> = tables.iter().map(|t| &t.member).collect();
        let mut seen = Seen {
            incomplete,
            ..Seen::default()
        };
        let mut held = Vec::new();
        for ((used, defined, unreadable), member) in found.into_iter().zip(objects) {
            if unreadable {
                seen.incomplete = Some(format!("{:?}", member.name));
            }
            if used.is_empty() && defined.is_empty() {
                continue;
            }
            // Only the objects the link has use names.
            let key = self.recorded(member);
            if key.is_some() {
                seen.used.extend(used);
            }
            if defined.is_empty() {
                continue;
            }
            let selected = key.is_some();
            held.push(Held {
                key: key.unwrap_or_else(|| self.key(member)),
                selected,
                data: member.data,
            });
            let index = held.len() - 1;
            for name in defined {
                // A selected definition wins over an unselected one.
                let slot = seen.defined.entry(name).or_insert(index);
                if !held[*slot].selected && selected {
                    *slot = index;
                }
            }
        }
        (seen, held)
    }
}

impl Shelf<'_, '_> {
    /// DSOs already mapped for this link; malformed tables force a cold link.
    pub fn dsos(&self, names: &FxHashSet<Vec<u8>>) -> Result<dso::Facts, String> {
        let mut facts = dso::Facts::default();
        let notes = DecodedCacheNotes::decode(self.loaded.notes, self.loaded.notes_off)
            .ok_or("the DSO input manifest is unreadable")?;
        // An input rustc renamed is where it is now; a codegen unit that
        // went is no input.
        let renamed: FxHashMap<&str, &str> = (self.changes.cache.rename.iter())
            .flat_map(|rename| &rename.renamed)
            .map(|(cached, now)| (cached.as_str(), now.as_str()))
            .collect();
        let gone: FxHashSet<&str> = (self.changes.churn.iter())
            .flat_map(|c| c.removed.iter().map(String::as_str))
            .collect();
        for note in notes.into_notes().filter(|note| !gone.contains(note.path)) {
            let path = renamed.get(note.path).copied().unwrap_or(note.path);
            let file = std::fs::File::open(path).map_err(|_| format!("{path} is unreadable"))?;
            // SAFETY: the unchanged-input proof checked this mapping's file.
            let map =
                unsafe { memmap2::Mmap::map(&file) }.map_err(|_| "a DSO input cannot be mapped")?;
            if let Some(found) = dso::scan(&map, names)? {
                for (name, version) in found.defined {
                    if facts
                        .defined
                        .get(&name)
                        .is_some_and(|previous| previous != &version)
                    {
                        return Err(format!(
                            "{} has competing shared-library default versions",
                            String::from_utf8_lossy(&name)
                        ));
                    }
                    facts.defined.insert(name, version);
                }
                facts.undefined.extend(found.undefined);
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
        let entries: FxHashMap<String, _> = (self.loaded.index.iter())
            .filter_map(|(key, entry)| {
                Some((
                    bald_elf_replace_old::stable(std::str::from_utf8(key).ok()?),
                    entry,
                ))
            })
            .collect();
        for c in changed.iter().filter(|c| c.old.present.is_none()) {
            // A new object (a codegen unit or member that came) made no
            // demands before.
            let new = c.old.ranges.is_empty() && c.old.globals.is_empty();
            let placed = self
                .state
                .and_then(|s| s.objects.iter().find(|o| o.key == c.key));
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
                        .filter(|(_, s)| {
                            s.binding() != STB_LOCAL && s.shndx == u32::from(SHN_UNDEF)
                        })
                        .map(|(i, _)| {
                            bald_input_name::name_confirm(self.keys, c.object.symbol_name(i))
                        }),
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
                let demand = |m: &&bald_input_types::GsymMeta| {
                    m.flags & bald_input_types::GsymMeta::GROUPED_DEFINITION == 0
                        && !grouped.contains(&m.c)
                };
                risky.extend(
                    (entry.meta.iter())
                        .filter(demand)
                        .filter(|m| !unchanged.contains(&m.c))
                        .map(|m| m.c),
                );
            }
        }
        if risky.is_empty() {
            return Ok(());
        }
        let tables = tables.get_or_init(|| self.tables());
        if tables.incomplete.is_some() {
            return Err("an archive selection input is unreadable".into());
        }
        // A member a name the edit stops demanding selected stays when a
        // full link would still select it for something else.
        let mut selected = None;
        for (k, table) in tables.tables.iter().enumerate() {
            if table.member.name.is_none() || table.member.recorded.is_none() {
                continue;
            }
            for at in (table.first_global * SYMBOL_SIZE..table.symtab.len()).step_by(SYMBOL_SIZE) {
                let symbol = Symbol::read(table.symtab, at)
                    .ok_or("an archive symbol table is unreadable")?;
                if symbol.binding() == STB_LOCAL || symbol.shndx == u32::from(SHN_UNDEF) {
                    continue;
                }
                let name = string(table.strtab, symbol.name)
                    .ok_or("an archive symbol name is unreadable")?;
                if !risky.contains(&bald_input_name::name_confirm(self.keys, name)) {
                    continue;
                }
                if selected.is_none() {
                    selected = Some(selection::selected(tables, changed)?);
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
