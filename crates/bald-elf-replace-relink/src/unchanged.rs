//! What the objects a relink did not change say about the names its changed
//! objects stop defining or start needing: whether one still uses a name
//! that goes, and which defines a name the image dropped.

use bald_elf_archive_units::RecordedKeys;
use bald_elf_replace_elf::Elf;
use bald_elf_replace_state::State;
use bald_elf_types::{SHN_UNDEF, SHT_SYMTAB, STB_LOCAL};
use bald_fast_relink_plan::ForeignChanges;
use bald_input_cache_format::Loaded;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::OnceCell;

/// An object the link has, and is not changing.
pub struct Held<'a> {
    /// The key the cache records it under.
    pub key: String,
    pub data: &'a [u8],
}

/// What the unchanged objects say about some names.
#[derive(Default)]
pub struct Seen {
    pub used: FxHashSet<Vec<u8>>,
    /// The object each name's definition is in, an index into
    /// [`Shelf::held`]; `None` for an archive member the link did not select.
    pub defined: FxHashMap<Vec<u8>, Option<usize>>,
    /// An input that could not be read, so `used` may miss a use.
    pub incomplete: Option<String>,
}

/// The relink's unchanged objects, mapped on first use.
pub struct Shelf<'l, 'c> {
    loaded: &'l Loaded<'l>,
    changes: &'c ForeignChanges,
    state: Option<&'l State>,
    maps: OnceCell<Vec<(String, Option<memmap2::Mmap>)>>,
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
}

impl<'l, 'c> Shelf<'l, 'c> {
    pub fn new(
        loaded: &'l Loaded<'l>,
        changes: &'c ForeignChanges,
        state: Option<&'l State>,
    ) -> Self {
        Self {
            loaded,
            changes,
            state,
            maps: OnceCell::new(),
        }
    }

    /// The unchanged input files the cache records, mapped.
    fn maps(&self) -> &[(String, Option<memmap2::Mmap>)] {
        self.maps.get_or_init(|| {
            let changed: FxHashSet<&str> = (self.changes.files.iter())
                .map(|input| input.cache_path.as_str())
                .collect();
            let mut paths: Vec<String> = (self.loaded.index.keys())
                .filter_map(|key| std::str::from_utf8(key).ok())
                .filter(|key| !key.ends_with(')') && !changed.contains(key))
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
    fn objects(&self, changed: &FxHashSet<String>) -> (Vec<Member<'_>>, Option<String>) {
        let mut objects = Vec::new();
        let mut incomplete = None;
        let maps = self.maps();
        for (input, (path, map)) in maps.iter().enumerate() {
            let Some(data) = map.as_deref() else {
                incomplete = Some(path.clone());
                continue;
            };
            if !data.starts_with(b"!<arch>\n") {
                objects.push(Member {
                    input,
                    name: None,
                    data,
                });
                continue;
            }
            let Some(members) = bald_elf_archive_patch::regular_members(data) else {
                incomplete = Some(path.clone());
                continue;
            };
            objects.extend(members.into_iter().map(|(name, data)| Member {
                input,
                name: Some(name),
                data,
            }));
        }
        for (k, input) in self.changes.files.iter().enumerate() {
            if !input.data.starts_with(b"!<arch>\n") {
                continue;
            }
            let Some(members) = bald_elf_archive_patch::regular_members(input.data) else {
                incomplete = Some(input.cache_path.clone());
                continue;
            };
            for (name, data) in members {
                let key = format!("{}({name})", input.cache_path);
                if !changed.contains(&crate::old::stable(&key)) {
                    objects.push(Member {
                        input: maps.len() + k,
                        name: Some(name),
                        data,
                    });
                }
            }
        }
        (objects, incomplete)
    }

    /// The key the cache records `member` under, if the link has it.
    fn recorded(&self, member: &Member<'_>) -> Option<String> {
        let maps = self.maps();
        let Some(k) = member.input.checked_sub(maps.len()) else {
            let path = &maps[member.input].0;
            let Some(name) = member.name else {
                return Some(path.clone());
            };
            let key = format!("{path}({name})");
            return self
                .loaded
                .index
                .contains_key(key.as_bytes())
                .then_some(key);
        };
        // A rebuilt archive's members are renamed: each is its unit.
        let input = &self.changes.files[k];
        let key = format!("{}({})", input.cache_path, member.name?);
        RecordedKeys::new(self.loaded, &input.cache_path)
            .get(&key)
            .or_else(|| {
                let stable = crate::old::stable(&key);
                (self.state?.objects.iter())
                    .any(|o| o.key == stable)
                    .then_some(key)
            })
    }

    /// What the unchanged objects say about `names`, and those objects.
    pub fn scan(
        &self,
        names: &FxHashSet<Vec<u8>>,
        changed: &FxHashSet<String>,
    ) -> (Seen, Vec<Held<'_>>) {
        let (objects, incomplete) = self.objects(changed);
        let finders: Vec<memchr::memmem::Finder<'_>> =
            names.iter().map(memchr::memmem::Finder::new).collect();
        let found: Vec<Found> = (objects.par_iter())
            .map(|member| {
                let (mut used, mut defined) = (Vec::new(), Vec::new());
                let Some(elf) = Elf::parse(member.data) else {
                    return (used, defined, member.data.starts_with(b"\x7fELF"));
                };
                let Some(table) =
                    (0..elf.sections.len()).find(|&i| elf.sections[i].kind == SHT_SYMTAB)
                else {
                    return (used, defined, false);
                };
                // Most objects name none of the names: their strings say so.
                let strings = (elf.sections.get(table))
                    .and_then(|symtab| elf.bytes(symtab.link as usize))
                    .unwrap_or_default();
                if !finders.iter().any(|finder| finder.find(strings).is_some()) {
                    return (used, defined, false);
                }
                let Some(symbols) = elf.symbols(table) else {
                    return (used, defined, true);
                };
                for symbol in symbols {
                    if symbol.binding() == STB_LOCAL {
                        continue;
                    }
                    let Some(name) = elf
                        .symbol_name(table, symbol)
                        .filter(|n| names.contains(*n))
                    else {
                        continue;
                    };
                    if symbol.shndx == u32::from(SHN_UNDEF) {
                        used.push(name.to_vec());
                    } else if symbol.in_section() {
                        defined.push(name.to_vec());
                    }
                }
                (used, defined, false)
            })
            .collect();
        let mut seen = Seen {
            incomplete,
            ..Seen::default()
        };
        let mut held = Vec::new();
        for ((used, defined, unreadable), member) in found.into_iter().zip(&objects) {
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
            let index = key.map(|key| {
                held.push(Held {
                    key,
                    data: member.data,
                });
                held.len() - 1
            });
            for name in defined {
                // A selected definition wins over an unselected one.
                let slot = seen.defined.entry(name).or_insert(index);
                if slot.is_none() {
                    *slot = index;
                }
            }
        }
        (seen, held)
    }
}
