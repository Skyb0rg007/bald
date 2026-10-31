//! Share group election globally; materialize twins only for queried files.
use bald_input_types::{FileId, FileRef, InputSectionId, SectionId};
use hashbrown::HashTable;
use rustc_hash::FxHashMap;
use std::sync::OnceLock;

type Map = FxHashMap<InputSectionId, InputSectionId>;
// The outer index already identifies the source file.
type FileMap = FxHashMap<SectionId, InputSectionId>;
type SymbolNames<'link> = FxHashMap<usize, Vec<&'link [u8]>>;

// The parsed keyed hash supplies the table hash as well as signature identity.
// Retain the direct member slice so file-map construction needs no extra lookup.
struct KeptGroup<'link> {
    confirm: u64,
    sig_len: u32,
    file: FileId,
    members: &'link [SectionId],
}

pub struct TwinIndex<'link> {
    files: Vec<FileRef<'link>>,
    kept: HashTable<KeptGroup<'link>>,
    dropped: Vec<Box<[bool]>>,
    maps: Vec<OnceLock<FileMap>>,
    legacy: OnceLock<Map>,
    symbol_names: Vec<OnceLock<SymbolNames<'link>>>,
    has_linkonce: bool,
    lld: bool,
}

impl<'link> TwinIndex<'link> {
    pub fn new(
        files: &[FileRef<'link>],
        lld: bool,
        dropped: impl Fn(usize, usize) -> bool,
    ) -> Self {
        let mut kept: HashTable<KeptGroup<'link>> = HashTable::new();
        let mut discarded = Vec::with_capacity(files.len());
        for (fi, &object) in files.iter().enumerate() {
            let mut flags =
                if object.comdat_groups.is_empty() && !object.section_features.has_linkonce() {
                    Vec::new()
                } else {
                    vec![true; object.sections.len()]
                };
            if object.section_features.has_linkonce() {
                for (section, flag) in flags.iter_mut().enumerate() {
                    *flag = dropped(fi, section);
                }
            }
            for group in object.comdat_groups {
                let mut eligible = false;
                for &member in group.members {
                    let section = member.index();
                    if let Some(flag) = flags.get_mut(section) {
                        *flag = dropped(fi, section);
                        eligible |= wanted(object, section, lld);
                    }
                }
                if eligible {
                    kept.entry(
                        group.confirm,
                        |known| known.confirm == group.confirm && known.sig_len == group.sig_len,
                        |known| known.confirm,
                    )
                    .or_insert(KeptGroup {
                        confirm: group.confirm,
                        sig_len: group.sig_len,
                        file: FileId::from_usize_unchecked(fi),
                        members: group.members,
                    });
                }
            }
            discarded.push(flags.into_boxed_slice());
        }
        Self {
            files: files.to_vec(),
            kept,
            dropped: discarded,
            maps: (0..files.len()).map(|_| OnceLock::new()).collect(),
            legacy: OnceLock::new(),
            symbol_names: (0..files.len()).map(|_| OnceLock::new()).collect(),
            has_linkonce: files
                .iter()
                .any(|object| object.section_features.has_linkonce()),
            lld,
        }
    }

    pub fn get(&self, section: &InputSectionId) -> Option<&InputSectionId> {
        let fi = section.file().index();
        let map = self.maps.get(fi)?.get_or_init(|| self.file_map(fi));
        map.get(&section.section()).or_else(|| {
            self.has_linkonce
                .then(|| {
                    self.legacy.get_or_init(|| {
                        let mut map = Map::default();
                        super::legacy::extend(
                            &self.files,
                            &|object, section| wanted(object, section, self.lld),
                            &|file, section| self.is_dropped(file, section),
                            &mut map,
                        );
                        if !self.lld {
                            map.retain(|a, b| {
                                self.names(a.file().index(), a.section().index())
                                    == self.names(b.file().index(), b.section().index())
                            });
                        }
                        map
                    })
                })?
                .get(section)
        })
    }

    fn names(&self, file: usize, section: usize) -> &[&'link [u8]] {
        let map = self.symbol_names[file].get_or_init(|| {
            let object = self.files[file];
            let mut map: FxHashMap<usize, Vec<&'link [u8]>> = FxHashMap::default();
            for (index, symbol) in object.symbols.iter().enumerate() {
                if symbol.sym_type() != bald_elf_types::STT_SECTION
                    && let Some(section) = object.sym_real_section(index)
                {
                    map.entry(section.index())
                        .or_default()
                        .push(object.sym_name(symbol));
                }
            }
            for names in map.values_mut() {
                names.sort_unstable();
            }
            map
        });
        map.get(&section).map_or(&[], Vec::as_slice)
    }

    fn is_dropped(&self, file: usize, section: usize) -> bool {
        self.dropped[file].get(section).is_none_or(|&flag| flag)
    }

    fn file_map(&self, fi: usize) -> FileMap {
        let object = self.files[fi];
        let mut found = FileMap::default();
        for group in object.comdat_groups {
            let Some(kept) = self.kept.find(group.confirm, |known| {
                known.confirm == group.confirm && known.sig_len == group.sig_len
            }) else {
                continue;
            };
            let kf = kept.file.index();
            if kf == fi {
                continue;
            }
            let survivor = self.files[kf];
            let members = kept.members;
            for &member in group.members {
                let section = member.index();
                if !wanted(object, section, self.lld) || !self.is_dropped(fi, section) {
                    continue;
                }
                let name = object.section_name(&object.sections[section]);
                let size = object.section_geometry(section).0;
                if let Some(&twin) = members.iter().find(|candidate| {
                    let section = candidate.index();
                    section < survivor.sections.len()
                        && !self.is_dropped(kf, section)
                        && survivor.section_name(&survivor.sections[section]) == name
                        && survivor.section_geometry(section).0 == size
                        && (self.lld || self.names(fi, member.index()) == self.names(kf, section))
                }) {
                    found.insert(
                        member,
                        InputSectionId::new(FileId::from_usize_unchecked(kf), twin),
                    );
                }
            }
        }
        found
    }

    /// Entries materialized so far; reporting never triggers another scan.
    pub fn len(&self) -> usize {
        let normal: usize = self
            .maps
            .iter()
            .filter_map(OnceLock::get)
            .map(FileMap::len)
            .sum();
        normal
            + self.legacy.get().map_or(0, |legacy| {
                legacy
                    .keys()
                    .filter(|section| {
                        self.maps[section.file().index()]
                            .get()
                            .is_none_or(|map| !map.contains_key(&section.section()))
                    })
                    .count()
            })
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn wanted(object: FileRef<'_>, section: usize, lld: bool) -> bool {
    object
        .sections
        .get(section)
        .is_some_and(|header| super::debug_twin_candidate(lld, header.sh_type, header.sh_flags))
}
