//! Build a [`Snapshot`] from a finished link.

use crate::fingerprint::{
    can_omit_member_hash, content, plain, structure, supported, window_bytes,
};
use crate::providers::Providers;
use crate::{
    AtomRecord, FileRecord, MemberKind, MemberRecord, ObjectRecord, SectionRecord, Snapshot,
};
use bald_input_fingerprint::probe_hash;
use bald_macho_atoms::Folds;
use bald_macho_core::MachoPlacements;
use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// What a snapshot reads of a finished link: what it placed where. See
/// `MachoOpts::record_patch`.
pub struct PatchSource<'link> {
    pub objects: Vec<MachoObject<'link>>,
    pub placements: MachoPlacements,
    pub folds: Folds,
    /// Each output section's file offset, by output section index.
    pub section_offsets: Vec<u64>,
    /// What an `--incremental` image's state also reads.
    pub incremental: Option<IncrementalSource<'link>>,
}

/// The rest of a finished incremental link: its names, definitions, output
/// sections and import slots (docs/macho-incremental.md).
pub struct IncrementalSource<'link> {
    pub dead_strip: bool,
    pub optional_dylibs: Vec<u32>,
    pub has_weak_dylib_exports: bool,
    pub names: bald_macho_names::NameTable<'link>,
    pub object_names: bald_macho_names::ObjectNames,
    pub globals: FxHashMap<bald_macho_names::NameId, bald_macho_core::Def>,
    /// The output sections, without their atom lists.
    pub sections: Vec<bald_macho_core::OutSec>,
    pub imports: bald_macho_core::Imports,
    pub import_ordinal: FxHashMap<bald_macho_names::NameId, bald_macho_ids::DylibOrdinal>,
    pub weak_imports: FxHashSet<bald_macho_names::NameId>,
}

impl<'link> PatchSource<'link> {
    /// Take a finished link's objects, placements and folds, leaving the
    /// link empty ones, with `section_offsets` from [`Self::offsets`].
    pub fn take(
        objects: &mut Vec<MachoObject<'link>>,
        placements: &mut MachoPlacements,
        folds: &mut Folds,
        section_offsets: Vec<u64>,
        incremental: Option<IncrementalSource<'link>>,
    ) -> Self {
        Self {
            objects: std::mem::take(objects),
            placements: std::mem::replace(placements, MachoPlacements::new([])),
            folds: std::mem::take(folds),
            section_offsets,
            incremental,
        }
    }

    /// The output sections without their atom lists, which placements hold.
    pub fn sections(sections: &[bald_macho_core::OutSec]) -> Vec<bald_macho_core::OutSec> {
        (sections.iter())
            .map(|section| bald_macho_core::OutSec {
                parts: Vec::new(),
                ..section.clone()
            })
            .collect()
    }

    /// Each output section's file offset.
    pub fn offsets(sections: &[bald_macho_core::OutSec]) -> Vec<u64> {
        (sections.iter())
            .map(|section| u64::from(section.offset))
            .collect()
    }
}

/// One input file the link read, with its bytes, and for an archive its
/// members as the link named them (`archive(member)`).
pub struct InputFile<'a> {
    pub path: String,
    pub data: &'a [u8],
    pub members: Option<Vec<(&'a str, &'a [u8])>>,
}

/// The snapshot of a link whose output has `uuid`.
pub fn record(
    uuid: [u8; 16],
    generation: [u8; 16],
    direct_files: Vec<Option<usize>>,
    files: &[InputFile<'_>],
    linked: &PatchSource<'_>,
) -> Snapshot {
    let mut by_name: FxHashMap<&str, Option<usize>> =
        FxHashMap::with_capacity_and_hasher(linked.objects.len(), Default::default());
    for (index, object) in linked.objects.iter().enumerate() {
        by_name
            .entry(object.name.as_str())
            .and_modify(|index| *index = None)
            .or_insert(Some(index));
    }
    let folded: FxHashSet<AtomId> = (linked.folds.iter())
        .flat_map(|(&atom, &representative)| [atom, representative])
        .collect();
    let member = |name: &str, member: String, data: &[u8], archive: bool| -> MemberRecord {
        let mut providers = Providers::default();
        let kind = match by_name.get(name) {
            Some(&Some(index)) => MemberKind::Linked(object_record(index, linked, &folded)),
            // One input name cannot identify multiple output contributions.
            // Unchanged copies can still null-link; an edit must replan all.
            Some(None) => MemberKind::Linked(ObjectRecord {
                structure: 0,
                sections: Vec::new(),
            }),
            None => MemberKind::Unlinked {
                symbols: selection_symbols(name, data, Some(&mut providers)),
            },
        };
        MemberRecord {
            name: member,
            // Inspection already identifies changed loose files. Only the
            // general archive placer needs a member-level equality shortcut.
            content: if !archive
                || (linked.incremental.is_none() && can_omit_member_hash(&kind, data))
            {
                0
            } else {
                probe_hash(data)
            },
            loading: crate::loading::Loading::of(data).unwrap_or(crate::loading::Loading::UNKNOWN),
            providers,
            kind,
        }
    };
    let files = (files.par_iter())
        .map(|file| match &file.members {
            None => FileRecord {
                path: file.path.clone(),
                archive: false,
                members: vec![member(&file.path, String::new(), file.data, false)],
            },
            Some(members) => FileRecord {
                path: file.path.clone(),
                archive: true,
                members: (members.par_iter())
                    .map(|&(name, data)| member(name, member_name(&file.path, name), data, true))
                    .collect(),
            },
        })
        .collect();
    Snapshot {
        uuid,
        generation,
        direct_files,
        files,
    }
}

/// A member's own name, inside the archive's `path(...)`.
pub fn member_name(archive: &str, full: &str) -> String {
    (full.strip_prefix(archive))
        .and_then(|rest| rest.strip_prefix('('))
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or(full)
        .to_owned()
}

/// What archive selection reads of a member: its external names. A member
/// the link left out stays out while these are unchanged.
pub fn selection_symbols(name: &str, data: &[u8], mut providers: Option<&mut Providers>) -> u64 {
    let mut hash = 0x243F_6A88_85A3_08D3u64;
    let mut add = |bytes: &[u8]| {
        let value = probe_hash(bytes);
        hash = (hash ^ value).wrapping_mul(0x0000_0100_0000_01B3);
        value
    };
    match bald_macho_input::archive::scan_archive_symbols(name, data) {
        Ok(Some(symbols)) => {
            for defined in symbols.defined {
                add(b"D");
                let provider = add(defined);
                if let Some(providers) = providers.as_mut() {
                    providers.push(provider);
                }
            }
            for undefined in symbols.undefined {
                add(b"U");
                add(undefined);
            }
        }
        // Unusual layouts: every external symbol, as the full parser reads it.
        Ok(None) => match bald_macho_input::parse_bytes(name.to_owned(), data) {
            Ok(object) => {
                for symbol in object.symbols.iter().filter(|symbol| symbol.is_ext()) {
                    add(&[symbol.n_type, symbol.n_sect]);
                    let provider = add(object.sym_name(symbol));
                    if (symbol.is_defined_sect() || symbol.is_common() || symbol.is_absolute())
                        && let Some(providers) = providers.as_mut()
                    {
                        providers.push(provider);
                    }
                }
            }
            Err(_) => return u64::MAX,
        },
        Err(_) => return u64::MAX,
    }
    if let Some(providers) = providers {
        providers.finish();
    }
    hash
}

fn object_record(
    index: usize,
    linked: &PatchSource<'_>,
    folded: &FxHashSet<AtomId>,
) -> ObjectRecord {
    let object = &linked.objects[index];
    let unpatchable = ObjectRecord {
        structure: 0,
        sections: Vec::new(),
    };
    let Ok(original) = bald_macho_input::parse_bytes(object.name.clone(), object.data) else {
        return unpatchable;
    };
    if !supported(&original) {
        return unpatchable;
    }
    let mut sections: Vec<SectionRecord> = (original.sections.iter())
        .map(|section| SectionRecord {
            content: 0,
            windows: window_bytes(&original, section),
            patchable: plain(section),
            atoms: Vec::new(),
        })
        .collect();
    for (atom_index, atom) in object.sections.iter().enumerate() {
        let id = AtomId::from_indices_unchecked(index, atom_index);
        let Some(placement) = linked.placements.get(id) else {
            continue;
        };
        if atom.is_zerofill() || atom.size == 0 {
            continue;
        }
        let Some((home, section)) = (original.sections.iter().enumerate()).find(|(_, section)| {
            !section.is_zerofill()
                && atom.offset >= section.offset
                && u64::from(atom.offset) + atom.size <= u64::from(section.offset) + section.size
        }) else {
            return unpatchable;
        };
        let Some(&base) = linked.section_offsets.get(placement.out_sec.index()) else {
            return unpatchable;
        };
        let record = &mut sections[home];
        if atom.rewritten.is_some() || folded.contains(&id) {
            record.patchable = false;
        }
        record.atoms.push(AtomRecord {
            start: u64::from(atom.offset - section.offset),
            size: atom.size,
            output: base + placement.offset,
        });
    }
    // Placed plain bytes are proved against the output by the patcher.
    // Keep hashes for derived and unplaced sections, where bytes alone do
    // not describe what the linker generated or discarded.
    for (section, recorded) in original.sections.iter().zip(&mut sections) {
        if !recorded.patchable || recorded.atoms.is_empty() {
            recorded.content = content(&original, section);
        }
    }
    ObjectRecord {
        structure: structure(&original),
        sections,
    }
}
