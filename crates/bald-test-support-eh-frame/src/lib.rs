//! Synthetic ELF unwind inputs shared by collector tests and benchmarks.
use bald_args_diagnostics::Diagnostics;
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, Placement};
use bald_layout_script_types::{EhFrames, FragKind};

use bald_resolve_types::Resolution;
use std::collections::BTreeMap;

/// How a fixture's FDEs are spread over its CIEs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Every FDE belongs to the first CIE.
    First,
    /// Every FDE belongs to the last CIE.
    Last,
    /// FDEs scatter over the CIEs.
    RoundRobin,
    /// FDEs cycle through the CIEs from the last.
    Reverse,
    /// Each CIE is followed by its own FDEs.
    Grouped,
    /// As `RoundRobin`, with CIEs that repeat one another's contents.
    Duplicates,
}

impl Shape {
    pub const ALL: [Self; 6] =
        [Self::First, Self::Last, Self::RoundRobin, Self::Reverse, Self::Grouped, Self::Duplicates];
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "first" => Self::First,
            "last" => Self::Last,
            "roundrobin" => Self::RoundRobin,
            "reverse" => Self::Reverse,
            "grouped" => Self::Grouped,
            "duplicates" => Self::Duplicates,
            _ => return None,
        })
    }
}

pub struct Fixture {
    bytes: Vec<u8>,
    records: Vec<(u32, Option<u32>)>,
    keys: BTreeMap<u32, u32>,
}

impl Fixture {
    pub fn new(cies: usize, fdes: usize, shape: Shape) -> Self {
        assert!(cies > 0 || fdes == 0);
        let (mut frame, mut records, mut keys, mut offsets) = (Vec::new(), Vec::new(), BTreeMap::new(), Vec::new());
        let cie =
            |frame: &mut Vec<u8>, records: &mut Vec<_>, keys: &mut BTreeMap<_, _>, offsets: &mut Vec<_>, id: usize| {
                let at = frame.len() as u32;
                let key = if shape == Shape::Duplicates { id % 5 } else { id } as u32;
                offsets.push(at);
                keys.insert(at, key);
                records.push((at, None));
                frame.extend_from_slice(&20u32.to_le_bytes());
                frame.extend_from_slice(&0u32.to_le_bytes());
                frame.extend_from_slice(&[1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 4]);
                frame.extend_from_slice(&key.to_le_bytes());
                frame.extend_from_slice(&[0; 2]);
            };
        let fde = |frame: &mut Vec<u8>, records: &mut Vec<_>, owner: u32| {
            let at = frame.len() as u32;
            records.push((at, Some(owner)));
            frame.extend_from_slice(&20u32.to_le_bytes());
            frame.extend_from_slice(&(at + 4 - owner).to_le_bytes());
            frame.extend_from_slice(&[0; 16]);
            frame[at as usize + 12..at as usize + 16].copy_from_slice(&1u32.to_le_bytes());
        };
        if shape == Shape::Grouped {
            let mut emitted = 0;
            for id in 0..cies {
                cie(&mut frame, &mut records, &mut keys, &mut offsets, id);
                let end = (id + 1) * fdes / cies;
                while emitted < end {
                    fde(&mut frame, &mut records, offsets[id]);
                    emitted += 1;
                }
            }
        } else {
            for id in 0..cies {
                cie(&mut frame, &mut records, &mut keys, &mut offsets, id);
            }
            for i in 0..fdes {
                let id = match shape {
                    Shape::First => 0,
                    Shape::Last => cies - 1,
                    Shape::Reverse => cies - 1 - i % cies,
                    Shape::RoundRobin | Shape::Duplicates | Shape::Grouped => i * 7919 % cies,
                };
                fde(&mut frame, &mut records, offsets[id]);
            }
        }
        frame.extend_from_slice(&[0; 4]);
        Self { bytes: elf(&frame), records, keys }
    }

    pub fn with_inputs<R>(
        &self,
        f: impl FnOnce(&Diagnostics, &[FileRef<'_>], &Resolution<'_>, &[&mut [Placement]]) -> R,
    ) -> R {
        let storage = LinkStorage::default();
        let obj = bald_input_parse::parse_object(&storage, "fixture.o", &self.bytes).unwrap();
        let mut placements = vec![Placement { out_sec: DROPPED, offset: 0 }; obj.sections.len()];
        placements[1].out_sec = EH_FRAME_SEC;
        let resolution = Resolution {
            lld_symbol_ranks: Vec::new(),
            name_hash_keys: storage.name_hash().keys(),
            globals: vec![],
            file_globals: vec![],
            shards: vec![],
            start_stop_defined: vec![],
            start_stop_renamed: vec![],
            linker_aliases: vec![],
            defsym_aliases: vec![],
            has_common: false,
            undefined: vec![],
            undefined_tail: 0,
            positional_history: vec![],
            strong_dynamic_references: vec![],
            absolute_assigned: vec![],
            fixed_assigned: Vec::new(),
            moving_absolute_assigned: Vec::new(),
            script_symbols: vec![],
            dso_name_globals: vec![],
            rejected_symbols: Default::default(),
            active_script_provides: Default::default(),
            inherited_version_nodes: None,
            original_script_defs: Default::default(),
            discarded_dynamic_sizes: Default::default(),
            excluded_visibility: None,
            gc_parents: None,
            undefined_assigned: vec![],
            script_sections: None,
            cross_ref_sections: None,
            lazy_definitions: Vec::new(),
            lazy_default_versions: Vec::new(),
        };
        f(&Diagnostics::default(), &[obj], &resolution, &[&mut placements])
    }

    /// Derive canonical owners independently from record keys and input order.
    pub fn check(&self, eh: &EhFrames) -> u64 {
        let (mut first, mut owners, mut index, mut fdes) = (BTreeMap::new(), BTreeMap::new(), 0, 0);
        let mut fingerprint = 0u64;
        for &(at, owner) in &self.records {
            let expected_owner = if let Some(owner) = owner {
                fdes += 1;
                Some(owners[&owner])
            } else {
                let candidate = index;
                let canonical = *first.entry(self.keys[&at]).or_insert(candidate);
                owners.insert(at, canonical);
                if candidate != canonical {
                    continue;
                }
                None
            };
            let frag = &eh.frags[index];
            assert_eq!((frag.in_off, frag.len, frag.out_off), (at, 24, index as u64 * 24));
            let actual_owner = match frag.kind {
                FragKind::Cie { .. } => None,
                FragKind::Fde { cie, pc_enc } => {
                    assert_eq!(pc_enc, 0x1b);
                    Some(cie.index())
                }
            };
            assert_eq!(actual_owner, expected_owner);
            for value in [at as u64, actual_owner.map_or(u64::MAX, |i| i as u64)] {
                fingerprint = fingerprint.wrapping_mul(0x100000001b3).wrapping_add(value);
            }
            index += 1;
        }
        assert_eq!(eh.frags.len(), index);
        assert_eq!((eh.size, eh.fde_count), (index as u64 * 24 + 4, fdes));
        fingerprint
    }
}

fn elf(frame: &[u8]) -> Vec<u8> {
    let names = b"\0.eh_frame\0.shstrtab\0.symtab\0.strtab\0";
    let shstr = 384 + frame.len();
    let symtab = (shstr + names.len()).next_multiple_of(8);
    let mut bytes = vec![0; symtab + 25];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    for (at, value) in [(52, 64u16), (58, 64), (60, 5), (62, 2)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (i, name, kind, offset, size) in [
        (1, 1u32, 1u32, 384, frame.len()),
        (2, 11, 3, shstr, names.len()),
        (3, 21, 2, symtab, 24),
        (4, 29, 3, symtab + 24, 1),
    ] {
        let header = &mut bytes[64 + i * 64..128 + i * 64];
        header[..4].copy_from_slice(&name.to_le_bytes());
        header[4..8].copy_from_slice(&kind.to_le_bytes());
        header[24..32].copy_from_slice(&(offset as u64).to_le_bytes());
        header[32..40].copy_from_slice(&(size as u64).to_le_bytes());
        header[48..56].copy_from_slice(&8u64.to_le_bytes());
        if i == 1 {
            header[8..16].copy_from_slice(&2u64.to_le_bytes());
        }
        if i == 3 {
            header[40..44].copy_from_slice(&4u32.to_le_bytes());
            header[44..48].copy_from_slice(&1u32.to_le_bytes());
            header[56..64].copy_from_slice(&24u64.to_le_bytes());
        }
    }
    bytes[384..shstr].copy_from_slice(frame);
    bytes[shstr..shstr + names.len()].copy_from_slice(names);
    bytes
}
