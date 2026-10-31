use bald_folded_sections::FoldedSections;
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileId, InputSectionId, SectionFold, SectionRelocationId};
use bald_layout_dyn_inputs::eligibility::retain_local_targets;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::{DROPPED, Placement};

fn u16_at(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}
fn u32_at(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn u64_at(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

const SHOFF: usize = 64;
const DATA: usize = SHOFF + 8 * 64;
const RELAS: usize = DATA + 64;
const SYMBOLS: usize = RELAS + 8 * 24;
const XINDEX: usize = SYMBOLS + 9 * 24;
const STRINGS: usize = XINDEX + 9 * 4;

/// One source section references live/dead locals, ABS/STN_UNDEF, an XINDEX
/// local, and globals. The dead target has SHF_EXCLUDE: eligibility must depend
/// on its actual placement, rather than the reason its section was dropped.
fn object() -> Vec<u8> {
    let names = b"\0.live\0.dead\0.data\0.rela.data\0.symtab\0.strtab\0.symtab_shndx\0g0\0g1\0g2\0";
    let mut bytes = vec![0; STRINGS + names.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    u16_at(&mut bytes, 16, 1);
    u16_at(&mut bytes, 18, 62);
    u32_at(&mut bytes, 20, 1);
    u64_at(&mut bytes, 40, SHOFF as u64);
    u16_at(&mut bytes, 52, 64);
    u16_at(&mut bytes, 58, 64);
    u16_at(&mut bytes, 60, 8);
    u16_at(&mut bytes, 62, 6);
    let mut header = |index: usize,
                      name: u32,
                      kind: u32,
                      flags: u64,
                      offset: u64,
                      size: u64,
                      link: u32,
                      info: u32,
                      entry: u64| {
        let at = SHOFF + index * 64;
        u32_at(&mut bytes, at, name);
        u32_at(&mut bytes, at + 4, kind);
        u64_at(&mut bytes, at + 8, flags);
        u64_at(&mut bytes, at + 24, offset);
        u64_at(&mut bytes, at + 32, size);
        u32_at(&mut bytes, at + 40, link);
        u32_at(&mut bytes, at + 44, info);
        u64_at(&mut bytes, at + 48, 8);
        u64_at(&mut bytes, at + 56, entry);
    };
    header(1, 1, 1, 6, DATA as u64, 1, 0, 0, 0);
    header(2, 7, 1, 6 | 0x8000_0000, DATA as u64, 1, 0, 0, 0);
    header(3, 13, 1, 3, DATA as u64, 64, 0, 0, 0);
    header(4, 19, 4, 0, RELAS as u64, 8 * 24, 5, 3, 24);
    header(5, 30, 2, 0, SYMBOLS as u64, 9 * 24, 6, 6, 24);
    header(6, 38, 3, 0, STRINGS as u64, names.len() as u64, 0, 0, 0);
    header(7, 46, 18, 0, XINDEX as u64, 9 * 4, 5, 0, 4);
    for (symbol, section) in [
        (1, 1),
        (2, 2),
        (3, 0xfff1),
        (5, 0xffff),
        (6, 2),
        (8, 0xfff1),
    ] {
        u16_at(&mut bytes, SYMBOLS + symbol * 24 + 6, section);
    }
    for (symbol, name) in [(6, 60), (7, 63), (8, 66)] {
        u32_at(&mut bytes, SYMBOLS + symbol * 24, name);
        bytes[SYMBOLS + symbol * 24 + 4] = 0x10;
    }
    u32_at(&mut bytes, XINDEX + 5 * 4, 2);
    for (index, symbol) in [1u64, 2, 3, 0, 5, 6, 7, 8].into_iter().enumerate() {
        u64_at(&mut bytes, RELAS + index * 24, index as u64 * 8);
        u64_at(&mut bytes, RELAS + index * 24 + 8, (symbol << 32) | 1);
        u64_at(&mut bytes, RELAS + index * 24 + 16, 7);
    }
    bytes[STRINGS..].copy_from_slice(names);
    bytes
}

#[test]
fn only_discarded_real_local_targets_leave_the_dynamic_site_list() {
    let storage = LinkStorage::new();
    let bytes = object();
    let object = parse_object(&storage, "sites.o", &bytes).unwrap();
    let mut placements = vec![
        Placement {
            out_sec: DROPPED,
            offset: 0
        };
        object.sections.len()
    ];
    placements[1].out_sec = OutputSectionId::from_u32(0).into();
    placements[3].out_sec = OutputSectionId::from_u32(1).into();
    let original: Vec<_> = (0..8)
        .map(|index| SectionRelocationId::from_usize_unchecked(3, index))
        .collect();
    let file = FileId::from_u32(0);
    let folded = FoldedSections::default();
    let mut sites = original.clone();
    retain_local_targets(object, &placements, file, &folded, &mut sites).unwrap();
    assert_eq!(sites, [0, 2, 3, 5, 6, 7].map(|index| original[index]));
    // Folded locals still use the representative after final placement aliasing.
    let aliases = FoldedSections::new(
        &[SectionFold::new(
            InputSectionId::from_u32(0, 2),
            InputSectionId::from_u32(0, 1),
        )],
        [object.sections.len()],
    );
    let mut sites = original.clone();
    retain_local_targets(object, &placements, file, &aliases, &mut sites).unwrap();
    assert_eq!(sites, original);
    // A retained definition, even in an SHF_EXCLUDE input, remains eligible.
    placements[2].out_sec = OutputSectionId::from_u32(2).into();
    let mut sites = original.clone();
    retain_local_targets(object, &placements, file, &folded, &mut sites).unwrap();
    assert_eq!(sites, original);
    retain_local_targets(object, &[], file, &folded, &mut Vec::new()).unwrap();
}

#[test]
fn globals_remain_eligible_even_when_their_defining_section_is_dropped() {
    let storage = LinkStorage::new();
    let mut bytes = object();
    u32_at(&mut bytes, SHOFF + 5 * 64 + 44, 1);
    for symbol in 1..9 {
        bytes[SYMBOLS + symbol * 24 + 4] = 0x10;
    }
    let object = parse_object(&storage, "globals.o", &bytes).unwrap();
    let placements = vec![
        Placement {
            out_sec: DROPPED,
            offset: 0
        };
        object.sections.len()
    ];
    let original: Vec<_> = (0..8)
        .map(|index| SectionRelocationId::from_usize_unchecked(3, index))
        .collect();
    let mut sites = original.clone();
    retain_local_targets(
        object,
        &placements,
        FileId::from_u32(0),
        &FoldedSections::default(),
        &mut sites,
    )
    .unwrap();
    assert_eq!(sites, original);
}

#[test]
fn retained_and_folded_locals_keep_long_site_lists_in_their_original_order() {
    let storage = LinkStorage::new();
    let bytes = object();
    let object = parse_object(&storage, "many.o", &bytes).unwrap();
    let original: Vec<_> = (0..64)
        .map(|index| SectionRelocationId::from_usize_unchecked(3, index % 8))
        .collect();
    let mut placements = vec![
        Placement {
            out_sec: OutputSectionId::from_u32(0).into(),
            offset: 0
        };
        object.sections.len()
    ];
    let mut sites = original.clone();
    retain_local_targets(
        object,
        &placements,
        FileId::from_u32(0),
        &FoldedSections::default(),
        &mut sites,
    )
    .unwrap();
    assert_eq!(sites, original);
    placements[2].out_sec = DROPPED;
    let aliases = FoldedSections::new(
        &[SectionFold::new(
            InputSectionId::from_u32(0, 2),
            InputSectionId::from_u32(0, 1),
        )],
        [object.sections.len()],
    );
    retain_local_targets(
        object,
        &placements,
        FileId::from_u32(0),
        &aliases,
        &mut sites,
    )
    .unwrap();
    assert_eq!(sites, original);
    retain_local_targets(
        object,
        &placements,
        FileId::from_u32(0),
        &FoldedSections::default(),
        &mut sites,
    )
    .unwrap();
    assert_eq!(
        sites,
        original
            .into_iter()
            .filter(|site| ![1, 4].contains(&site.relocation().index()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn unused_out_of_range_extended_local_targets_do_not_create_new_failures() {
    let storage = LinkStorage::new();
    let bytes = object();
    let mut object = parse_object(&storage, "unused.o", &bytes).unwrap().clone();
    // The parser rejects this metadata; direct callers still need not inspect
    // an unreferenced local while retaining an entirely global site list.
    let mut extended = object.shndx_ext.to_vec();
    extended[5] = u32::MAX - 1;
    let placements = vec![
        Placement {
            out_sec: OutputSectionId::from_u32(0).into(),
            offset: 0
        };
        object.sections.len()
    ];
    let original: Vec<_> = (0..64)
        .map(|index| SectionRelocationId::from_usize_unchecked(3, 5 + index % 3))
        .collect();
    for table in [extended.as_slice(), &[]] {
        object.shndx_ext = table;
        let mut sites = original.clone();
        retain_local_targets(
            &object,
            &placements,
            FileId::from_u32(0),
            &FoldedSections::default(),
            &mut sites,
        )
        .unwrap();
        assert_eq!(sites, original);
    }
}

#[test]
fn deferred_table_errors_still_use_the_existing_path() {
    let storage = LinkStorage::new();
    let mut bytes = object();
    u64_at(&mut bytes, SHOFF + 3 * 64 + 8, 0);
    u32_at(&mut bytes, SHOFF + 4 * 64 + 4, 0x40000014);
    u64_at(&mut bytes, SHOFF + 4 * 64 + 32, 2);
    bytes[RELAS] = 8;
    bytes[RELAS + 1] = 128;
    let object = parse_object(&storage, "deferred.o", &bytes).unwrap();
    assert!(!object.lazy_relas.is_empty());
    let placements = vec![
        Placement {
            out_sec: OutputSectionId::from_u32(0).into(),
            offset: 0
        };
        object.sections.len()
    ];
    let mut sites = vec![SectionRelocationId::from_usize_unchecked(3, 0); 64];
    assert!(
        retain_local_targets(
            object,
            &placements,
            FileId::from_u32(0),
            &FoldedSections::default(),
            &mut sites
        )
        .is_err()
    );
}
