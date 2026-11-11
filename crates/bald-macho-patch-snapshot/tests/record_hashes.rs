use bald_macho_core::{MachoPlacements, Placement};
use bald_macho_ids::{AtomId, OutputSectionId};
use bald_macho_patch_snapshot::MemberKind;
use bald_macho_patch_snapshot::record::{IncrementalSource, InputFile, PatchSource, record};
use bald_macho_types::{CPU_TYPE_ARM64, LC_SEGMENT_64, MH_MAGIC_64, MH_OBJECT};

#[test]
fn snapshots_hash_derived_and_folded_bytes_and_retain_incremental_member_digests() {
    let size = 1 << 20;
    let mut bytes = vec![7; 264 + size + 4];
    bytes[..264].fill(0);
    for (at, word) in [
        (0, MH_MAGIC_64),
        (4, u32::try_from(CPU_TYPE_ARM64).unwrap()),
        (12, MH_OBJECT),
        (16, 1),
        (20, 232),
        (32, LC_SEGMENT_64),
        (36, 232),
        (96, 2),
        (152, 264),
        (232, (264 + size) as u32),
    ] {
        bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes[104..110].copy_from_slice(b"__data");
    bytes[120..126].copy_from_slice(b"__DATA");
    bytes[144..152].copy_from_slice(&(size as u64).to_le_bytes());
    bytes[184..196].copy_from_slice(b"__debug_info");
    bytes[200..207].copy_from_slice(b"__DWARF");
    bytes[224..232].copy_from_slice(&4u64.to_le_bytes());
    for archive in [false, true] {
        for incremental in [false, true] {
            for folded in [false, true] {
                let name = if archive { "lib.a(part.o)" } else { "part.o" };
                let object = bald_macho_input::parse_bytes(name.into(), &bytes).unwrap();
                let id = AtomId::from_indices_unchecked(0, 0);
                let mut placements = MachoPlacements::new([2]);
                placements.set(id, Some(Placement { out_sec: OutputSectionId::from_u32(0), offset: 0 }));
                let mut source = PatchSource {
                    objects: vec![object],
                    placements,
                    folds: Default::default(),
                    section_offsets: vec![16384],
                    unsigned_hashes: Vec::new(),
                    incremental: incremental.then(|| IncrementalSource {
                        lto_facts: Default::default(),
                        weak_dylib_imports: Default::default(),
                        dead_strip: false,
                        optional_dylibs: Vec::new(),
                        has_weak_exports: false,
                        has_weak_dylib_exports: false,
                        names: Default::default(),
                        object_names: Default::default(),
                        globals: Default::default(),
                        sections: Vec::new(),
                        imports: Default::default(),
                        import_ordinal: Default::default(),
                        weak_imports: Default::default(),
                    }),
                };
                if folded {
                    source.folds.insert(id, id);
                }
                let files = [InputFile {
                    path: if archive { "lib.a" } else { "part.o" }.into(),
                    data: &bytes,
                    members: archive.then(|| vec![(name, bytes.as_slice())]),
                }];
                let snapshot = record([1; 16], [2; 16], vec![Some(0)], &files, &mut source);
                let member = &snapshot.files[0].members[0];
                assert_eq!(member.content != 0, archive && (incremental || folded));
                let MemberKind::Linked(object) = &member.kind else {
                    panic!("linked object");
                };
                assert!(object.structure.is_some());
                assert_eq!(object.sections[0].content != 0, folded);
                assert_ne!(object.sections[1].content, 0, "discarded debug bytes need a digest");
                let decoded = bald_macho_patch_snapshot::Snapshot::decode(&snapshot.encode()).unwrap();
                assert_eq!(decoded.files[0].members[0].content, member.content);
            }
        }
    }
}
