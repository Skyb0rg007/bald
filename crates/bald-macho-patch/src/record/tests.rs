use super::record_after_link;
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, note_input_with_size, open_for_output};
use bald_input_load::InputContext;
use bald_input_note::Bytes;
use bald_input_storage::LinkStorage;
use bald_macho_core::MachoPlacements;
use bald_macho_patch_snapshot::fingerprint::structure;
use bald_macho_patch_snapshot::record::PatchSource;
use bald_macho_patch_snapshot::{MemberKind, Snapshot, path_beside};
use bald_macho_types::{CPU_TYPE_ARM64, LC_UUID, MH_EXECUTE, MH_MAGIC_64, MH_OBJECT};
use std::os::unix::fs::FileExt as _;

#[test]
fn stable_snapshots_keep_linked_bytes_when_the_original_path_is_rewritten() {
    for stable in [false, true] {
        let original: Vec<u8> = [MH_MAGIC_64, CPU_TYPE_ARM64 as u32, 0, MH_OBJECT, 0, 0, 0, 0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("input.o");
        let output = dir.path().join("out");
        let cache = dir.path().join("cache");
        std::fs::write(&input, &original).unwrap();
        let mut image: Vec<u8> = [
            MH_MAGIC_64,
            CPU_TYPE_ARM64 as u32,
            0,
            MH_EXECUTE,
            1,
            24,
            0,
            0,
            LC_UUID,
            24,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        let uuid = [7; 16];
        image.extend_from_slice(&uuid);
        std::fs::write(&output, image).unwrap();
        let metadata = std::fs::metadata(&input).unwrap();
        let storage = LinkStorage::new();
        let mode = CacheMode::Path(cache.clone());
        let session = open_for_output(&storage, &mode, &output, 1, 2, 0, false);
        let handles = CacheHandles::new(session.as_ref());
        let context = InputContext::new(&storage, handles.recorder(), false, false, None);
        note_input_with_size(
            handles.recorder(),
            input.to_str().unwrap(),
            Bytes::new(&original, stable),
            original.len() as u64,
            bald_input_name::note_time(&metadata),
            false,
            None,
        );
        let parsed =
            bald_macho_input::parse_bytes(input.to_str().unwrap().into(), &original).unwrap();
        let expected = structure(&parsed);
        let source = PatchSource {
            objects: vec![parsed],
            placements: MachoPlacements::new([]),
            folds: Default::default(),
            section_offsets: Vec::new(),
            incremental: None,
        };
        record_after_link(
            &context,
            vec![input.clone()],
            vec![Some(0)],
            source,
            output,
            Some(uuid),
        );
        let mut replacement = original.clone();
        replacement[24..28].copy_from_slice(&1u32.to_le_bytes());
        let file = std::fs::File::options().write(true).open(&input).unwrap();
        file.write_all_at(&replacement, 0).unwrap();
        file.set_modified(metadata.modified().unwrap() + std::time::Duration::from_secs(1))
            .unwrap();
        context.run_before_cache();
        let path = path_beside(&cache);
        assert_eq!(path.exists(), stable);
        if stable {
            let snapshot = Snapshot::decode(&std::fs::read(path).unwrap()).unwrap();
            let MemberKind::Linked(object) = &snapshot.files[0].members[0].kind else {
                panic!("missing linked object")
            };
            assert_eq!(object.structure, expected);
            assert_ne!(
                object.structure,
                structure(&bald_macho_input::parse_bytes("new".into(), &replacement).unwrap())
            );
        }
    }
}
