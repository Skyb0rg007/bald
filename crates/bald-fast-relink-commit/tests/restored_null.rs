use bald_env::CacheMode;
use bald_fast_relink_commit::commit_null;
use bald_fast_relink_plan::CacheUpdatePlan;
use bald_input_cache_format::{CacheHeader, CacheOutputIdentity, load};
use bald_input_cache_io::stat_path;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;

#[test]
fn restored_null_commits_the_new_file_identity() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("output");
    let cache = dir.path().join("cache");
    std::fs::write(&output, b"linked bytes").unwrap();
    let (md, original) = stat_path(&output).unwrap();
    let storage = LinkStorage::new();
    let mut bytes = vec![0; CacheHeader::data_offset(0).unwrap()];
    CacheHeader {
        code_root: [0; 16],
        generation: [0x19; 16],
        entry_count: 0,
        args_hash: 1,
        rename_args_hash: 1,
        output: CacheOutputIdentity::of(&md, original),
        notes_offset: 0,
        notes_len: 0,
        build_id_offset: 0,
        build_id_len: 0,
        build_id_kind: 0,
        incremental: false,
        recent_relink: false,
        size_relocations: false,
    }
    .encode_into(storage.name_hash().keys(), &mut bytes);
    std::fs::write(&cache, bytes).unwrap();
    let session = open_for_output(
        &storage,
        &CacheMode::Path(cache.clone()),
        &output,
        1,
        1,
        0,
        false,
    )
    .unwrap();
    let handles = CacheHandles::new(Some(&session));
    assert!(handles.commit().read().loaded().is_some());
    // A clonefile restoration has the old bytes and mtime but a new inode.
    // Keep the original alive so this also works on inode-reusing filesystems.
    std::fs::rename(&output, dir.path().join("original")).unwrap();
    std::fs::write(&output, b"linked bytes").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&output)
        .unwrap()
        .set_modified(md.modified().unwrap())
        .unwrap();
    let restored = stat_path(&output).unwrap().1;
    assert_ne!(restored.inode, original.inode);
    commit_null(
        handles.commit(),
        &CacheUpdatePlan {
            output_restored: true,
            ..Default::default()
        },
    )
    .unwrap();
    let next_storage = LinkStorage::new();
    let loaded = load(&next_storage, &cache).unwrap();
    let (md, current) = stat_path(&output).unwrap();
    assert_eq!(loaded.output().identity(), current);
    assert_eq!(loaded.out_ctime_ns, bald_input_name::change_time_ns(&md));
}
