//! A precompiled resource tree must be a tree: a directory two entries reach
//! would multiply the walk (and the resources) for each level that shares it.
use bald_coff::CoffObject;

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// One `.rsrc` section: a root whose types `types` all lead to one name
/// directory, its one language and an empty data entry.
fn object(types: u32) -> Vec<u8> {
    let root = 16 + types as usize * 8;
    let (names, languages) = (root, root + 24);
    let entry = languages + 24;
    let size = entry + 16;
    let mut tree = vec![0u8; size];
    tree[14..16].copy_from_slice(&(types as u16).to_le_bytes());
    for i in 0..types as usize {
        put32(&mut tree, 16 + i * 8, i as u32 + 1);
        put32(&mut tree, 20 + i * 8, 0x8000_0000 | names as u32);
    }
    for (at, id, offset) in [
        (names, 1, 0x8000_0000 | languages as u32),
        (languages, 0x409, entry as u32),
    ] {
        tree[at + 14] = 1;
        put32(&mut tree, at + 16, id);
        put32(&mut tree, at + 20, offset);
    }
    let raw = 60;
    let relocations = raw + size;
    let symbols = relocations + 10;
    let mut bytes = vec![0u8; symbols + 18 + 4];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2] = 1;
    put32(&mut bytes, 8, symbols as u32);
    put32(&mut bytes, 12, 1);
    bytes[20..25].copy_from_slice(b".rsrc");
    put32(&mut bytes, 36, size as u32);
    put32(&mut bytes, 40, raw as u32);
    put32(&mut bytes, 44, relocations as u32);
    bytes[52] = 1;
    put32(&mut bytes, 56, 0x4000_0040);
    bytes[raw..relocations].copy_from_slice(&tree);
    put32(&mut bytes, relocations, entry as u32);
    bytes[relocations + 8] = 3; // ADDR32NB
    bytes[symbols..symbols + 5].copy_from_slice(b".rsrc");
    bytes[symbols + 12] = 1;
    bytes[symbols + 16] = 3;
    put32(&mut bytes, symbols + 18, 4);
    bytes
}

fn merge(bytes: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
    let mut objects = [CoffObject::parse("r.obj", bytes).unwrap()];
    let opts = bald_args_pe::PeArgs {
        manifest_embed: true,
        ..Default::default()
    };
    bald_pe_resources::resources::build(
        &[],
        &mut objects,
        &opts,
        0x8664,
        (false, false),
        bald_input_cache_state::CacheRecorder::default(),
        &mut Vec::new(),
    )
}

#[test]
fn a_resource_tree_merges_but_a_shared_directory_is_rejected() {
    assert!(merge(&object(1)).unwrap().is_some());
    let error = merge(&object(2)).unwrap_err();
    assert!(format!("{error:#}").contains("shared"), "{error:#}");
}
