#![cfg(unix)]
use bald_input_archive::parse_archive;
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

#[test]
fn remapped_native_archive_parent_owns_thin_members_without_chaining() {
    let root = std::env::temp_dir().join(format!("bald-thin-remap-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let raw = root.join(std::ffi::OsString::from_vec(b"archive\xff".to_vec()));
    std::fs::create_dir_all(&raw).unwrap();
    let member = raw.join("member.o");
    let decoy = root.join("decoy.o");
    std::fs::write(&member, [1, 2, 3]).unwrap();
    std::fs::write(&decoy, [9, 9, 9]).unwrap();
    let mut bytes = b"!<thin>\n".to_vec();
    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        "member.o/", 0, 0, 0, "100644", 3
    );
    assert_eq!(header.len(), 60);
    bytes.extend_from_slice(header.as_bytes());
    for lld in [true, false] {
        let storage = LinkStorage::new();
        let replacement = raw.join("chosen.a");
        let decoy: PathBuf = decoy.clone();
        let remap = move |path: &Path, position: usize| {
            assert_eq!(position, 0);
            if path == Path::new("logical.a") {
                Some(replacement.clone())
            } else if path.file_name().is_some_and(|p| p == "member.o") {
                Some(decoy.clone())
            } else {
                None
            }
        };
        let context = InputContext::new(
            &storage,
            Default::default(),
            false,
            false,
            Some(Box::new(remap)),
        )
        .with_lld(lld);
        let data = storage.retain(bytes.clone());
        let members = parse_archive(&context, "logical.a", data, true).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].data, if lld { &[1, 2, 3] } else { &[9, 9, 9] });
    }
    std::fs::remove_dir_all(root).unwrap();
}
