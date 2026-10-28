use bald_gcc_lto_discovery::{default_lto_wrapper, default_plugin};
use std::path::Path;

#[test]
fn temporary_resources_are_unique_and_clean_up_on_drop() {
    let root = tempfile::tempdir().unwrap();
    let first_path;
    {
        let file = tempfile::Builder::new()
            .prefix("control-")
            .tempfile_in(root.path())
            .unwrap();
        first_path = file.path().to_owned();
        assert!(first_path.is_file());
    }
    assert!(!first_path.exists());

    let directory_path;
    {
        let directory = tempfile::Builder::new()
            .prefix("objects-")
            .tempdir_in(root.path())
            .unwrap();
        directory_path = directory.path().to_owned();
        std::fs::write(directory.path().join("member.o"), b"object").unwrap();
    }
    assert!(!directory_path.exists());
}

#[test]
fn compiler_reported_default_plugin_exists() {
    if let Some(plugin) = default_plugin() {
        assert!(Path::new(&plugin).is_file());
        assert!(default_lto_wrapper().is_some());
    }
}
