use bald_llvm_lto_types::Profiles;
use bald_lto_profile::namespace;

#[test]
fn profile_contents_and_generation_mode_change_the_codegen_cache() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("same.profdata");
    std::fs::write(&path, b"one profile").unwrap();
    let profile = Profiles {
        sample: Some(path.clone()),
        ..Default::default()
    };
    let first = namespace(root.path(), &profile).unwrap();
    assert_eq!(first, namespace(root.path(), &profile).unwrap());
    std::fs::write(&path, b"two profile").unwrap();
    assert_ne!(first, namespace(root.path(), &profile).unwrap());
    let cs = Profiles {
        cs_profile: Some(path.clone()),
        ..Default::default()
    };
    assert_ne!(first, namespace(root.path(), &cs).unwrap());
    let generation = Profiles {
        generate_cs: true,
        cs_profile: Some(root.path().join("not-created.profraw")),
        ..Default::default()
    };
    assert!(namespace(root.path(), &generation).is_ok());
    assert_ne!(
        namespace(root.path(), &cs).unwrap(),
        namespace(root.path(), &generation).unwrap()
    );
}
