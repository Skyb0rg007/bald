use bald_link_lto_plugin::saved::native_objects;
use bald_lto_abi::LDPO_EXEC;
use bald_lto_index::Plan;

#[test]
fn partition_names_include_only_objects_from_this_link() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("image");
    let first = dir.path().join("image.lto.o");
    let second = dir.path().join("image.lto.o1");
    let stale = dir.path().join("image.lto.o2");
    std::fs::write(&first, b"first").unwrap();
    std::fs::write(&second, b"second").unwrap();
    std::fs::write(&stale, b"stale").unwrap();
    let arguments = vec!["lto-partitions=3".to_owned()];
    let plan = Plan::take("", &mut arguments.clone(), &output, LDPO_EXEC, &[]).unwrap();
    native_objects(&plan, &output, &arguments, &[first.clone(), second.clone()]).unwrap();
    assert_eq!(std::fs::read(dir.path().join("image.lto.1.o")).unwrap(), b"second");
    assert!(!dir.path().join("image.lto.2.o").exists());
    assert_eq!(std::fs::read(first).unwrap(), b"first");
    assert_eq!(std::fs::read(second).unwrap(), b"second");
}

#[test]
fn saved_partitions_preserve_prior_artifacts_when_a_destination_is_invalid() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("image");
    let sources: Vec<_> = ["image.lto.o1", "image.lto.o2"].iter().map(|name| dir.path().join(name)).collect();
    for source in &sources {
        std::fs::write(source, b"new").unwrap();
    }
    let retained = dir.path().join("image.lto.1.o");
    std::fs::write(&retained, b"old").unwrap();
    std::fs::create_dir(dir.path().join("image.lto.2.o")).unwrap();
    let arguments = vec!["lto-partitions=3".to_owned()];
    let plan = Plan::take("", &mut arguments.clone(), &output, LDPO_EXEC, &[]).unwrap();
    assert!(native_objects(&plan, &output, &arguments, &sources).is_err());
    assert_eq!(std::fs::read(retained).unwrap(), b"old");
    for source in sources {
        assert!(source.is_file());
        assert_eq!(std::fs::read(source).unwrap(), b"new");
    }
}
