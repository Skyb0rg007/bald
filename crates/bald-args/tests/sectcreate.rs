use std::ops::ControlFlow;

#[test]
fn sectcreate_hashes_and_retains_one_snapshot() {
    let dir = std::env::temp_dir().join(format!("bald-sectcreate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("payload");
    for flag in ["-sectcreate", "-segcreate"] {
        std::fs::write(&path, b"first").unwrap();
        let argv = [flag, "__DATA", "__payload", path.to_str().unwrap(), "a.o"];
        let ControlFlow::Continue(first) = bald_args::parse(argv.into_iter()).unwrap() else {
            panic!("expected link arguments");
        };
        std::fs::write(&path, b"other").unwrap();
        let ControlFlow::Continue(other) = bald_args::parse(argv.into_iter()).unwrap() else {
            panic!("expected link arguments");
        };
        assert_eq!(first.macho.sectcreate[0].2, b"first");
        assert_eq!(other.macho.sectcreate[0].2, b"other");
        assert_ne!(first.elf.dynamic.aux_hash, other.elf.dynamic.aux_hash);
        assert!(first.common.aux_files.contains(&path));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(first.macho.sectcreate[0].2, b"first");
        let error = bald_args::parse(argv.into_iter())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(flag), "{error}");
    }
    std::fs::remove_dir(&dir).unwrap();
}
