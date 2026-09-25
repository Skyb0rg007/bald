#[path = "../src/outputs.rs"]
mod outputs;
use bald_lto_request::{
    EMIT_IMPORTS, EMIT_INDEXES,
    decode::{DecodedModule, Request, Symbols},
};
use std::{collections::BTreeSet, fs};
fn request(flags: u32) -> Request<'static> {
    Request {
        settings: [flags, 2, 2, 0, 1],
        strings: [&[]; 8],
        lists: std::array::from_fn(|_| vec![]),
        modules: vec![],
    }
}
#[test]
fn preserves_emitted_indexes_and_fills_only_missing_companions() {
    let dir = tempfile::tempdir().unwrap();
    let thin = dir.path().join("thin.o").to_str().unwrap().to_owned();
    let full = dir.path().join("full.o").to_str().unwrap().to_owned();
    for (suffix, content) in [
        (".thinlto.bc", b"real index".as_slice()),
        (".imports", b"real imports"),
    ] {
        fs::write(format!("{thin}{suffix}"), content).unwrap();
        fs::write(format!("{full}{suffix}"), b"stale").unwrap();
    }
    let mut q = request(EMIT_INDEXES | EMIT_IMPORTS);
    q.modules = [&thin, &full]
        .map(|s| DecodedModule {
            identifier: s.as_bytes(),
            symbols: Symbols::Ordered(&[]),
        })
        .into();
    outputs::finish(&q, &BTreeSet::from([thin.as_bytes().to_vec()]), || {
        panic!("no skipped modules")
    })
    .unwrap();
    assert_eq!(
        fs::read(format!("{thin}.thinlto.bc")).unwrap(),
        b"real index"
    );
    assert_eq!(
        fs::read(format!("{thin}.imports")).unwrap(),
        b"real imports"
    );
    assert!(fs::read(format!("{full}.thinlto.bc")).unwrap().is_empty());
    assert!(fs::read(format!("{full}.imports")).unwrap().is_empty());
}
#[test]
fn skipped_inputs_get_mapped_directories_and_a_shared_serialized_marker() {
    let dir = tempfile::tempdir().unwrap();
    let prefix = dir.path().join("nested").to_str().unwrap().to_owned();
    let mut q = request(EMIT_INDEXES | EMIT_IMPORTS);
    q.lists[0] = vec![b"old/a.o", b"old/b.o"];
    q.strings[4] = b"old";
    q.strings[5] = prefix.as_bytes();
    q.strings[7] = b".o;.native";
    let mut calls = 0;
    outputs::finish(&q, &BTreeSet::new(), || {
        calls += 1;
        Ok(b"serialized skip marker".to_vec())
    })
    .unwrap();
    assert_eq!(calls, 1);
    for name in ["a", "b"] {
        assert_eq!(
            fs::read(dir.path().join(format!("nested/{name}.native.thinlto.bc"))).unwrap(),
            b"serialized skip marker"
        );
        assert!(
            fs::read(dir.path().join(format!("nested/{name}.native.imports")))
                .unwrap()
                .is_empty()
        );
    }
}
#[test]
fn disabled_indexes_do_nothing_and_imports_are_optional() {
    let dir = tempfile::tempdir().unwrap();
    let name = dir.path().join("full.o").to_str().unwrap().to_owned();
    let mut q = request(EMIT_IMPORTS);
    q.modules.push(DecodedModule {
        identifier: name.as_bytes(),
        symbols: Symbols::Ordered(&[]),
    });
    outputs::finish(&q, &BTreeSet::new(), || panic!("indexes disabled")).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    q.settings[0] = EMIT_INDEXES;
    outputs::finish(&q, &BTreeSet::new(), || panic!("no skipped modules")).unwrap();
    assert!(fs::read(format!("{name}.thinlto.bc")).unwrap().is_empty());
    assert!(!std::path::Path::new(&format!("{name}.imports")).exists());
}
#[test]
fn filesystem_errors_are_returned() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("blocked"), b"file").unwrap();
    let name = dir
        .path()
        .join("blocked/skipped.o")
        .to_str()
        .unwrap()
        .to_owned();
    let mut q = request(EMIT_INDEXES);
    q.lists[0].push(name.as_bytes());
    assert!(
        outputs::finish(&q, &BTreeSet::new(), || Ok(vec![]))
            .unwrap_err()
            .to_string()
            .contains("creating")
    );
}

// APFS stores only UTF-8 names, so macOS cannot create the module's file.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn preserves_non_utf8_module_paths() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    let mut name = dir.path().as_os_str().as_bytes().to_vec();
    name.extend_from_slice(b"/module-\xff.o");
    let mut q = request(EMIT_INDEXES);
    q.modules.push(DecodedModule {
        identifier: &name,
        symbols: Symbols::Ordered(&[]),
    });
    outputs::finish(&q, &BTreeSet::new(), || panic!("no skipped modules")).unwrap();
    name.extend_from_slice(b".thinlto.bc");
    assert!(
        fs::read(std::ffi::OsStr::from_bytes(&name))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn linked_list_opening_truncates_and_reports_invalid_paths() {
    assert!(outputs::linked_file(b"").unwrap().is_none());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("linked.txt");
    fs::write(&path, b"stale").unwrap();
    drop(outputs::linked_file(path.to_str().unwrap().as_bytes()).unwrap());
    assert_eq!(fs::read(&path).unwrap(), b"");
    assert!(outputs::linked_file(dir.path().to_str().unwrap().as_bytes()).is_err());
}
