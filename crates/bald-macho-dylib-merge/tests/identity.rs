use bald_macho_dylib::MachoDylib;
use bald_macho_dylib_merge::merge;

fn library(names: &[&str], own: usize, weak: &[&str], tls: &[&str]) -> MachoDylib {
    let bytes = |names: &[&str]| names.iter().map(|name| name.as_bytes().to_vec()).collect();
    MachoDylib {
        install_name: "/same".into(),
        exports: bytes(names),
        own_exports: own,
        weak_exports: bytes(weak),
        thread_local_exports: bytes(tls),
        ..Default::default()
    }
}

#[test]
fn coalescing_preserves_own_priority_and_strong_target_metadata() {
    let mut first = library(&["own", "weak", "promoted", "tail"], 2, &["weak"], &["weak"]);
    merge(&mut first, library(&["weak", "promoted", "new", "tail2"], 3, &[], &["new"]));
    assert_eq!(first.exports, ["own", "weak", "promoted", "new", "tail", "tail2"].map(|s| s.as_bytes().to_vec()));
    assert_eq!(first.own_exports, 4);
    assert!(first.weak_exports.is_empty());
    assert_eq!(first.thread_local_exports, [b"new".to_vec()]);
    merge(&mut first, library(&["own", "newweak"], 2, &["own", "newweak"], &["own"]));
    assert_eq!(first.weak_exports, [b"newweak".to_vec()]);
    assert_eq!(first.thread_local_exports, [b"new".to_vec()]);
    assert_eq!(first.own_exports, 5);
}

/// A library merged with an identical copy keeps its lists, with or
/// without the shortcut that skips building the sets.
#[test]
fn merging_a_copy_changes_nothing_but_warnings() {
    for (names, own, tls) in
        [(&["a", "b", "b", "c"][..], 2, &["c"][..]), (&["a", "b"][..], 9, &[][..]), (&[][..], 0, &[][..])]
    {
        let mut first = library(names, own, &[], tls);
        let mut copy = library(names, own, &[], &[]);
        copy.warnings.push("warned".into());
        copy.app_extension_unsafe = true;
        merge(&mut first, copy);
        assert_eq!(first.exports, library(names, own, &[], tls).exports);
        assert_eq!(first.own_exports, own.min(names.len()));
        assert_eq!(first.thread_local_exports, library(names, own, &[], tls).thread_local_exports);
        assert_eq!(first.warnings, ["warned"]);
        assert!(first.app_extension_unsafe);
    }
}
