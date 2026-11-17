#![cfg(unix)]
use bald_special_output::OutputFile;
use std::ffi::OsStr;
use std::path::Path;

#[test]
fn fast_name_filter_preserves_path_component_rules_and_output_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("out");
    std::fs::write(&target, b"output").unwrap();
    let alias = dir.path().join("alias.o");
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    std::fs::create_dir(dir.path().join("child")).unwrap();
    // Canonical paths resolve TMPDIR's directory aliases as well as this
    // output symlink; lexical names need not equal the filesystem identity.
    let canonical_target = target.canonicalize().unwrap();
    std::fs::hard_link(&target, dir.path().join("child/out")).unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join("child/alias.o")).unwrap();
    let output = OutputFile::existing(&alias).unwrap();
    for tail in [
        "out",
        "alias.o",
        "./out",
        "child/../out",
        "child/out",
        "child/alias.o",
        "notout",
        "C:out",
        "out/",
        "out/.",
        "out/..",
        "other.o",
        "",
    ] {
        let input = dir.path().join(tail);
        let expected = input.file_name().is_some_and(|name| [OsStr::new("out"), OsStr::new("alias.o")].contains(&name))
            && std::fs::canonicalize(&input).is_ok_and(|path| path == canonical_target);
        assert_eq!(output.is_named_like(&input), expected, "{input:?}");
    }
    assert!(!output.is_named_like(Path::new("")));
}
