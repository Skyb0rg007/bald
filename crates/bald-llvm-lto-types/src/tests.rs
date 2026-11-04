use super::{replace_module_suffix, temporary_path};
use std::path::Path;

#[test]
fn archive_modules_preserve_identity_in_native_side_outputs() {
    for offset in [86, 2426] {
        let module = format!("dir/lib.a(util.o at {offset})");
        assert_eq!(
            temporary_path(Path::new("out"), Path::new(&module), 7, "s"),
            Path::new(&format!("dir/out.lto.lib.a(util.o at {offset}).s"))
        );
    }
    assert_eq!(temporary_path(Path::new("out"), Path::new("dir/util.o"), 7, "o"), Path::new("dir/out.lto.util.o"));
    assert_eq!(temporary_path(Path::new("out"), Path::new("ld-temp.o"), 7, "o"), Path::new("out.lto.7.o"));
}

#[test]
fn suffix_replacement_targets_archive_members_and_plain_objects() {
    for (input, expected) in [
        ("main.o", "main.native.o"),
        ("lib.a(util.o)104", "lib.a(util.native.o)104"),
        ("dir/(old).a(日本(at 9:x).o)2426", "dir/(old).a(日本(at 9:x).native.o)2426"),
        ("lib.a(util.o at 86)", "lib.a(util.native.o at 86)"),
        ("dir/(old).a(日本(at 9:x).o at 2426)", "dir/(old).a(日本(at 9:x).native.o at 2426)"),
    ] {
        assert_eq!(replace_module_suffix(input, ".o", ".native.o").as_deref(), Some(expected));
    }
    for input in ["main.obj", "lib.a(util.obj at 86)", "lib.a(util.o at x)", "plain.o at 86)"] {
        assert!(replace_module_suffix(input, ".o", ".native.o").is_none(), "{input}");
    }
    assert_eq!(
        replace_module_suffix("lib.a(util.o at 86)", "", ".native").as_deref(),
        Some("lib.a(util.o.native at 86)")
    );
}
