//! A debug-map rename rewrites its string in place, so it must keep its
//! length, as `bald-macho-patch` requires.

use bald_macho_incr_image::overlay::Overlay;
use bald_macho_incr_linkedit::linkedit::write_string;

#[test]
fn renames_keep_the_path_length() {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("incr-linkedit-strings");
    std::fs::write(&path, b"\0/a/old.o\0/b/x.o\0").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let mut overlay = Overlay::new(&file, 17);
    assert_eq!(write_string(&mut overlay, 1, b"/a/new.o"), Ok(()));
    assert_eq!(overlay.read(0, 17).unwrap(), b"\0/a/new.o\0/b/x.o\0");
    for longer_or_shorter in [&b"/a/newer.o"[..], b"/a/n.o"] {
        assert_eq!(
            write_string(&mut overlay, 1, longer_or_shorter),
            Err("a rename changes a debug map path's length".to_owned())
        );
    }
    assert_eq!(overlay.read(0, 17).unwrap(), b"\0/a/new.o\0/b/x.o\0");
}
