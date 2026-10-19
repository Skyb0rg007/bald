#![cfg(target_os = "macos")]
use bald_macho_incr_image::overlay::{Overlay, PAGE};

#[test]
fn whole_pages_skip_identical_bytes_but_keep_new_pages_and_later_edits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let original = vec![13; PAGE as usize * 2];
    std::fs::write(&path, &original).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let mut overlay = Overlay::new(&file, PAGE * 3);
    overlay.write(0, &original).unwrap();
    assert_eq!(overlay.changed().count(), 0);
    overlay.write(0, &vec![29; PAGE as usize]).unwrap();
    assert_eq!(overlay.changed().count(), 1);
    overlay.write(0, &original[..PAGE as usize]).unwrap();
    assert_eq!(overlay.changed().count(), 0);
    overlay.write(PAGE * 2, &vec![0; PAGE as usize]).unwrap();
    assert_eq!(overlay.changed().count(), 1);
    assert_eq!(std::fs::read(&path).unwrap(), original);
}
