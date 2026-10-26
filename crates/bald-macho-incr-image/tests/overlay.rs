#![cfg(target_os = "macos")]
use bald_macho_incr_image::overlay::{Overlay, PAGE};

#[test]
fn whole_pages_skip_identical_bytes_but_keep_new_pages_and_later_edits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    for pages in [2, 300] {
        let original = vec![13; PAGE as usize * pages];
        std::fs::write(&path, &original).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mut overlay = Overlay::new(&file, PAGE * (pages as u64 + 1));
        overlay.write(0, &original).unwrap();
        assert_eq!(overlay.changed().count(), 0);
        overlay.write(0, &vec![29; PAGE as usize]).unwrap();
        assert_eq!(overlay.changed().count(), 1);
        overlay.write(0, &original[..PAGE as usize]).unwrap();
        assert_eq!(overlay.changed().count(), 0);
        overlay
            .write(PAGE * pages as u64, &vec![0; PAGE as usize])
            .unwrap();
        assert_eq!(overlay.changed().count(), 1);
        // Partial-page preload and restoration must agree with the mapped or
        // copied predecessor; a restored overlay is not a changed page.
        overlay.preload(&[(PAGE + 7, 13)]).unwrap();
        overlay.write(PAGE + 7, &[31; 13]).unwrap();
        assert_eq!(overlay.changed().count(), 2);
        overlay.write(PAGE + 7, &[13; 13]).unwrap();
        assert_eq!(overlay.changed().count(), 1);
        assert!(overlay.write(overlay.limit(), &[1]).is_none());
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
}

#[test]
fn borrowed_relocated_pages_copy_on_repair_and_compare_with_the_predecessor() {
    let original = vec![13; 300 * PAGE as usize];
    let mut file = tempfile::tempfile().unwrap();
    use std::io::Write as _;
    file.write_all(&original).unwrap();
    let replacement = vec![29; original.len()];
    let mut overlay = Overlay::new(&file, original.len() as u64 + PAGE);
    overlay.write_borrowed(0, &replacement).unwrap();
    assert_eq!(
        overlay.page_bytes(5).unwrap().as_ptr(),
        replacement[5 * PAGE as usize..].as_ptr()
    );
    overlay.write(PAGE + 7, &[31; 13]).unwrap();
    assert_ne!(
        overlay.page_bytes(1).unwrap().as_ptr(),
        replacement[PAGE as usize..].as_ptr()
    );
    assert_eq!(&overlay.page_bytes(1).unwrap()[7..20], &[31; 13]);
    overlay
        .write(5 * PAGE, &original[5 * PAGE as usize..6 * PAGE as usize])
        .unwrap();
    assert!(!overlay.changed().any(|(index, _)| index == 5));
    assert_eq!(overlay.changed().count(), 299);
    assert_eq!(replacement, vec![29; original.len()]);
    assert_eq!(overlay.read_original(0, original.len()).unwrap(), original);
}
