use super::{FileOffset, Lma};

#[test]
fn coordinates_move_by_lengths_and_differ_by_lengths() {
    let start = Lma::new(0x8000);
    let end = start + 0x40;
    assert_eq!(end - start, 0x40);
    assert_eq!(end.checked_since(start), Some(0x40));
    assert_eq!(start.checked_since(end), None);
    assert_eq!(Lma::new(u64::MAX).checked_add(1), None);
    assert_eq!(
        FileOffset::new(u64::MAX).wrapping_add(1),
        FileOffset::new(0)
    );
    assert_eq!(format!("{:#x}", FileOffset::new(0x1f)), "0x1f");
}
