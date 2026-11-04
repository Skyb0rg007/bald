use bald_elf_types::{PF_R, PF_X};
use bald_layout_user_placement::empty_data::Cursor;

#[test]
fn gnu_empty_data_and_bss_keep_distinct_script_cursors() {
    let cursor = Cursor::default();
    assert_eq!(cursor.bounds(0x08001001, PF_R, 32), (0x08002001, 0x08002020));
    assert_eq!(cursor.bounds(0x08000001, PF_R | PF_X, 32), (0x08001000, 0x08001000));
    assert_eq!(cursor.bounds(0x08001001, PF_R, 1), (0x08002001, 0x08002001));
}
