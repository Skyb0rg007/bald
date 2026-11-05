use bald_elf_types::{PF_R, PF_X};
use bald_layout_control::SeparateCode;
use bald_layout_user_placement::empty_data::Cursor;

#[test]
fn gnu_empty_data_and_bss_keep_distinct_script_cursors() {
    let cursor = Cursor::default();
    assert_eq!(cursor.bounds(0x08001001, PF_R, 32), (0x08002001, 0x08002020));
    assert_eq!(cursor.bounds(0x08000001, PF_R | PF_X, 32), (0x08001000, 0x08001000));
    assert_eq!(cursor.bounds(0x08001001, PF_R, 1), (0x08002001, 0x08002001));
}

#[test]
fn gnu_noseparate_data_end_precedes_the_aligned_bss_cursor() {
    let cursor = Cursor { separate: SeparateCode::Off, ..Cursor::default() };
    assert_eq!(cursor.bounds(0x08000001, PF_R | PF_X, 32), (0x08001001, 0x08001020));
    assert_eq!(cursor.bounds(0x0800001b, PF_R, 64), (0x0800101b, 0x08001040));
    assert_eq!(cursor.bounds(0x08000001, 0, 32), (0x08001000, 0x08001000));
    for separate in [SeparateCode::Code, SeparateCode::Loadable] {
        let cursor = Cursor { separate, ..Cursor::default() };
        assert_eq!(cursor.bounds(0x20000003, PF_R, 64), (0x20001003, 0x20001040));
        assert_eq!(cursor.bounds(0x08000001, PF_R | PF_X, 32), (0x08001000, 0x08001000));
    }
}

#[test]
fn gnu_empty_text_end_uses_the_original_header_cursor() {
    let cursor = Cursor { separate: SeparateCode::Off, ..Cursor::default() };
    assert_eq!(cursor.text_end(0x4000b0), 0x4000b0);
    let cursor = Cursor { separate: SeparateCode::Code, ..Cursor::default() };
    assert_eq!(cursor.text_end(0x4000b0), 0x401000);
}
