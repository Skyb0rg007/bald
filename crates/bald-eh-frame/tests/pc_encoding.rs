use bald_eh_frame::decode_pc_begin_in;

#[test]
fn unsigned_pc_relative_pc_begin_wraps_on_32_bit_targets() {
    let back = (-0x8000i32 as u32).to_le_bytes();
    for enc in [0x10, 0x13] {
        let (pc, _) = decode_pc_begin_in(&back, enc, 0x1_0000, 4, false).unwrap();
        assert_eq!(pc, 0x8000, "{enc:#x}");
    }
}
