use bald_pdb_index::index::{global_records, scope_free_records};

#[test]
fn genuine_real16_constants_keep_their_name_and_payload_in_global_indices() {
    // S_CONSTANT, T_REAL16, LF_REAL16, the half-precision encoding of 1.0.
    let mut constant = vec![0, 0, 0x07, 0x11, 0x46, 0, 0, 0, 0x1c, 0x80, 0, 0x3c];
    constant.extend(b"half\0");
    constant.resize(constant.len().next_multiple_of(4), 0);
    let length = (constant.len() - 2) as u16;
    constant[..2].copy_from_slice(&length.to_le_bytes());
    let mut stream = 4u32.to_le_bytes().to_vec();
    stream.extend(&constant);
    for records in [
        global_records(&stream, stream.len() as u32).unwrap(),
        scope_free_records(&constant).unwrap(),
    ] {
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, 0x1107);
        assert_eq!(records[0].name, b"half");
        assert_eq!(records[0].record, constant);
    }
}
