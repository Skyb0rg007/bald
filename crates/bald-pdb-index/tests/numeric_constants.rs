use bald_binary_read::endian::{ByteOrder, Le};
use bald_pdb_index::index::{global_records, scope_free_records};

#[test]
fn genuine_real16_constants_keep_their_name_and_payload_in_global_indices() {
    // S_CONSTANT, T_REAL16, LF_REAL16, the half-precision encoding of 1.0.
    let mut constant = vec![0, 0, 0x07, 0x11, 0x46, 0, 0, 0, 0x1c, 0x80, 0, 0x3c];
    constant.extend(b"half\0");
    constant.resize(constant.len().next_multiple_of(4), 0);
    let length = (constant.len() - 2) as u16;
    Le::put_at::<u16>(&mut constant, 0, length);
    let mut stream = 4u32.to_le_bytes().to_vec();
    stream.extend(&constant);
    for records in [global_records(&stream, stream.len() as u32).unwrap(), scope_free_records(&constant).unwrap()] {
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, 0x1107);
        assert_eq!(records[0].name, b"half");
        assert_eq!(records[0].record, constant);
    }
}

#[test]
fn truncated_constants_cannot_use_a_neighboring_records_terminator() {
    for body in [
        vec![0x07, 0x11, 0x74, 0, 0, 0, 0x04, 0x80, 0xff], // truncated ULONG
        vec![0x07, 0x11, 0x74, 0, 0, 0, 7, 0, b'x'],       // no name terminator
        vec![0x07, 0x11, 0x74, 0, 0, 0, 0x1b, 0x80, b'x'], // UTF8 value, no NUL
    ] {
        let mut bytes = (body.len() as u16).to_le_bytes().to_vec();
        bytes.extend(body);
        let mut good = vec![0, 0, 0x07, 0x11, 0x74, 0, 0, 0, 8, 0];
        good.extend(b"neighbor\0");
        let size = (good.len() - 2) as u16;
        Le::put_at::<u16>(&mut good, 0, size);
        bytes.extend(&good);
        assert!(scope_free_records(&bytes).is_err());
        let stream = [4u32.to_le_bytes().as_slice(), &bytes].concat();
        assert!(global_records(&stream, stream.len() as u32).is_err());
        assert_eq!(scope_free_records(&good).unwrap()[0].name, b"neighbor");
    }
}
