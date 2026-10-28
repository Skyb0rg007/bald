use bald_response_bytes::decode as decode_response;

#[test]
fn decodes_response_byte_order_marks_and_rejects_corrupt_utf16() {
    let text = "/OUT:C:\\build path\\日本.dll";
    for little in [true, false] {
        let mut bytes = if little {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        for word in text.encode_utf16() {
            bytes.extend_from_slice(&if little {
                word.to_le_bytes()
            } else {
                word.to_be_bytes()
            });
        }
        assert_eq!(decode_response(bytes, false).unwrap().0, text);
    }
    assert_eq!(
        decode_response(format!("\u{feff}{text}").into_bytes(), false)
            .unwrap()
            .0,
        text
    );
    assert!(decode_response(vec![0xff, 0xfe, 0], false).is_err());
    assert!(decode_response(vec![0xff, 0xfe, 0, 0xd8], false).is_err());
}
