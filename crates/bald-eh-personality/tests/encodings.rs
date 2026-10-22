use bald_eh_personality::{absolute, fields};

#[test]
fn personality_coordinates_require_a_complete_absolute_cie() {
    let body = b"\x01zPLR\0\x04\x78\x41\x0b\x00\0\0\0\0\0\0\0\0\x1b\x1b";
    let mut cie = Vec::from((body.len() as u32 + 4).to_le_bytes());
    cie.extend_from_slice(&[0; 4]);
    cie.extend_from_slice(body);
    let (encoding, pointer) = absolute(&cie).unwrap();
    assert_eq!(cie[encoding], 0);
    assert_eq!(pointer, encoding + 1);
    assert_eq!(fields(&cie, false), vec![(pointer, encoding)]);
    for size in 0..pointer + 8 {
        assert_eq!(absolute(&cie[..size]), None);
    }
    cie[encoding] = 0x9c;
    assert_eq!(absolute(&cie), None);
    cie[encoding] = 0;
    cie[4] = 1;
    assert_eq!(absolute(&cie), None);
}
