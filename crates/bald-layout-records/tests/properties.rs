use bald_layout_records::GnuProperty;

#[test]
fn property_records_encode_payload_width_byte_order_and_padding() {
    let properties = [
        GnuProperty {
            kind: 2,
            value: 0,
            upper: 0,
            size: 0,
            extra: 0,
        },
        GnuProperty {
            kind: 1,
            value: 0x55667788,
            upper: 0x11223344,
            size: 8,
            extra: 0,
        },
        GnuProperty::new(0xc0000002, 3),
    ];
    for elf32 in [false, true] {
        for big in [false, true] {
            for property in properties {
                let mut encoded = vec![0xff; property.encoded_size(elf32) as usize];
                property.encode_into(&mut encoded, big);
                let word = |bytes: &[u8]| {
                    if big {
                        u32::from_be_bytes(bytes.try_into().unwrap())
                    } else {
                        u32::from_le_bytes(bytes.try_into().unwrap())
                    }
                };
                assert_eq!(word(&encoded[..4]), property.kind);
                assert_eq!(word(&encoded[4..8]), property.size);
                if property.size == 8 {
                    let value = if big {
                        u64::from_be_bytes(encoded[8..16].try_into().unwrap())
                    } else {
                        u64::from_le_bytes(encoded[8..16].try_into().unwrap())
                    };
                    assert_eq!(value, 0x1122334455667788);
                } else if property.size == 4 {
                    assert_eq!(word(&encoded[8..12]), 3);
                }
                assert!(
                    encoded[8 + property.size as usize..]
                        .iter()
                        .all(|&byte| byte == 0)
                );
            }
        }
    }
}
