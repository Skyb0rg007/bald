use bald_eh_personality::{absolute, fields};

fn cie(augmentation: &[u8], version: u8, declared: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 8];
    bytes.push(version);
    bytes.extend_from_slice(augmentation);
    bytes.extend_from_slice(&[0, 1, 0x78, 65, declared]);
    bytes.extend_from_slice(payload);
    let length = (bytes.len() - 4) as u32;
    bytes[..4].copy_from_slice(&length.to_le_bytes());
    bytes
}

#[test]
fn personality_cannot_escape_its_declared_augmentation() {
    let payload = [0; 9];
    let valid = cie(b"zP", 1, 9, &payload);
    assert!(absolute(&valid).is_some());
    for declared in 0..9 {
        let malformed = cie(b"zP", 1, declared, &payload);
        assert_eq!(absolute(&malformed), None, "declared={declared}");
    }
    let missing_suffix = cie(b"zPLR", 1, 9, &payload);
    assert_eq!(absolute(&missing_suffix), None);
    let oversized = cie(b"zP", 1, 10, &payload);
    assert_eq!(absolute(&oversized), None);
}

#[test]
fn complete_augmentation_orders_and_versions_keep_pointer_coordinates() {
    for version in [1, 3] {
        for (augmentation, payload, offset) in [
            (
                b"zPLR".as_slice(),
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1b, 0x1b],
                0,
            ),
            (
                b"zLPR".as_slice(),
                [0x1b, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0x1b],
                1,
            ),
            (
                b"zLRP".as_slice(),
                [0x1b, 0x1b, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                2,
            ),
        ] {
            let bytes = cie(augmentation, version, 11, &payload);
            let (encoding, pointer) = absolute(&bytes).unwrap();
            assert_eq!(encoding, bytes.len() - payload.len() + offset);
            assert_eq!(pointer, encoding + 1);
            for end in 0..bytes.len() {
                assert_eq!(absolute(&bytes[..end]), None, "end={end}");
            }
        }
    }
}

#[test]
fn a_neighboring_record_cannot_supply_a_missing_personality() {
    let mut broken = cie(b"zP", 1, 9, &[0, 0, 0]);
    let second = cie(b"zP", 1, 9, &[0; 9]);
    let second_start = broken.len();
    let (encoding, pointer) = absolute(&second).unwrap();
    broken.extend_from_slice(&second);
    assert_eq!(
        fields(&broken, false),
        [(second_start + pointer, second_start + encoding)]
    );
}

#[test]
fn augmentation_length_leb_is_bounded_and_checked() {
    let valid = cie(b"zP", 1, 9, &[0; 9]);
    let at = valid.len() - 10;
    let mut extended = valid.clone();
    extended.splice(at..at + 1, [0x89, 0]);
    let (encoding, pointer) = absolute(&extended).unwrap();
    assert_eq!((encoding, pointer), (at + 2, at + 3));
    for prefix in [vec![0x80; 10], vec![0xff; 10], vec![0x80]] {
        let mut malformed = valid[..at].to_vec();
        malformed.extend(prefix);
        assert_eq!(absolute(&malformed), None);
    }
}
