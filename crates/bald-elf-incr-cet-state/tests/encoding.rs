use bald_elf_incr_cet_state::{Record, Target};

#[test]
fn borrowed_owner_encoding_preserves_the_existing_complete_record_wire() {
    let current = Target {
        count: 9,
        hard: true,
        raw: false,
    };
    let baseline = Target {
        count: 2,
        hard: false,
        raw: true,
    };
    let bytes = Record::encode_parts(current, baseline, &[0, u32::MAX]).unwrap();
    assert_eq!(
        bytes,
        [
            9, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 0, 0, 0, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 255,
            255, 255, 255,
        ]
    );
    assert_eq!(
        Record::decode(&bytes).unwrap(),
        Record {
            current,
            baseline,
            owners: vec![0, u32::MAX],
        }
    );
    assert!(Record::encode_parts(current, baseline, &[1, 0]).is_none());
    assert!(Record::encode_parts(current, baseline, &[1, 1]).is_none());
}
