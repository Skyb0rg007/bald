use bald_gnu_property_metadata::{notes, pauth::CoreInfo};

fn word(out: &mut Vec<u8>, value: u32, big: bool) {
    out.extend(if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    });
}
fn note(big: bool, size: u32, duplicate: bool) -> Vec<u8> {
    let mut payload = Vec::new();
    word(&mut payload, 0xc000_0001, big);
    word(&mut payload, size, big);
    for value in [0x1234_5678_9abc_def0u64, 0xfedc_ba98_7654_3210] {
        payload.extend(if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        });
    }
    payload.truncate(8 + size as usize);
    if duplicate {
        payload.extend_from_within(..);
    }
    let mut out = Vec::new();
    for value in [4, payload.len() as u32, 5] {
        word(&mut out, value, big);
    }
    out.extend(b"GNU\0");
    out.extend(payload);
    out
}
#[test]
fn loader_notes_preserve_full_identity_and_reject_malformed_or_duplicate_cores() {
    for big in [false, true] {
        let good = note(big, 16, false);
        assert_eq!(
            notes::core(&good, big, false, 8, true).unwrap(),
            Some(CoreInfo {
                platform: 0x1234_5678_9abc_def0,
                version: 0xfedc_ba98_7654_3210,
            })
        );
        for bad in [
            note(big, 8, false),
            note(big, 16, true),
            good[..good.len() - 1].to_vec(),
        ] {
            assert!(notes::core(&bad, big, false, 8, true).is_err());
        }
        assert_eq!(notes::core(&[], big, false, 8, true).unwrap(), None);
    }
}
