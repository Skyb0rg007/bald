use bald_args_diagnostics::Diagnostics;
use bald_args_elf::CetReport;
use bald_gnu_property_metadata::pauth::{self, CoreInfo};

fn note(payload: &[u8], big: bool) -> Vec<u8> {
    let word = |value: u32| {
        if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let size = (8 + payload.len()).next_multiple_of(8);
    let mut data = Vec::new();
    for value in [4, size as u32, 5] {
        data.extend(word(value));
    }
    data.extend(b"GNU\0");
    data.extend(word(pauth::PROPERTY));
    data.extend(word(payload.len() as u32));
    data.extend(payload);
    data.resize(16 + size, 0);
    data
}

#[test]
fn preserves_both_full_width_words_in_both_byte_orders() {
    let core = CoreInfo {
        platform: 0x123456789abcdef0,
        version: 0xfedcba9876543210,
    };
    for big in [false, true] {
        let mut encoded = [0u8; 24];
        core.property().encode_into(&mut encoded, big);
        assert_eq!(CoreInfo::read(&encoded[8..], big).unwrap(), core);
        let note = note(&encoded[8..], big);
        let (words, metadata) =
            bald_gnu_property_metadata::read(&note, big, false, 8, true, |_| false, true).unwrap();
        assert!(words.is_empty());
        assert_eq!(metadata.pauth, Some(core));
        assert_eq!(core.property().encoded_size(false), 24);
    }
}

#[test]
fn malformed_and_duplicate_marks_are_fatal_and_target_scoped() {
    for size in [0, 4, 8, 12, 17, 24] {
        let note = note(&vec![0; size], false);
        let error = bald_gnu_property_metadata::read(&note, false, false, 8, true, |_| false, true)
            .err()
            .unwrap();
        assert!(error.fatal, "size={size}");
        assert!(error.message.contains("expected 16 bytes"));
        assert!(
            bald_gnu_property_metadata::read(&note, false, false, 8, true, |_| false, false)
                .is_ok()
        );
    }
    let one = note(&[0; 16], false);
    let duplicate = [one.clone(), one.clone()].concat();
    let error =
        bald_gnu_property_metadata::read(&duplicate, false, false, 8, true, |_| false, true)
            .err()
            .unwrap();
    assert!(
        error.fatal
            && error
                .message
                .contains("multiple GNU_PROPERTY_AARCH64_FEATURE_PAUTH")
    );
    let mut truncated = one;
    truncated[20..24].copy_from_slice(&32u32.to_le_bytes());
    let error =
        bald_gnu_property_metadata::read(&truncated, false, false, 8, true, |_| false, true)
            .err()
            .unwrap();
    assert!(error.fatal);
}

#[test]
fn compatibility_missing_reports_invalid_pairs_and_error_limits() {
    let diagnostics = Diagnostics::default();
    diagnostics.retain_warnings();
    let valid = CoreInfo {
        platform: 1,
        version: 9,
    };
    let invalid = CoreInfo {
        platform: 0,
        version: 0,
    };
    assert!(valid.valid());
    assert!(!invalid.valid());
    for report in [CetReport::None, CetReport::Warning, CetReport::Error] {
        assert_eq!(
            pauth::merge([("plain", None)].into_iter(), report, &diagnostics).unwrap(),
            None
        );
        for core in [valid, invalid] {
            let inputs = [("before", None), ("marked", Some(core)), ("after", None)];
            let result = pauth::merge(inputs.into_iter(), report, &diagnostics);
            if report == CetReport::Error {
                let message = result.unwrap_err().to_string();
                assert!(message.starts_with("before: -z pauth-report:"));
                assert!(message.contains("while 'marked' has one\nafter:"));
            } else {
                assert_eq!(result.unwrap(), Some(core));
            }
        }
    }
    assert_eq!(diagnostics.take_retained_warnings().len(), 4);
    for other in [
        CoreInfo {
            platform: 2,
            ..valid
        },
        CoreInfo {
            version: 10,
            ..valid
        },
        invalid,
    ] {
        let error = pauth::merge(
            [("a", Some(valid)), ("b", Some(other))].into_iter(),
            CetReport::None,
            &diagnostics,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("incompatible values of AArch64 PAuth core info found"));
        assert!(error.contains(">>> a: 0x0000000000000001"));
        assert!(error.contains(&format!(">>> b: {:#018x}", other.version)));
    }
    diagnostics.set_error_limit(1);
    let error = pauth::merge(
        [("a", Some(valid)), ("b", None), ("c", None)].into_iter(),
        CetReport::Error,
        &diagnostics,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("b: -z pauth-report:"));
    assert!(!error.contains("c: -z pauth-report:"));
}

fn attributes(platform: u64, version: u64, big: bool) -> Vec<u8> {
    fn uleb(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let byte = value as u8 & 127;
            value >>= 7;
            out.push(byte | if value == 0 { 0 } else { 128 });
            if value == 0 {
                break;
            }
        }
    }
    let mut body = b"aeabi_pauthabi\0\0\0\x01".to_vec();
    uleb(platform, &mut body);
    body.push(2);
    uleb(version, &mut body);
    let mut data = vec![b'A'];
    let size = (4 + body.len()) as u32;
    data.extend(if big {
        size.to_be_bytes()
    } else {
        size.to_le_bytes()
    });
    data.extend(body);
    data
}

#[test]
fn modern_attributes_normalize_and_check_note_conflicts() {
    let core = CoreInfo {
        platform: 0x123456789,
        version: 0xabcdef012,
    };
    for big in [false, true] {
        assert_eq!(
            pauth::attributes(&attributes(core.platform, core.version, big), big).unwrap(),
            Some(core)
        );
        assert_eq!(
            pauth::attributes(&attributes(0, 0, big), big).unwrap(),
            None
        );
        let zero = pauth::attributes(&attributes(0, 1, big), big).unwrap();
        assert_eq!(
            pauth::reconcile(None, zero).unwrap(),
            Some(CoreInfo {
                platform: 0,
                version: 0
            })
        );
        assert_eq!(
            pauth::reconcile(Some(core), Some(core)).unwrap(),
            Some(core)
        );
        assert!(pauth::reconcile(Some(core), zero).is_err());
        assert_eq!(
            pauth::reconcile(
                Some(CoreInfo {
                    platform: 0,
                    version: 0
                }),
                zero
            )
            .unwrap(),
            Some(CoreInfo {
                platform: 0,
                version: 0
            })
        );
        assert!(
            pauth::attributes(&attributes(0, 2, big), big)
                .err()
                .unwrap()
                .fatal
        );
        let mut overflowing = attributes(1, 1, big);
        let offset = 5 + b"aeabi_pauthabi\0\0\0\x01".len();
        overflowing.splice(offset..offset + 1, [0xff; 11]);
        let size = (overflowing.len() - 1) as u32;
        overflowing[1..5].copy_from_slice(&if big {
            size.to_be_bytes()
        } else {
            size.to_le_bytes()
        });
        assert!(pauth::attributes(&overflowing, big).err().unwrap().fatal);
        let mut duplicate = attributes(1, 1, big);
        duplicate.extend([1, 2]);
        let size = (duplicate.len() - 1) as u32;
        duplicate[1..5].copy_from_slice(&if big {
            size.to_be_bytes()
        } else {
            size.to_le_bytes()
        });
        assert!(pauth::attributes(&duplicate, big).err().unwrap().fatal);
        let mut invalid_flag = attributes(1, 1, big);
        invalid_flag[5 + b"aeabi_pauthabi\0".len()] = 2;
        assert!(pauth::attributes(&invalid_flag, big).err().unwrap().fatal);
        assert!(pauth::attributes(&attributes(1, 1, big)[..10], big).is_err());
    }
}
