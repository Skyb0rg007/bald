use bald_gnu_property_metadata::pauth::{self, CoreInfo};

fn blob(vendor: &[u8], comprehension: u8, values: &[u8], big: bool) -> Vec<u8> {
    let length = (4 + vendor.len() + 3 + values.len()) as u32;
    let mut out = vec![b'A'];
    out.extend(if big {
        length.to_be_bytes()
    } else {
        length.to_le_bytes()
    });
    out.extend(vendor);
    out.extend([0, comprehension, 0]);
    out.extend(values);
    out
}

#[test]
fn required_unknown_vendors_and_tags_fail_optional_data_remains_skippable() {
    for big in [false, true] {
        let required = blob(b"anon_future", 0, &[1, 42], big);
        let error = pauth::attributes(&required, big).unwrap_err();
        assert!(error.fatal && error.message.contains("unknown required"));
        assert_eq!(
            pauth::attributes(&blob(b"anon_future", 1, &[1, 42], big), big).unwrap(),
            None
        );
        let values = [1, 1, 2, 7, 99, 42];
        let error = pauth::attributes(&blob(b"aeabi_pauthabi", 0, &values, big), big).unwrap_err();
        assert!(
            error.fatal
                && error
                    .message
                    .contains("unknown required AArch64 PAuth attribute 99")
        );
        assert_eq!(
            pauth::attributes(&blob(b"aeabi_pauthabi", 1, &values, big), big).unwrap(),
            Some(CoreInfo {
                platform: 1,
                version: 7
            })
        );
        // The existing architectural-feature parser owns this known vendor.
        assert_eq!(
            pauth::attributes(
                &blob(b"aeabi_feature_and_bits", 0, &[0, 1, 1, 1, 2, 1], big),
                big
            )
            .unwrap(),
            None
        );
    }
}

#[test]
fn mandatory_attribute_encoding_preserves_full_identity_and_invalid_normalization() {
    for big in [false, true] {
        for core in [
            CoreInfo {
                platform: 0x1122_3344_5566_7788,
                version: u64::MAX,
            },
            CoreInfo {
                platform: 0,
                version: 0,
            },
        ] {
            let mut out = vec![b'A'];
            pauth::append_attributes(&mut out, core, big);
            assert!(
                out.windows(b"aeabi_pauthabi\0\0\0".len())
                    .any(|bytes| bytes == b"aeabi_pauthabi\0\0\0")
            );
            let decoded = pauth::attributes(&out, big).unwrap();
            assert_eq!(pauth::reconcile(None, decoded).unwrap(), Some(core));
        }
    }
}
