use bald_aarch64_build_attributes::{CoreInfo, encode, merge, read};
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::CetReport;
use bald_layout_records::GnuProperty;

#[test]
fn mandatory_schema_and_feature_bits_round_trip_in_both_byte_orders() {
    for big in [false, true] {
        for core in [
            CoreInfo {
                platform: 0x1122_3344_5566_7788,
                schema: u64::MAX,
            },
            CoreInfo {
                platform: 0,
                schema: 0,
            },
        ] {
            let properties = [GnuProperty::new(0xc0000000, 7), core.property()];
            let bytes = encode(&properties, big);
            let decoded = read(&bytes, big).unwrap();
            assert_eq!(decoded.features, Some(7));
            assert_eq!(decoded.pauth, Some(core));
            let mut record = vec![0; core.property().encoded_size(false) as usize];
            core.property().encode_into(&mut record, big);
            let value = |bytes: &[u8]| {
                if big {
                    u64::from_be_bytes(bytes.try_into().unwrap())
                } else {
                    u64::from_le_bytes(bytes.try_into().unwrap())
                }
            };
            assert_eq!(value(&record[8..16]), core.platform);
            assert_eq!(value(&record[16..24]), core.schema);
        }
    }
}

#[test]
fn incompatible_schemas_and_missing_report_policy_are_distinct() {
    let names = [("first.o", true), ("second.o", true), ("binary", false)];
    let first = CoreInfo {
        platform: 0x10000002,
        schema: 1,
    };
    let second = CoreInfo { schema: 2, ..first };
    let diagnostics = Diagnostics::default();
    let error = merge(
        vec![(0, first), (1, second)],
        &names,
        CetReport::None,
        &diagnostics,
    )
    .unwrap_err();
    assert!(error.to_string().contains("incompatible values"));
    assert_eq!(
        merge(
            vec![(0, first), (0, first)],
            &names,
            CetReport::None,
            &diagnostics
        )
        .unwrap(),
        Some(first)
    );
    assert!(merge(vec![(0, first)], &names, CetReport::Error, &diagnostics).is_err());
    merge(vec![(0, first)], &names, CetReport::Warning, &diagnostics).unwrap();
    assert_eq!(diagnostics.warnings(), 1);
}

#[test]
fn required_unknown_attributes_and_truncated_ulebs_are_diagnosed() {
    let core = CoreInfo {
        platform: 1,
        schema: 2,
    };
    let mut bytes = encode(&[core.property()], false);
    let start = bytes
        .windows(14)
        .position(|part| part == b"aeabi_pauthabi")
        .unwrap();
    bytes[start + 17] = 99;
    assert!(
        read(&bytes, false)
            .unwrap_err()
            .to_string()
            .contains("unknown required")
    );
    let mut bytes = encode(&[core.property()], false);
    *bytes.last_mut().unwrap() = 0x80;
    assert!(
        read(&bytes, false)
            .unwrap_err()
            .to_string()
            .contains("integer")
    );
}

#[test]
fn missing_contracts_are_reported_only_when_an_input_selects_one() {
    let diagnostics = Diagnostics::default();
    let names = [("ordinary.o", true), ("donor", true)];
    for report in [CetReport::None, CetReport::Warning, CetReport::Error] {
        assert_eq!(merge(vec![], &names, report, &diagnostics).unwrap(), None);
    }
    assert_eq!(diagnostics.warnings(), 0);
}

#[test]
fn loader_notes_validate_core_info_without_merging_other_properties() {
    let core = CoreInfo {
        platform: 0x10000002,
        schema: 1,
    };
    for big in [false, true] {
        let mut property = vec![0; core.property().encoded_size(false) as usize];
        core.property().encode_into(&mut property, big);
        let word = |value: u32| {
            if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        };
        let note = |payload: &[u8]| {
            let mut out = Vec::new();
            for value in [4, payload.len() as u32, 5] {
                out.extend_from_slice(&word(value));
            }
            out.extend_from_slice(b"GNU\0");
            out.extend_from_slice(payload);
            out
        };
        let bytes = note(&property);
        assert_eq!(
            bald_aarch64_build_attributes::notes::core(&bytes, big, false, 8, true).unwrap(),
            Some(core)
        );
        assert!(
            bald_aarch64_build_attributes::notes::core(
                &note(&[property.clone(), property.clone()].concat()),
                big,
                false,
                8,
                true
            )
            .is_err()
        );
        property[4..8].copy_from_slice(&word(8));
        assert!(
            bald_aarch64_build_attributes::notes::core(&note(&property), big, false, 8, true)
                .is_err()
        );
    }
}
