use bald_llvm_lto_types::Resolutions;
use bald_lto_request::{
    Config, Module,
    decode::{Symbols, decode},
    encode,
};
use std::collections::BTreeMap;
fn request(symbols: &Resolutions) -> Vec<u8> {
    encode(
        &Config {
            opt: 2,
            cgo: 3,
            partitions: 1,
            ..Default::default()
        },
        &[Module {
            identifier: "module".into(),
            symbols,
        }],
    )
    .unwrap()
}
#[test]
fn roundtrip_named_and_ordered() {
    let ordered = request(&Resolutions::Ordered((0..32).collect()));
    let q = decode(&ordered).unwrap();
    assert_eq!(q.settings, [0, 2, 3, 0, 1]);
    assert_eq!(q.modules[0].identifier, b"module");
    assert!(
        matches!(&q.modules[0].symbols, Symbols::Ordered(bits) if *bits == (0..32).collect::<Vec<u8>>())
    );
    let named = request(&Resolutions::Named(BTreeMap::from([("answer".into(), 7)])));
    let q = decode(&named).unwrap();
    assert!(
        matches!(&q.modules[0].symbols, Symbols::Named(names) if names[b"answer".as_slice()] == 7)
    );
}
#[test]
fn rejects_every_truncation_and_trailing_data() {
    let mut wire = request(&Resolutions::Ordered(vec![7, 15]));
    for len in 0..wire.len() {
        assert!(decode(&wire[..len]).is_err(), "length {len}");
    }
    wire.push(0);
    assert!(decode(&wire).is_err());
}
#[test]
fn rejects_invalid_settings_counts_tags_and_bits() {
    let wire = request(&Resolutions::Ordered(vec![7]));
    // The fixed header, empty strings, and four empty name lists precede modules.
    let modules = 28 + 4 * bald_lto_request::STRING_COUNT + 16;
    // Flags, opt, cgo, zero partitions, impossible module count, tag, bits.
    for (offset, value) in [
        (8, 1),
        (12, 4),
        (16, 4),
        (24, 0),
        (modules, 255),
        (modules + 14, 2),
        (modules + 19, 32),
    ] {
        let mut bad = wire.clone();
        bad[offset] = value;
        assert!(decode(&bad).is_err(), "offset {offset}");
    }
}
#[test]
fn rejects_duplicate_names_and_native_names_without_flag() {
    let mut wire = request(&Resolutions::Named(BTreeMap::from([
        ("a".into(), 7),
        ("b".into(), 7),
    ])));
    // Two named records follow the module header; corrupt the second name.
    let modules = 28 + 4 * bald_lto_request::STRING_COUNT + 16;
    wire[modules + 29] = b'a';
    assert!(
        decode(&wire)
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate LTO resolution name")
    );
    let names = vec!["x".to_owned()];
    let mut wire = encode(
        &Config {
            partitions: 1,
            native: Some(&names),
            ..Default::default()
        },
        &[],
    )
    .unwrap();
    wire[9] = 0;
    assert!(
        decode(&wire)
            .err()
            .unwrap()
            .to_string()
            .contains("unexpected native resolutions")
    );
}

#[test]
fn maps_skipped_paths_in_prefix_then_suffix_order() {
    let skipped = vec!["old/a.o".into(), "else/b.o".into(), "old/c.bc".into()];
    let wire = encode(
        &Config {
            partitions: 1,
            skipped: &skipped,
            strings: [
                "", "", "", "", "old/", "out/", "", ".o;.bc", "", "", "", "", "",
            ],
            ..Default::default()
        },
        &[],
    )
    .unwrap();
    assert_eq!(
        decode(&wire).unwrap().skipped_paths(),
        [
            b"out/a.bc".to_vec(),
            b"else/b.bc".to_vec(),
            b"out/c.bc".to_vec()
        ]
    );
}

#[test]
fn discarded_groups_round_trip_and_validate_module_coordinates() {
    let groups = [(0, vec![0xff, b'g'])];
    let wire = encode(
        &Config {
            partitions: 1,
            discarded_comdats: &groups,
            ..Default::default()
        },
        &[Module {
            identifier: "group.bc".into(),
            symbols: &Resolutions::Named(BTreeMap::new()),
        }],
    )
    .unwrap();
    assert_eq!(decode(&wire).unwrap().discarded_comdats, groups);
    for end in 0..wire.len() {
        assert!(decode(&wire[..end]).is_err(), "truncated at {end}");
    }
    assert!(
        encode(
            &Config {
                partitions: 1,
                discarded_comdats: &groups,
                ..Default::default()
            },
            &[]
        )
        .is_err()
    );
}
