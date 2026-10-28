use bald_llvm_lto_types::Resolutions;
use bald_lto_request::{Config, Module, encode};

#[test]
fn ordered_resolutions_are_raw_bytes() {
    let symbols = Resolutions::Ordered((0..32).collect());
    let wire = encode(
        &Config {
            opt: 2,
            cgo: 3,
            threads: 0x12345678,
            partitions: 1,
            ..Default::default()
        },
        &[Module {
            identifier: "b".into(),
            symbols: &symbols,
        }],
    )
    .unwrap();
    assert_eq!(
        &wire[..28],
        b"BLDLTO\0\0\0\0\0\0\x02\0\0\0\x03\0\0\0\x78\x56\x34\x12\x01\0\0\0"
    );
    assert_eq!(
        &wire[28 + 4 * bald_lto_request::STRING_COUNT + 20..],
        [
            b"\x01\0\0\0b\x01\x20\0\0\0".as_slice(),
            &(0..32).collect::<Vec<u8>>()
        ]
        .concat()
    );
}

/// The emit flags travel and decode; a bit past them is refused.
#[test]
fn emit_flags_round_trip() {
    let symbols = Resolutions::Ordered(Vec::new());
    let modules = [Module {
        identifier: "m".into(),
        symbols: &symbols,
    }];
    for flags in [
        bald_lto_request::EMIT_LLVM,
        bald_lto_request::EMIT_ASM,
        bald_lto_request::FORCE_MULTIPLE,
        bald_lto_request::CS_PROFILE_GENERATE,
        bald_lto_request::SAVE_MACHO_OBJECTS,
    ] {
        let config = Config {
            flags,
            partitions: 1,
            ..Default::default()
        };
        let wire = encode(&config, &modules).unwrap();
        let decoded = bald_lto_request::decode::decode(&wire).unwrap();
        assert_eq!(decoded.settings[0], flags);
    }
    let config = Config {
        flags: 4096,
        partitions: 1,
        ..Default::default()
    };
    assert!(encode(&config, &modules).is_err());
}
