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
        &wire[80..],
        [
            b"\x01\0\0\0b\x01\x20\0\0\0".as_slice(),
            &(0..32).collect::<Vec<u8>>()
        ]
        .concat()
    );
}
