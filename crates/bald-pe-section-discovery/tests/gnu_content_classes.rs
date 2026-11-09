use bald_coff::CoffObject;
use bald_pe_section_discovery::{DiscoveryOptions, discover};

#[test]
fn gnu_mixed_data_is_one_initialized_output() {
    let mut bytes = vec![0u8; 100 + 8];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
    for (i, (size, pointer, chars)) in [(64u32, 0u32, 0xc0300080u32), (8, 100, 0xc0300040)].into_iter().enumerate() {
        let at = 20 + i * 40;
        bytes[at..at + 5].copy_from_slice(b".data");
        bytes[at + 16..at + 20].copy_from_slice(&size.to_le_bytes());
        bytes[at + 20..at + 24].copy_from_slice(&pointer.to_le_bytes());
        bytes[at + 36..at + 40].copy_from_slice(&chars.to_le_bytes());
    }
    let objects = [CoffObject::parse("mixed-data", &bytes).unwrap()];
    let result = discover(
        &objects,
        &[vec![true; 2]],
        None,
        &Default::default(),
        DiscoveryOptions { gnu_ld: true, ..Default::default() },
    );
    assert_eq!(result.outsecs.len(), 1);
    assert_eq!(result.outsecs[0].name, b".data");
    assert_eq!(result.outsecs[0].chars, 0xc0000040);
    assert_eq!(result.placements[0][0].out, result.placements[0][1].out);
}
