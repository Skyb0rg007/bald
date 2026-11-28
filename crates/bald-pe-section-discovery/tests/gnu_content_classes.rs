use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use bald_pe_section_discovery::{DiscoveryOptions, discover};

#[test]
fn gnu_mixed_data_is_one_initialized_output() {
    let mut bytes = vec![0u8; 100 + 8];
    Le::put_at::<u16>(&mut bytes, 0, 0x8664u16);
    Le::put_at(&mut bytes, 2, 2u16);
    for (i, (size, pointer, chars)) in [(64u32, 0u32, 0xc0300080u32), (8, 100, 0xc0300040)].into_iter().enumerate() {
        let at = 20 + i * 40;
        bytes[at..at + 5].copy_from_slice(b".data");
        Le::put_at::<u32>(&mut bytes, at + 16, size);
        Le::put_at::<u32>(&mut bytes, at + 20, pointer);
        Le::put_at::<u32>(&mut bytes, at + 36, chars);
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
