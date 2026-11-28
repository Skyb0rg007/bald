use bald_binary_read::endian::{ByteOrder, Le};
use bald_pe_pdb_chunks::{Chunk, Group, Image, contributions, groups};

fn merged_image() -> Vec<u8> {
    let mut data = vec![0u8; 1024];
    data[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
    data[64..68].copy_from_slice(b"PE\0\0");
    Le::put_at(&mut data, 70, 1u16);
    Le::put_at(&mut data, 84, 240u16);
    Le::put_at::<u16>(&mut data, 88, 0x20bu16);
    for (at, value) in [(336, 512u32), (340, 0x1000), (344, 512), (348, 512), (364, 0xe000_0040)] {
        Le::put_at::<u32>(&mut data, at, value);
    }
    data
}

#[test]
fn merged_chunks_keep_intrinsic_group_flags_and_output_contribution_flags() {
    let bytes = merged_image();
    let bytes = bytes.as_slice();
    let image = Image::parse(&bytes).unwrap();
    let chunks = [Chunk { rva: 0x1010, size: 4, group: Some(Group::Common) }];
    let contributions = contributions(&image, &chunks, 3);
    assert_eq!(contributions[0].characteristics, 0xe000_0040);
    let groups = groups([
        (1, b".bss".as_slice(), 0xc000_0080, 0, 4),
        chunks[0].group.unwrap().member(1, 16, 4),
        Group::ImportDirectory.member(1, 32, 20),
    ]);
    assert_eq!(groups.len(), 2);
    assert_eq!(
        (groups[0].name.as_slice(), groups[0].size, groups[0].characteristics),
        (b".bss".as_slice(), 20, 0xc000_0080)
    );
    assert_eq!((groups[1].name.as_slice(), groups[1].characteristics), (b".idata$2".as_slice(), 0xc000_0040));
}
