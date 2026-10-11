use bald_macho_fat::{FAT_MAGIC, fat_slice};
use bald_macho_input::parse_bytes;
use bald_macho_read::filetype;
use bald_macho_types::{CPU_SUBTYPE_ARM64_ALL, CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT};

#[test]
fn an_odd_universal_slice_reaches_the_object_reader() {
    let mut hdr = Vec::new();
    hdr.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    hdr.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    hdr.extend_from_slice(&CPU_SUBTYPE_ARM64_ALL.to_le_bytes());
    hdr.extend_from_slice(&MH_OBJECT.to_le_bytes());
    hdr.extend_from_slice(&[0u8; 16]);

    const AT: usize = 0x1001;
    let mut file = Vec::new();
    file.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    file.extend_from_slice(&1u32.to_be_bytes());
    file.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
    file.extend_from_slice(&CPU_SUBTYPE_ARM64_ALL.to_be_bytes());
    for field in [AT as u32, hdr.len() as u32, 0] {
        file.extend_from_slice(&field.to_be_bytes());
    }
    file.resize(AT, 0);
    file.extend_from_slice(&hdr);

    let slice = fat_slice("odd.a", &file, CPU_TYPE_ARM64).unwrap();
    assert_eq!(slice.as_ptr() as usize % 4, 1);
    assert_eq!(filetype(slice), MH_OBJECT);
    let _ = parse_bytes("odd.a".to_string(), slice);
}
