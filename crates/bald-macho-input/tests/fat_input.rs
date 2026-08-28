use bald_macho::{CPU_SUBTYPE_ARM64_ALL, CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT};
use bald_macho_fat::{FAT_MAGIC, fat_slice};
use bald_macho_input::{filetype, parse_bytes};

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
    file.extend_from_slice(
        &u32::try_from(AT)
            .expect("test slice offset fits u32")
            .to_be_bytes(),
    );
    file.extend_from_slice(
        &u32::try_from(hdr.len())
            .expect("test header length fits u32")
            .to_be_bytes(),
    );
    file.extend_from_slice(&0u32.to_be_bytes());
    file.resize(AT, 0);
    file.extend_from_slice(&hdr);

    let leaked: &'static [u8] = Box::leak(file.into_boxed_slice());
    let slice = fat_slice("odd.a", leaked, CPU_TYPE_ARM64).unwrap();
    assert_eq!(slice.as_ptr() as usize % 4, 1);
    assert_eq!(filetype(slice), MH_OBJECT);
    let _ = parse_bytes("odd.a".to_string(), slice);
}
