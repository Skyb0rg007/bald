use bald_macho_fat::fat_slice;
use bald_macho_input::parse_bytes;
use bald_macho_read::filetype;
use bald_macho_types::{CPU_TYPE_ARM64, MH_OBJECT};

#[test]
fn an_odd_universal_slice_reaches_the_object_reader() {
    let file = bald_test_support_codecs::fixtures::odd_macho_object();

    let slice = fat_slice("odd.a", &file, CPU_TYPE_ARM64).unwrap();
    assert_eq!(slice.as_ptr() as usize % 4, 1);
    assert_eq!(filetype(slice), MH_OBJECT);
    let _ = parse_bytes("odd.a".to_string(), slice);
}
