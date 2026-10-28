use bald_input_binary_object::binary_object;
use bald_input_storage::LinkStorage;

#[test]
fn binary_data_uses_the_driver_alignment_even_when_empty() {
    let storage = LinkStorage::new();
    for lld in [false, true] {
        for payload in [b"abc".as_slice(), b"".as_slice()] {
            let object = binary_object(&storage, std::path::Path::new("blob"), payload, lld);
            let shoff = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
            let data = shoff + 64;
            let alignment = u64::from_le_bytes(object[data + 48..data + 56].try_into().unwrap());
            assert_eq!(alignment, if lld { 8 } else { 1 });
        }
    }
}
