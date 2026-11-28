use bald_binary_read::endian::{ByteOrder, Le};
use bald_input_binary_object::binary_object;
use bald_input_storage::LinkStorage;

#[test]
fn binary_data_uses_the_driver_alignment_even_when_empty() {
    let storage = LinkStorage::new();
    for lld in [false, true] {
        for payload in [b"abc".as_slice(), b"".as_slice()] {
            let object = binary_object(&storage, std::path::Path::new("blob"), payload, lld);
            let shoff = Le::get_at::<u64>(object, 40) as usize;
            let data = shoff + 64;
            let alignment = Le::get_at::<u64>(object, data + 48);
            assert_eq!(alignment, if lld { 8 } else { 1 });
        }
    }
}
