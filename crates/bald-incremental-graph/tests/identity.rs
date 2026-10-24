use bald_incremental_graph::{identity, section_identities};
use bald_relink_reuse::Key;

fn original(origin: &[u8], index: usize) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(origin);
    key.word(index as u64);
    key.finish()
}

#[test]
fn identities_preserve_the_persistent_key_encoding() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut origin = vec![0; 65536];
    for byte in &mut origin {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = state as u8;
    }
    let indices = [0, 1, 255, 256, 65535, 65536, u32::MAX as usize, usize::MAX];
    for length in (0..=1024).chain([4096, 65536]) {
        for index in indices {
            let bytes = &origin[..length];
            assert_eq!(
                identity(bytes, index),
                original(bytes, index),
                "length={length}, index={index}"
            );
        }
    }
    for bytes in [
        b"".as_slice(),
        b"dir/object.o",
        b"embedded\0NUL\xff",
        "unicode_λ.o".as_bytes(),
    ] {
        for index in indices {
            assert_eq!(identity(bytes, index), original(bytes, index));
        }
    }
}

#[test]
fn section_batches_keep_empty_objects_and_repeated_origins() {
    let objects = [
        (b"first".as_slice(), 0),
        (b"second", 3),
        (b"second", 2),
        (b"", 1),
        (b"last", 0),
    ];
    let (ids, starts) = section_identities(objects);
    let expected: Vec<_> = objects
        .iter()
        .flat_map(|&(origin, count)| (0..count).map(move |i| original(origin, i)))
        .collect();
    assert_eq!(ids, expected);
    assert_eq!(starts, [0, 0, 3, 5, 6, 6]);
    assert_eq!(section_identities(std::iter::empty()), (vec![], vec![0]));
}
