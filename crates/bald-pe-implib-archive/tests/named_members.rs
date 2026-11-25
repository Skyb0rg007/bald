use bald_pe_implib_archive::{write, write_named};

fn headers(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 8;
    while at < archive.len() {
        let header = &archive[at..at + 60];
        let size: usize = std::str::from_utf8(&header[48..58]).unwrap().trim().parse().unwrap();
        out.push((
            String::from_utf8_lossy(&header[..16]).trim_end().to_owned(),
            archive[at + 60..at + 60 + size].to_vec(),
        ));
        at += 60 + size + (size & 1);
    }
    out
}

#[test]
fn named_members_take_short_or_long_names_and_index_symbols_both_ways() {
    let members = vec![vec![1u8; 3], vec![2u8; 4], vec![3u8; 1]];
    let names = vec![
        (1, "directory/object.o".to_owned()),
        (0, "m0.o".into()),
        (2, String::new()),
        // Even an unusable index still contributes its long name.
        (usize::MAX, "ignored_long_object_name.o".into()),
    ];
    let symbols = vec![(b"b".to_vec(), 1), (b"a".to_vec(), 0), (b"c".to_vec(), 1)];
    let archive = write_named(b"t.dll", &members, &names, &symbols).unwrap();
    assert!(archive.starts_with(b"!<arch>\n"));
    let headers = headers(&archive);
    let names: Vec<_> = headers.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["/", "/", "//", "m0.o/", "/0", "/"]);
    // The first index lists symbols in member order with big-endian offsets.
    assert_eq!(headers[0].1, [0, 0, 0, 3, 0, 0, 1, 0x60, 0, 0, 1, 0x20, 0, 0, 1, 0x60, b'b', 0, b'a', 0, b'c', 0]);
    // The second lists member offsets, then sorted names' one-based members.
    let second = [3, 0, 0, 0, 0x20, 1, 0, 0, 0x60, 1, 0, 0, 0xa0, 1, 0, 0, 3, 0, 0, 0, 1, 0, 2, 0, 2, 0];
    assert_eq!(headers[1].1, [&second[..], b"a\0b\0c\0"].concat());
    assert_eq!(headers[2].1, b"directory/object.o\0ignored_long_object_name.o\0");
    assert_eq!(headers[3..].iter().map(|(_, body)| body.clone()).collect::<Vec<_>>(), members);
}

#[test]
fn indexed_members_above_the_u16_limit_use_the_big_endian_index() {
    let members = vec![Vec::new(); 65536];
    let symbols = vec![(b"last".to_vec(), 65535)];
    let names = vec![(65535, "last_object.o".into())];
    let archive = write_named(b"t.dll", &members, &names, &symbols).unwrap();
    let offset = u32::from_be_bytes(archive[72..76].try_into().unwrap()) as usize;
    assert_eq!(&archive[offset..offset + 14], b"last_object.o/");
}

#[test]
fn unreferenced_members_above_the_u16_limit_remain_valid() {
    let members = vec![Vec::new(); 65536];
    for symbols in [vec![], vec![(b"last_addressable".to_vec(), 65534), (b"first".to_vec(), 0)]] {
        let archive = write(b"x.dll", &members, &symbols).unwrap();
        let count = u32::from_be_bytes(archive[68..72].try_into().unwrap());
        assert_eq!(count as usize, symbols.len());
    }
}

#[test]
fn invalid_offsets_still_panic_before_member_number_errors() {
    let members = vec![Vec::new(); 65536];
    for invalid in [65536, usize::MAX] {
        let symbols = vec![(b"number_overflow".to_vec(), 65535), (b"invalid".to_vec(), invalid)];
        assert!(std::panic::catch_unwind(|| write(b"x.dll", &members, &symbols)).is_err());
    }
}
