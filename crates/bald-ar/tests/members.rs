use bald_ar::{ARCHIVE_MAGIC, Header};

fn append(archive: &mut Vec<u8>, name: &[u8], data: &[u8]) -> usize {
    let at = archive.len();
    let mut header = format!("{:<16}{:<32}{:<10}`\n", "", "", data.len()).into_bytes();
    header[..name.len()].copy_from_slice(name);
    archive.extend_from_slice(&header);
    archive.extend_from_slice(data);
    if !archive.len().is_multiple_of(2) {
        archive.push(b'\n');
    }
    at
}

#[test]
fn gnu_names_indexes_offsets_and_payloads() {
    let mut archive = ARCHIVE_MAGIC.to_vec();
    let table = append(&mut archive, b"//", b"dir/long-name.o/\n");
    let index = append(&mut archive, b"/", b"index");
    let index64 = append(&mut archive, b"/SYM64/", b"index64");
    let short = append(&mut archive, b"short.o/", b"abc");
    let long = append(&mut archive, b"/0", b"defg");
    let mut names = &[][..];
    for at in [table, index, index64] {
        let member = Header::at(&archive, at)
            .unwrap()
            .regular_member(&archive, &mut names)
            .unwrap();
        assert!(member.name.is_none());
    }
    for (at, name, body) in [
        (short, b"short.o".as_slice(), b"abc".as_slice()),
        (long, b"dir/long-name.o".as_slice(), b"defg".as_slice()),
    ] {
        let member = Header::at(&archive, at)
            .unwrap()
            .regular_member(&archive, &mut names)
            .unwrap();
        assert_eq!(member.name, Some(name));
        assert_eq!(member.data, body);
        assert_eq!(member.offset, at + 60);
        assert_eq!(&archive[member.offset..member.offset + body.len()], body);
        assert_eq!(member.next, (at + 60 + body.len() + 1) & !1);
    }
}

#[test]
fn bsd_name_padding_is_excluded_from_payload_and_indexes_keep_their_names() {
    let mut archive = ARCHIVE_MAGIC.to_vec();
    let at = append(&mut archive, b"#1/12", b"a\0b.o\0\0\0\0\0\0\0body");
    let index = append(&mut archive, b"#1/12", b"__.SYMDEF\0\0\0index");
    let mut names = &[][..];
    let member = Header::at(&archive, at)
        .unwrap()
        .regular_member(&archive, &mut names)
        .unwrap();
    assert_eq!(member.name, Some(b"a\0b.o".as_slice()));
    assert_eq!(member.data, b"body");
    assert_eq!(member.offset, at + 60 + 12);
    assert_eq!(member.next, index);
    let member = Header::at(&archive, index)
        .unwrap()
        .regular_member(&archive, &mut names)
        .unwrap();
    assert_eq!(member.name, Some(b"__.SYMDEF".as_slice()));
    assert_eq!(member.data, b"index");
}

#[test]
fn names_remain_bytes_and_empty_names_remain_distinct_from_gnu_metadata() {
    let mut archive = ARCHIVE_MAGIC.to_vec();
    let raw = append(&mut archive, b"\xff.o/", b"");
    let empty = append(&mut archive, b"#1/0", b"x");
    let mut names = &[][..];
    for (at, expected) in [(raw, b"\xff.o".as_slice()), (empty, b"".as_slice())] {
        let member = Header::at(&archive, at)
            .unwrap()
            .regular_member(&archive, &mut names)
            .unwrap();
        assert_eq!(member.name, Some(expected));
    }
}

#[test]
fn malformed_sizes_bsd_names_and_gnu_references_are_rejected() {
    for name in [b"#1/9".as_slice(), b"#1/no", b"/99"] {
        let mut archive = ARCHIVE_MAGIC.to_vec();
        let at = append(&mut archive, name, b"abc");
        assert!(
            Header::at(&archive, at)
                .unwrap()
                .regular_member(&archive, &mut &[][..])
                .is_none()
        );
    }
    let mut archive = ARCHIVE_MAGIC.to_vec();
    let at = append(&mut archive, b"a/", b"abc");
    archive.truncate(archive.len() - 2);
    assert!(
        Header::at(&archive, at)
            .unwrap()
            .regular_member(&archive, &mut &[][..])
            .is_none()
    );
    archive[at + 48] = b'x';
    assert!(
        Header::at(&archive, at)
            .unwrap()
            .regular_member(&archive, &mut &[][..])
            .is_none()
    );
}

#[test]
fn omitted_final_padding_is_left_to_the_adapter() {
    let mut archive = ARCHIVE_MAGIC.to_vec();
    let at = append(&mut archive, b"a/", b"abc");
    archive.pop();
    let member = Header::at(&archive, at)
        .unwrap()
        .regular_member(&archive, &mut &[][..])
        .unwrap();
    assert_eq!(member.data, b"abc");
    assert_eq!(member.next, archive.len() + 1);
}
