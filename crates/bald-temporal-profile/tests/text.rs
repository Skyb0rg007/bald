use bald_temporal_profile::read;

#[test]
fn text_preserves_byte_names_with_ascii_padding_and_multiple_traces() {
    for name in [
        b"\xc2\xa0foo".as_slice(),
        b"foo\xc2\xa0",
        b"\xe2\x80\x83foo",
        b"foo\xe2\x80\x83",
        b"\xe3\x80\x80foo",
        b"foo\xe3\x80\x80",
        b"\xc2\x85foo",
        b"foo\xc2\x85",
        b"\xfffoo",
        b"foo\xff",
    ] {
        let mut bytes = b":ir\r\n:temporal_prof_traces\r\n2\r\n2\r\n1\r\n \t".to_vec();
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(b"\x0b\t , bar \r\n1\r\nbar, ");
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(b" \r\n\nbar\n0\n1\n1\n");
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(b"\n0\n1\n1\n");
        assert_eq!(
            read(&bytes).unwrap(),
            vec![
                vec![name.to_vec(), b"bar".to_vec()],
                vec![b"bar".to_vec(), name.to_vec()],
            ]
        );
    }
}
