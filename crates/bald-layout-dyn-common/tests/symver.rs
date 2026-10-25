use bald_layout_dyn_common::split_symver;

fn scalar(name: &[u8]) -> (&[u8], Option<(&[u8], bool)>) {
    match name.iter().position(|&b| b == b'@') {
        Some(at) => {
            let rest = &name[at + 1..];
            let default = rest.first() == Some(&b'@');
            (&name[..at], Some((&rest[usize::from(default)..], default)))
        }
        None => (name, None),
    }
}

#[test]
fn splitting_preserves_first_marker_default_flag_and_arbitrary_suffix_bytes() {
    for text in [
        b"".as_slice(),
        b"@",
        b"@@",
        b"@@@",
        b"foo@",
        b"foo@@",
        b"foo@@@V",
        b"foo@V@W",
        b"foo\0bar@@V\xff",
    ] {
        assert_eq!(split_symver(text), scalar(text));
    }
    for padding in 0..32 {
        for len in [
            0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 31, 32, 63, 64, 255, 256, 257,
        ] {
            let mut bytes: Vec<u8> = (0..padding + len + 32)
                .map(|i| {
                    let b = (i * 73) as u8;
                    if b == b'@' { 0 } else { b }
                })
                .collect();
            assert_eq!(
                split_symver(&bytes[padding..padding + len]),
                scalar(&bytes[padding..padding + len])
            );
            for at in 0..len {
                bytes[padding + at] = b'@';
                for default in [false, true] {
                    let tail = bytes.get(padding + at + 1).copied();
                    if default && at + 1 < len {
                        bytes[padding + at + 1] = b'@';
                    }
                    let name = &bytes[padding..padding + len];
                    assert_eq!(
                        split_symver(name),
                        scalar(name),
                        "padding={padding} len={len} at={at}"
                    );
                    if let Some(tail) = tail {
                        bytes[padding + at + 1] = tail;
                    }
                }
                bytes[padding + at] = 0xff;
            }
        }
    }
}
