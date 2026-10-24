use super::source_path;

fn offset(bytes: &mut Vec<u8>, value: u64, wide: bool) {
    bytes.extend_from_slice(&value.to_le_bytes()[..if wide { 8 } else { 4 }]);
}

fn fixture(wide: bool, version: u16, kind: u8) -> Vec<u8> {
    let mut body = version.to_le_bytes().to_vec();
    if version == 5 {
        body.extend_from_slice(&[kind, 8]);
        offset(&mut body, 0, wide);
        match kind {
            4 | 5 => body.extend_from_slice(&123u64.to_le_bytes()),
            2 | 6 => {
                body.extend_from_slice(&123u64.to_le_bytes());
                offset(&mut body, 0, wide);
            }
            _ => {}
        }
    } else {
        offset(&mut body, 0, wide);
        body.push(8);
    }
    body.push(1); // abbreviation code
    offset(&mut body, 0, wide); // producer strp: tests skipped offset width
    offset(&mut body, 9, wide); // name strp
    body.extend_from_slice(b"/source\0");
    let mut info = Vec::new();
    if wide {
        info.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    offset(&mut info, body.len() as u64, wide);
    info.extend_from_slice(&body);
    info
}

fn read(info: &[u8]) -> Option<String> {
    source_path(|section| match section {
        "__debug_info" => Some(info),
        "__debug_abbrev" => Some(&[1, 0x11, 0, 0x25, 0x0e, 3, 0x0e, 0x1b, 8, 0, 0, 0]),
        "__debug_str" => Some(b"producer\0owned.c\0"),
        _ => None,
    })
}

#[test]
fn unit_widths_versions_and_kinds_keep_source_ownership() {
    for wide in [false, true] {
        for version in 2..=5 {
            for kind in 1..=if version == 5 { 6 } else { 1 } {
                let info = fixture(wide, version, kind);
                let expected = if version == 5 && matches!(kind, 2 | 6) {
                    None
                } else {
                    Some("/source/owned.c")
                };
                assert_eq!(read(&info).as_deref(), expected);
                if expected.is_none() {
                    let mixed = [info.clone(), fixture(!wide, 4, 1)].concat();
                    assert_eq!(read(&mixed).as_deref(), Some("/source/owned.c"));
                }
                // Every truncation is safe, including variant-specific fields.
                for end in 0..info.len() {
                    assert_eq!(
                        read(&info[..end]),
                        None,
                        "wide={wide} v={version} kind={kind} end={end}"
                    );
                }
                // A short declared unit may not read a following unit's bytes.
                let mut short = info.clone();
                let start = if wide { 4 } else { 0 };
                short[start] = 2;
                short[start + 1..start + if wide { 8 } else { 4 }].fill(0);
                assert_eq!(read(&short), None);
            }
        }
    }
}

#[test]
fn indexed_source_uses_its_own_contribution_even_when_base_follows_name() {
    for wide in [false, true] {
        let table = |entry| {
            let mut body = vec![5, 0, 0, 0];
            offset(&mut body, entry, wide);
            let mut contribution = Vec::new();
            if wide {
                contribution.extend_from_slice(&u32::MAX.to_le_bytes());
            }
            offset(&mut contribution, body.len() as u64, wide);
            contribution.extend_from_slice(&body);
            contribution
        };
        let first = table(0);
        let base = first.len() + if wide { 16 } else { 8 };
        let offsets = [first, table(8)].concat();
        let mut body = vec![5, 0, 1, 8];
        offset(&mut body, 0, wide);
        body.extend_from_slice(&[1, 0]); // abbrev 1, name strx1 index 0
        body.extend_from_slice(b"/source\0");
        offset(&mut body, base as u64, wide);
        let mut info = Vec::new();
        if wide {
            info.extend_from_slice(&u32::MAX.to_le_bytes());
        }
        offset(&mut info, body.len() as u64, wide);
        info.extend_from_slice(&body);
        let read = |info: &[u8]| {
            source_path(|section| match section {
                "__debug_info" => Some(info),
                "__debug_abbrev" => Some(&[1, 0x11, 0, 3, 0x25, 0x1b, 8, 0x72, 0x17, 0, 0, 0]),
                "__debug_str_offs" => Some(&offsets),
                "__debug_str" => Some(b"wrong.c\0owned.c\0"),
                _ => None,
            })
        };
        assert_eq!(read(&info).as_deref(), Some("/source/owned.c"));
        assert_eq!(
            super::indexed_string(
                super::indexed_table(&offsets, Some(base as u64)).unwrap(),
                b"wrong.c\0owned.c\0",
                1
            ),
            None
        );
    }
}
