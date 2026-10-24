use bald_pdb_incremental_edits::sections::Sections;
use bald_pdb_incremental_linker::linker_stream;
use bald_pdb_model::CoffGroup;

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn record(kind: u16, length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length.next_multiple_of(4)];
    let size = (bytes.len() - 2) as u16;
    bytes[..2].copy_from_slice(&size.to_le_bytes());
    bytes[2..4].copy_from_slice(&kind.to_le_bytes());
    bytes
}
fn section(number: u16, updated: bool) -> Vec<u8> {
    let mut bytes = record(0x1136, 24);
    bytes[4..6].copy_from_slice(&number.to_le_bytes());
    bytes[6] = 12;
    let n = u32::from(number);
    put32(
        &mut bytes,
        8,
        if updated {
            0x8000 + n * 0x1000
        } else {
            n * 0x1000
        },
    );
    put32(&mut bytes, 12, if updated { 0x777 + n } else { 256 });
    put32(
        &mut bytes,
        16,
        if updated {
            0x4000_0040 + n
        } else {
            0x6000_0020
        },
    );
    bytes[20..23].copy_from_slice(&[b'.', b's', b'0' + number as u8]);
    bytes
}
fn group(section: u16, name: &[u8], offset: u32, size: u32) -> Vec<u8> {
    let mut bytes = record(0x1137, 19 + name.len());
    put32(&mut bytes, 4, size);
    put32(&mut bytes, 8, 9);
    put32(&mut bytes, 12, offset);
    bytes[16..18].copy_from_slice(&section.to_le_bytes());
    bytes[18..18 + name.len()].copy_from_slice(name);
    bytes
}
fn stream(records: &[Vec<u8>]) -> (Vec<u8>, usize) {
    let mut bytes = vec![4, 0, 0, 0];
    for record in records {
        bytes.extend_from_slice(record);
    }
    let size = bytes.len();
    bytes.extend_from_slice(&[0x81, 0, 0xff, 0, 0x5a, 0x0d, 0]);
    (bytes, size)
}

#[test]
fn edits_preserve_opaque_records_and_match_independent_wire_bytes() {
    for payload in [0, 7, 4093] {
        let mut opaque = record(0x7abc, 4 + payload);
        for (i, byte) in opaque[4..].iter_mut().enumerate() {
            *byte = (i * 19) as u8;
        }
        for incoming in [0, 1, 16, 17, 64] {
            let groups: Vec<_> = (0..incoming)
                .map(|i| CoffGroup {
                    section: if i % 3 == 2 { 3 } else { 1 },
                    name: match i % 3 {
                        0 => b"g\xff".to_vec(),
                        1 => b"h".to_vec(),
                        _ => b"x".to_vec(),
                    },
                    characteristics: 9,
                    offset: 64 + i * 3,
                    size: 5,
                })
                .collect();
            for header_count in [0, 1, 3] {
                for resized in [false, true] {
                    let (old, size) = stream(&[
                        opaque.clone(),
                        section(1, false),
                        group(1, b"g\xff", 16, 32),
                        opaque.clone(),
                        section(2, false),
                        group(2, b"z", 8, 8),
                        opaque.clone(),
                    ]);
                    let mut headers = vec![0; header_count * 40];
                    for (i, header) in headers.as_chunks_mut::<40>().0.iter_mut().enumerate() {
                        let n = i as u32 + 1;
                        header[..3].copy_from_slice(&[b'.', b's', b'0' + n as u8]);
                        put32(header, 8, 0x777 + n);
                        put32(header, 12, 0x8000 + n * 0x1000);
                        put32(header, 36, 0x4000_0040 + n);
                    }
                    let span = |name: &[u8]| {
                        let matching: Vec<_> = groups.iter().filter(|g| g.name == name).collect();
                        matching
                            .iter()
                            .map(|g| g.offset)
                            .min()
                            .zip(matching.iter().map(|g| g.offset + g.size).max())
                    };
                    let old_end = if resized { 56 } else { 48 };
                    let end = span(b"g\xff").map_or(old_end, |(_, end)| end.max(old_end));
                    let mut expected = vec![
                        opaque.clone(),
                        section(1, header_count != 0),
                        group(1, b"g\xff", 16, end - 16),
                    ];
                    if let Some((start, end)) = span(b"h") {
                        expected.push(group(1, b"h", start, end - start));
                    }
                    expected.push(opaque.clone());
                    if header_count != 1 {
                        expected.extend([section(2, header_count != 0), group(2, b"z", 8, 8)]);
                    }
                    expected.push(opaque.clone());
                    if header_count == 3 {
                        expected.push(section(3, true));
                        if let Some((start, end)) = span(b"x") {
                            expected.push(group(3, b"x", start, end - start));
                        }
                    }
                    let (expected, expected_size) = stream(&expected);
                    let sizes = if resized {
                        vec![(1, 32, 16, 24)]
                    } else {
                        vec![]
                    };
                    let result = linker_stream(
                        &old,
                        size,
                        (header_count != 0).then_some(Sections {
                            headers: &headers,
                            names: &[],
                        }),
                        &sizes,
                        &groups,
                    )
                    .unwrap();
                    if expected == old {
                        assert!(result.is_none());
                    } else {
                        assert_eq!(
                            result,
                            Some((expected, expected_size as u32)),
                            "payload={payload} incoming={incoming} headers={header_count} resized={resized}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn malformed_record_boundaries_retain_diagnostics() {
    let cases: &[(&[u8], usize, &str)] = &[
        (&[4, 0, 0], 3, "truncated linker module"),
        (&[4, 0, 0, 0], 5, "truncated linker module"),
        (&[4, 0, 0, 0, 3], 5, "truncated CodeView u16"),
        (&[4, 0, 0, 0, 0, 0], 6, "invalid linker symbol"),
        (&[4, 0, 0, 0, 1, 0, 0], 7, "invalid linker symbol"),
        (&[4, 0, 0, 0, 7, 0, 0, 0], 8, "truncated linker symbol"),
    ];
    for &(bytes, size, message) in cases {
        assert_eq!(
            linker_stream(bytes, size, None, &[], &[])
                .unwrap_err()
                .to_string(),
            message
        );
    }
}
