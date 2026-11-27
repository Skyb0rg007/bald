use bald_wasm_binary::binary::{blob, section, uint};
use bald_wasm_sections::Sections;
use wasmparser::{Parser, Payload};

const HEADER: &[u8] = b"\0asm\x01\0\0\0";

fn reference(bytes: &[u8]) -> Result<Vec<(u8, Vec<u8>, usize)>, wasmparser::Error> {
    let mut sections = Vec::new();
    for item in Parser::new(0).parse_all(bytes) {
        if let Some((id, range)) = item?.as_section() {
            sections.push((id, range));
        }
    }
    Ok(sections
        .into_iter()
        .map(|(id, r)| (id, bytes[r.start as usize..r.end as usize].to_vec(), r.start as usize))
        .collect())
}
fn compare(bytes: &[u8]) {
    let expected = reference(bytes);
    let actual = Sections::new(bytes).and_then(|items| {
        items
            .map(|s| {
                let s = s?;
                Ok((s.id(), s.data().to_vec(), s.offset()))
            })
            .collect::<bald_wasm_sections::Result<Vec<_>>>()
    });
    assert_eq!(actual.is_ok(), expected.is_ok(), "{bytes:?}: {actual:?} vs {expected:?}");
    if let (Ok(a), Ok(b)) = (actual, expected) {
        assert_eq!(a, b);
    }
}
fn fixture(count: u32) -> Vec<u8> {
    let mut bytes = HEADER.to_vec();
    section(&mut bytes, 0, &[1, b'x', 0xff]);
    section(&mut bytes, 1, &[1, 0x60, 0, 0]);
    let mut functions = Vec::new();
    uint(&mut functions, count);
    functions.resize(functions.len() + count as usize, 0);
    section(&mut bytes, 3, &functions);
    let mut code = Vec::new();
    uint(&mut code, count);
    for i in 0..count {
        blob(&mut code, &vec![0xff; [0, 1, 2, 127, 128][i as usize % 5]]);
    }
    section(&mut bytes, 10, &code);
    section(&mut bytes, 0, &[1, b'y']);
    bytes
}
#[test]
fn framing_matches_upstream_for_mutations_and_truncations() {
    for count in [0, 1, 2, 127, 128, 1024] {
        let bytes = fixture(count);
        compare(&bytes);
        if count > 2 {
            continue;
        }
        for pos in 0..bytes.len() {
            compare(&bytes[..pos]);
            for byte in 0..=255 {
                let mut mutated = bytes.clone();
                mutated[pos] = byte;
                compare(&mutated);
            }
        }
    }
}
#[test]
fn section_order_counts_and_scalar_boundaries() {
    for first in 0..=127 {
        for second in 0..=127 {
            let mut bytes = HEADER.to_vec();
            section(&mut bytes, first, &[0]);
            section(&mut bytes, second, &[0]);
            compare(&bytes);
        }
    }
    for functions in [0, 1, 127, u32::MAX] {
        for code in [0, 1, 127, u32::MAX] {
            for data in [0, 1, 127, u32::MAX] {
                let mut bytes = HEADER.to_vec();
                let mut payload = Vec::new();
                uint(&mut payload, functions);
                section(&mut bytes, 3, &payload);
                payload.clear();
                uint(&mut payload, data);
                section(&mut bytes, 12, &payload);
                payload.clear();
                uint(&mut payload, code);
                section(&mut bytes, 10, &payload);
                compare(&bytes);
            }
        }
    }
    for tail in [
        &[0, 0][..],
        &[0, 1, 0xff],
        &[8, 2, 0, 0],
        &[12, 2, 0, 0],
        &[14, 0],
        &[128, 0],
        &[10, 2, 0, 0],
        &[10, 6, 0x80, 0x80, 0x80, 0x80, 0x10, 0],
    ] {
        let mut bytes = HEADER.to_vec();
        bytes.extend(tail);
        compare(&bytes);
    }
}
#[test]
fn custom_payloads_are_borrowed_and_errors_are_terminal() {
    let bytes = fixture(2);
    let custom = Sections::new(&bytes).unwrap().next().unwrap().unwrap().custom().unwrap();
    assert_eq!(custom.name(), "x");
    assert_eq!(custom.data(), &[0xff]);
    assert!(custom.data().as_ptr() >= bytes.as_ptr());
    assert!(custom.data().as_ptr() < bytes.as_ptr().wrapping_add(bytes.len()));
    let mut bad = Sections::new(b"\0asm\x01\0\0\0\x0c\x01\x01").unwrap();
    assert!(bad.next().unwrap().is_ok());
    assert!(bad.next().unwrap().is_err());
    assert!(bad.next().is_none());
    assert!(bad.next().is_none());
    let mut bad = Sections::new(b"\0asm\x01\0\0\0\xff").unwrap();
    assert!(bad.next().unwrap().is_err());
    assert!(bad.next().is_none());
    assert!(Sections::new(b"\0asm\x0d\0\x01\0").is_err());
}
#[test]
fn opaque_bodies_do_not_invoke_program_validation() {
    let bytes = fixture(2);
    assert!(wasmparser::Parser::new(0).parse_all(&bytes).all(|p| p.is_ok()));
    assert_eq!(
        Sections::new(&bytes)
            .unwrap()
            .filter_map(|s| {
                let s = s.unwrap();
                (s.id() == 10).then(|| s.count().unwrap())
            })
            .sum::<u32>(),
        2
    );
    assert_eq!(Parser::new(0).parse_all(&bytes).filter(|p| matches!(p, Ok(Payload::CodeSectionEntry(_)))).count(), 2);
}
#[test]
fn each_failure_reports_its_kind_and_offset() {
    use bald_wasm_sections::{Error, ErrorKind};
    fn first_error(bytes: &[u8]) -> Error {
        match Sections::new(bytes) {
            Err(error) => error,
            Ok(mut sections) => sections.find_map(Result::err).expect("an error"),
        }
    }
    let module = |sections: &[(u8, &[u8])]| {
        let mut bytes = HEADER.to_vec();
        for (id, data) in sections {
            section(&mut bytes, *id, data);
        }
        bytes
    };
    let cases: [(Vec<u8>, ErrorKind, usize); 15] = [
        (b"\0as".to_vec(), ErrorKind::Truncated, 0),
        (b"\0asm\x01".to_vec(), ErrorKind::Truncated, 0),
        (b"hello\n".to_vec(), ErrorKind::NotWasm, 0),
        (b"\x7fELF\x02\x01\x01\0".to_vec(), ErrorKind::NotWasm, 0),
        (b"\0asm\x0d\0\x01\0".to_vec(), ErrorKind::UnsupportedVersion, 0),
        ([HEADER, &[1, 5, 0]].concat(), ErrorKind::Truncated, 8),
        ([HEADER, &[1, 0xff, 0xff]].concat(), ErrorKind::Truncated, 8),
        ([HEADER, &[1, 0xff, 0xff, 0xff, 0xff, 0x7f]].concat(), ErrorKind::MalformedLeb128, 8),
        ([HEADER, &[1, 0x80, 0x80, 0x80, 0x80, 0x80, 0]].concat(), ErrorKind::MalformedLeb128, 8),
        ([HEADER, &[0x80, 0]].concat(), ErrorKind::MalformedSectionId(0x80), 8),
        (module(&[(0, &[1, 0xff])]), ErrorKind::MalformedName, 8),
        (module(&[(1, &[0]), (1, &[0])]), ErrorKind::OutOfOrderSection(1), 11),
        (module(&[(12, &[0, 0])]), ErrorKind::TrailingBytes, 8),
        (module(&[(3, &[1, 0]), (10, &[0])]), ErrorKind::FunctionCountMismatch, 12),
        (module(&[(3, &[1, 0])]), ErrorKind::FunctionCountMismatch, 12),
    ];
    for (bytes, kind, offset) in cases {
        let error = first_error(&bytes);
        assert_eq!((error.kind(), error.offset()), (kind, offset), "{bytes:?}: {error}");
    }
    let error = first_error(&module(&[(12, &[1]), (11, &[0])]));
    assert_eq!((error.kind(), error.offset()), (ErrorKind::DataCountMismatch, 11));
    assert_eq!(error.to_string(), "at offset 0xb: data count mismatch");
    let error = first_error(&module(&[(12, &[2])]));
    assert_eq!(error.kind(), ErrorKind::DataCountMismatch);
}
