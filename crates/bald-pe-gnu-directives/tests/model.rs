use bald_coff::CoffObject;
use bald_pe_gnu_directives::{exports, settings};

fn object(data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 60];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..12].copy_from_slice(&(60 + data.len() as u32).to_le_bytes());
    bytes[20..28].copy_from_slice(b".drectve");
    bytes[36..40].copy_from_slice(&(data.len() as u32).to_le_bytes());
    bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&0x00100a00u32.to_le_bytes());
    bytes.extend_from_slice(data);
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes
}

#[test]
fn gnu_exports_use_def_ordinal_rename_and_recovery_grammar() {
    for (text, name, ordinal, noname) in [
        (
            b" -export:foo @3 NONAME".as_slice(),
            b"foo".as_slice(),
            Some(3),
            true,
        ),
        (b" -export:foo,@3", b"foo", None, false),
        (b" -export:foo==bar", b"bar", None, false),
    ] {
        let data = object(text);
        let object = CoffObject::parse("test.obj", &data).unwrap();
        let parsed = exports(&object).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].table_name(), name);
        assert_eq!(parsed[0].ordinal, ordinal);
        assert_eq!(parsed[0].noname, noname);
        assert_eq!(parsed[0].target.as_slice(), b"foo");
    }
}

#[test]
fn image_settings_keep_commits_and_section_permissions_in_order() {
    let data =
        object(b" -stack 0x300000,0x5000 -heap 7340032,0x6000 -stack 0x400000 -attr .mydata READ");
    let object = CoffObject::parse("test.obj", &data).unwrap();
    let parsed = settings([&object]);
    assert_eq!(parsed.stack, Some((0x400000, Some(0x5000))));
    assert_eq!(parsed.heap, Some((7340032, Some(0x6000))));
    assert!(parsed.directives.is_empty());
    let data = self::object(b" /stack:0x800000 -stack:0x300000");
    let object = CoffObject::parse("test.obj", &data).unwrap();
    assert_eq!(settings([&object]).stack, Some((0, None)));
}

#[test]
fn partial_exports_keep_attributes_ordinals_and_renames() {
    for (text, ordinal, noname, listed) in [
        (
            b"-export:foo,NONAME,@3".as_slice(),
            None,
            true,
            b"foo".as_slice(),
        ),
        (b"-export:foo @3 @4", Some(3), false, b"foo"),
        (b"-export:foo @3 NONAME @4", Some(3), true, b"foo"),
        (b"-export:foo @3 ==bar NONAME", Some(3), false, b"bar"),
        (b"-export:foo @3 ==bar,@4", Some(3), false, b"bar"),
        (b"\0-export foo", None, false, b"foo"),
        (b"-export:foo\nbar", None, false, b"foo"),
    ] {
        let bytes = object(text);
        let obj = CoffObject::parse("test.obj", &bytes).unwrap();
        let requests = exports(&obj).unwrap();
        assert_eq!(requests.len(), 1, "{text:?}");
        assert_eq!(requests[0].ordinal, ordinal);
        assert_eq!(requests[0].noname, noname);
        assert_eq!(requests[0].table_name(), listed);
    }
    for text in [b"-export:foo @0".as_slice(), b"-export:foo @65536"] {
        let bytes = object(text);
        let obj = CoffObject::parse("test.obj", &bytes).unwrap();
        assert!(exports(&obj).is_err());
    }
}

#[test]
fn bfd_size_scanner_uses_c_prefixes_and_int_narrowing() {
    for (text, expected) in [
        (b"-stack:0x300000,0x5000".as_slice(), 0),
        (b"-stack\t0x300000", 0x300000),
        (b"garbage-stack0x2000", 8192),
        (b"-stack -1", u64::MAX),
        (b"-stack 0x100000000", 0),
        (b"-stack 0x80000000", 0xffff_ffff_8000_0000),
        (b"-attr .data R -stack +010", 8),
        (b"\0-stack 0x300000", 0x300000),
    ] {
        let bytes = object(text);
        let obj = CoffObject::parse("test.obj", &bytes).unwrap();
        assert_eq!(settings([&obj]).stack, Some((expected, None)), "{text:?}");
    }
}

#[test]
fn windows_producer_exports_keep_their_grammar_under_gnu_frontend() {
    for text in [
        b" /EXPORT:foo,@3,NONAME".as_slice(),
        b" /export:foo,@3,NONAME",
        b" -EXPORT:foo,@3,NONAME",
    ] {
        let bytes = object(text);
        let object = CoffObject::parse("windows.obj", &bytes).unwrap();
        let requests = exports(&object).unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].ordinal, Some(3));
        assert!(requests[0].noname);
        assert_eq!(object.export_directives(true).count(), 1);
    }
    let bytes = object(b"-export:foo,@3");
    let object = CoffObject::parse("gnu.obj", &bytes).unwrap();
    assert_eq!(object.export_directives(true).count(), 0);
    assert_eq!(object.export_directives(false).count(), 1);
    assert_eq!(exports(&object).unwrap()[0].ordinal, None);
}

#[test]
fn mixed_producer_directives_preserve_order_and_independent_grammars() {
    let bytes = object(b"-export:foo @3 NONAME /EXPORT:bar,@4 -export:baz @5");
    let object = CoffObject::parse("mixed.obj", &bytes).unwrap();
    let requests = exports(&object).unwrap();
    assert_eq!(
        requests.iter().map(|r| r.ordinal).collect::<Vec<_>>(),
        [Some(3), Some(4), Some(5)]
    );
    assert!(requests[0].noname);
    assert_eq!(requests[1].name.as_slice(), b"bar");
    assert_eq!(requests[2].name.as_slice(), b"baz");
}

fn sections(parts: &[&[u8]]) -> Vec<u8> {
    let base = 20 + 40 * parts.len();
    let mut bytes = vec![0; base];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&(parts.len() as u16).to_le_bytes());
    for (i, data) in parts.iter().enumerate() {
        let header = 20 + 40 * i;
        let offset = bytes.len() as u32;
        bytes[header..header + 8].copy_from_slice(b".drectve");
        bytes[header + 16..header + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        bytes[header + 20..header + 24].copy_from_slice(&offset.to_le_bytes());
        bytes[header + 36..header + 40].copy_from_slice(&0x00100a00u32.to_le_bytes());
        bytes.extend_from_slice(data);
    }
    let end = bytes.len() as u32;
    bytes[8..12].copy_from_slice(&end.to_le_bytes());
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes
}

#[test]
fn multiple_directive_sections_keep_all_settings_and_producer_order() {
    for tail in [b"".as_slice(), b" /EXPORT:windows,@5", b" -stack 0x400000"] {
        let bytes = sections(&[
            b"-stack 0x300000,0x5000 -heap 0x700000 -export:gnu @3",
            tail,
        ]);
        let object = CoffObject::parse("multiple.obj", &bytes).unwrap();
        assert_eq!(object.raw_directives().count(), 2);
        let model = settings([&object]);
        assert_eq!(model.heap, Some((0x700000, None)));
        assert_eq!(
            model.stack,
            Some((
                if tail.starts_with(b" -stack") {
                    0x400000
                } else {
                    0x300000
                },
                Some(0x5000)
            ))
        );
        let requests = exports(&object).unwrap();
        assert_eq!(requests[0].name.as_slice(), b"gnu");
        assert_eq!(requests[0].ordinal, Some(3));
        if tail.starts_with(b" /EXPORT") {
            assert_eq!(requests[1].name.as_slice(), b"windows");
            assert_eq!(requests[1].ordinal, Some(5));
        } else {
            assert_eq!(requests.len(), 1);
        }
    }
}

#[test]
fn overlapping_raw_sections_do_not_truncate_each_others_exports() {
    let raw = b"-export:foo=lib-export:bar";
    let mut bytes = sections(&[raw, b""]);
    let offset = raw
        .windows(8)
        .rposition(|part| part == b"-export:")
        .unwrap();
    let header = 60;
    bytes[header + 16..header + 20].copy_from_slice(&((raw.len() - offset) as u32).to_le_bytes());
    bytes[header + 20..header + 24].copy_from_slice(&((100 + offset) as u32).to_le_bytes());
    let object = CoffObject::parse("overlap.obj", &bytes).unwrap();
    let requests = exports(&object).unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].target.as_slice(), b"lib-export:bar");
    assert_eq!(requests[1].target.as_slice(), b"bar");
}
