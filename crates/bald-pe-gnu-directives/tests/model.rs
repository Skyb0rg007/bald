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
