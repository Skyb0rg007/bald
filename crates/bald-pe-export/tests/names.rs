use bald_pe_export::{Entry, plan, write};
use rustc_hash::FxHashMap;
fn entry(name: &str, ordinal: u16) -> Entry {
    Entry {
        name: name.into(),
        target: None,
        ordinal,
        noname: false,
        forwarder: None,
    }
}
#[test]
fn nul_in_export_name() {
    let mut e = entry("foo", 1);
    e.name = "foo\0bar".into();
    assert!(plan(&[e], "valid.dll").is_err());
}
#[test]
fn empty_export_name() {
    let mut e = entry("foo", 1);
    e.name.clear();
    assert!(plan(&[e], "valid.dll").is_err());
}
#[test]
fn nul_in_ordinal_only_target() {
    let mut e = entry("foo", 1);
    e.noname = true;
    e.name = "foo\0bar".into();
    assert!(plan(&[e], "valid.dll").is_err());
}
#[test]
fn nul_in_forwarder() {
    let mut e = entry("foo", 1);
    e.forwarder = Some("other.foo\0bar".into());
    assert!(plan(&[e], "valid.dll").is_err());
}
#[test]
fn empty_forwarder() {
    let mut e = entry("foo", 1);
    e.forwarder = Some(String::new().into());
    assert!(plan(&[e], "valid.dll").is_err());
}

#[test]
fn nul_in_dll_name() {
    assert!(plan(&[], "x.dll\0y.dll").is_err());
}
#[test]
fn empty_dll_name() {
    assert!(plan(&[], "").is_err());
}
#[test]
fn duplicate_export_names() {
    assert!(plan(&[entry("foo", 1), entry("foo", 2)], "x.dll").is_err());
}
#[test]
fn empty_exports_have_no_phantom_function() {
    let edata = plan(&[], "x.dll").unwrap();
    let bytes = write(&edata, 0x1000, &FxHashMap::default()).unwrap();
    assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(bytes[24..28].try_into().unwrap()), 0);
}
#[test]
fn ordinal_only_exports_can_share_a_target() {
    let mut a = entry("foo", 1);
    a.noname = true;
    let mut b = entry("foo", 2);
    b.noname = true;
    assert!(plan(&[a, b], "x.dll").is_ok());
}
