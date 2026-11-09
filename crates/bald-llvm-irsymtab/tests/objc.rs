use bald_llvm_irsymtab::bitstream::{has_objc_category, has_objc_or_swift};
use bald_test_support_bitcode::Writer;

fn record(body: &mut Writer, code: u64, values: &[u8]) {
    body.bits(3, 3);
    body.vbr(code, 6);
    body.vbr(values.len() as u64, 6);
    for &byte in values {
        body.vbr(u64::from(byte), 6);
    }
}

fn module(code: u64, section: &[u8]) -> Vec<u8> {
    let mut body = Writer::default();
    record(&mut body, 1, &[2]);
    record(&mut body, 2, b"arm64-apple-macos11");
    record(&mut body, code, section);
    body.end();
    let mut file = Writer::bitcode();
    file.block(8, &body.bytes);
    file.bytes
}

#[test]
fn category_prefixes_match_liblto_including_unused_section_names() {
    // LLVM18 accepts these modules without any GLOBALVAR records and reports
    // their unused matching SECTIONNAME records as categories too.
    for section in [
        b"__DATA,__objc_catlist".as_slice(),
        b"__DATA,__objc_catlist,regular,no_dead_strip",
        b"__DATA,__objc_catlist_extra",
        b"__OBJC,__category",
    ] {
        assert!(has_objc_category(&module(5, section)).unwrap());
        assert!(!has_objc_category(&module(16, section)).unwrap());
    }
    for section in [
        b"__DATA_CONST,__objc_catlist".as_slice(),
        b"__TEXT,__objc_catlist",
        b"__DATA,__objc_classlist",
        b"__DATA,__objc_nlcatlist",
        b"__OBJC,__class",
    ] {
        assert!(!has_objc_category(&module(5, section)).unwrap());
    }
}

#[test]
fn malformed_and_wrapped_modules_remain_bounded() {
    let bytes = module(5, b"__DATA,__objc_catlist");
    let mut wrapper = Vec::new();
    for word in [0x0b17_c0de_u32, 0, 20, bytes.len() as u32, 0x0100_000c] {
        wrapper.extend_from_slice(&word.to_le_bytes());
    }
    wrapper.extend_from_slice(&bytes);
    assert!(has_objc_category(&wrapper).unwrap());
    for length in 0..bytes.len() {
        assert!(!has_objc_category(&bytes[..length]).unwrap_or(false));
    }
}

#[test]
fn swift_metadata_is_retained_without_changing_the_category_query() {
    for section in [b"__TEXT,__swift5_types".as_slice(), b"__TEXT,__swift5_proto", b"__TEXT,__swift_custom"] {
        let bytes = module(5, section);
        assert!(!has_objc_category(&bytes).unwrap());
        assert!(has_objc_or_swift(&bytes).unwrap());
        assert!(!has_objc_or_swift(&module(16, section)).unwrap());
        let mut wrapped = Vec::new();
        for word in [0x0b17_c0de_u32, 0, 20, bytes.len() as u32, 0x0100_000c] {
            wrapped.extend_from_slice(&word.to_le_bytes());
        }
        wrapped.extend_from_slice(&bytes);
        assert!(has_objc_or_swift(&wrapped).unwrap());
    }
    for section in [b"__DATA,__swift5_types".as_slice(), b"__TEXT,__swif", b"__TEXT,__text"] {
        assert!(!has_objc_or_swift(&module(5, section)).unwrap());
    }
    assert!(has_objc_or_swift(&module(5, b"__DATA,__objc_catlist")).unwrap());
}
