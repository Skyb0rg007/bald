use bald_coff::CoffObject;
use bald_pe_command_symbols::{absolute_object, redirect, rewrite, wrap_renames};

fn put32(bytes: &mut [u8], at: usize, value: usize) {
    bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
}

// A BigObj with a normal section, a defined f, and an undefined f. Both
// rewriting paths must use the 56-byte header's actual table coordinates.
fn bigobj() -> Vec<u8> {
    let mut bytes = vec![0; 56 + 40 + 4 + 10 + 40 + 4];
    bytes[..8].copy_from_slice(&[0, 0, 255, 255, 2, 0, 100, 170]);
    bytes[12..28].copy_from_slice(&[
        0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc,
        0xb8,
    ]);
    put32(&mut bytes, 44, 1);
    put32(&mut bytes, 48, 110);
    put32(&mut bytes, 52, 2);
    bytes[56..61].copy_from_slice(b".text");
    for (at, value) in [(72, 4), (76, 96), (80, 100), (92, 0x60000020)] {
        put32(&mut bytes, at, value);
    }
    bytes[88..90].copy_from_slice(&1u16.to_le_bytes());
    bytes[108..110].copy_from_slice(&3u16.to_le_bytes());
    for at in [110, 130] {
        bytes[at] = b'f';
        bytes[at + 18] = 2;
    }
    put32(&mut bytes, 122, 1);
    put32(&mut bytes, 150, 4);
    bytes
}

#[test]
fn bigobj_wrap_uses_the_wide_header_and_preserves_definitions() {
    let rewritten = rewrite(&bigobj(), &wrap_renames(&["f".into()], false)).unwrap();
    let object = CoffObject::parse("wrap.obj", &rewritten).unwrap();
    assert_eq!(object.symbol_name(&object.symbols[0]), b"f");
    assert_eq!(object.symbol_name(&object.symbols[1]), b"__wrap_f");
}

#[test]
fn bigobj_lto_redirect_appends_a_symbol_and_retargets_the_call() {
    let rewritten = redirect::redirect_definitions(
        &bigobj(),
        &redirect::wrapped_definitions(&["f".into()], false),
    )
    .unwrap();
    let object = CoffObject::parse("redirect.obj", &rewritten).unwrap();
    assert_eq!(object.header.number_of_sections, 1);
    assert_eq!(object.header.number_of_symbols, 3);
    let relocation = object.relocs(0).next().unwrap();
    assert_eq!(
        object.symbol_name(&object.symbols[relocation.symbol.index()]),
        b"__wrap_f"
    );
}

#[test]
fn wrap_keeps_raw_data_after_the_string_table_at_its_original_offset() {
    let mut bytes = absolute_object(0x8664, &[("malloc".into(), 0)]).unwrap();
    bytes[32..34].fill(0); // undefined
    // Insert the section header before the existing tables.
    bytes.splice(20..20, [0; 40]);
    put32(&mut bytes, 8, 60);
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    let raw = bytes.len();
    bytes.extend_from_slice(b"retained");
    bytes[20..25].copy_from_slice(b".data");
    put32(&mut bytes, 36, 8);
    put32(&mut bytes, 40, raw);
    put32(&mut bytes, 56, 0xc0000040);
    let rewritten = rewrite(&bytes, &wrap_renames(&["malloc".into()], false)).unwrap();
    let object = CoffObject::parse("trailing.obj", &rewritten).unwrap();
    assert_eq!(object.symbol_name(&object.symbols[0]), b"__wrap_malloc");
    assert_eq!(object.section_data(&object.sections[0]), b"retained");
}

#[test]
fn malformed_auxiliary_counts_are_not_repaired_into_valid_objects() {
    for at in [129, 149] {
        let mut bytes = bigobj();
        bytes[at] = 255;
        assert!(rewrite(&bytes, &wrap_renames(&["f".into()], false)).is_none());
        assert!(
            redirect::redirect_definitions(
                &bytes,
                &redirect::wrapped_definitions(&["f".into()], false),
            )
            .is_none()
        );
    }
}

#[test]
fn redirect_preserves_trailing_payload_and_weak_auxiliary_identity() {
    let mut bytes = bigobj();
    // A weak external f with a fallback index of one, followed by its auxiliary.
    bytes.splice(130..130, [0; 20]);
    bytes[128] = 105;
    bytes[129] = 1;
    put32(&mut bytes, 130, 2);
    put32(&mut bytes, 134, 3);
    put32(&mut bytes, 52, 3);
    bytes.extend_from_slice(b"trailing sentinel");
    let rewritten = redirect::redirect_definitions(
        &bytes,
        &redirect::wrapped_definitions(&["f".into()], false),
    )
    .unwrap();
    assert_eq!(&rewritten[130..150], &bytes[130..150]);
    assert_eq!(&rewritten[174..191], b"trailing sentinel");
    let object = CoffObject::parse("weak.obj", &rewritten).unwrap();
    let relocation = object.relocs(0).next().unwrap();
    assert_eq!(
        object.symbol_name(&object.symbols[relocation.symbol.index()]),
        b"__wrap_f"
    );
}

#[test]
fn redirect_accepts_empty_string_tables_but_refuses_truncated_ones() {
    let wrapped = redirect::wrapped_definitions(&["f".into()], false);
    let mut bytes = bigobj();
    put32(&mut bytes, 150, 0);
    let rewritten = redirect::redirect_definitions(&bytes, &wrapped).unwrap();
    assert!(CoffObject::parse("empty.obj", &rewritten).is_ok());
    for size in [1, 2, 3, 5, 100] {
        put32(&mut bytes, 150, size);
        assert!(redirect::redirect_definitions(&bytes, &wrapped).is_none());
    }
}

#[test]
fn redirect_retargets_relocations_stored_after_the_original_tables() {
    let mut bytes = bigobj();
    let relocation = bytes[100..110].to_vec();
    let offset = bytes.len();
    bytes.extend_from_slice(&relocation);
    put32(&mut bytes, 80, offset);
    let rewritten = redirect::redirect_definitions(
        &bytes,
        &redirect::wrapped_definitions(&["f".into()], false),
    )
    .unwrap();
    let object = CoffObject::parse("trailing-relocations.obj", &rewritten).unwrap();
    let relocation = object.relocs(0).next().unwrap();
    assert_eq!(
        object.symbol_name(&object.symbols[relocation.symbol.index()]),
        b"__wrap_f"
    );
}
