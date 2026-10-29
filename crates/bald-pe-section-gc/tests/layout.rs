#[test]
fn absolute_payload_uses_existing_definition_storage() {
    println!(
        "GC definition bytes: {}",
        std::mem::size_of::<bald_pe_section_gc::gc::Definition>()
    );
    assert_eq!(
        std::mem::size_of::<bald_pe_section_gc::gc::Definition>(),
        16
    );
}
