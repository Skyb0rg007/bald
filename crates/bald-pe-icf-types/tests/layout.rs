#[test]
fn absolute_payload_uses_existing_target_storage() {
    println!(
        "ICF target bytes: {}",
        std::mem::size_of::<bald_pe_icf_types::Target<'static>>()
    );
    assert_eq!(
        std::mem::size_of::<bald_pe_icf_types::Target<'static>>(),
        24
    );
}
