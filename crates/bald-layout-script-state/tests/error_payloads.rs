use bald_layout_script_state::region_index;
use bald_script_sections::Sections;

#[test]
fn missing_memory_regions_keep_formatted_payloads_and_attached_contexts() {
    let error = region_index(&Sections::default(), &[], b"RAM").unwrap_err();
    let message = "linker script: no memory region `RAM`".to_owned();
    assert_eq!(error.to_string(), message);
    assert_eq!(error.downcast_ref::<String>(), Some(&message));
    assert!(error.source().is_none());
    let attached = error.context("placing .data");
    assert_eq!(attached.chain().count(), 2);
    assert_eq!(attached.downcast_ref::<String>(), Some(&message));
}
