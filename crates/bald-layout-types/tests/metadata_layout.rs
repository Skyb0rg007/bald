//! `MetadataLayout` pairs each metadata section with its value; the pairing
//! must not cost more than the split fields it replaced.

use bald_layout_merge_types::OutputSectionId;
use bald_layout_records::GnuProperty;
use bald_layout_types::MetadataLayout;

#[expect(dead_code)]
struct SplitMetadataLayout {
    build_id_sec: Option<OutputSectionId>,
    package_note_sec: Option<OutputSectionId>,
    memtag_note_sec: Option<OutputSectionId>,
    memtag_bits: u32,
    package_metadata: Option<String>,
    build_id: Option<bald_args_elf::BuildId>,
    gnu_property_sec: Option<OutputSectionId>,
    gnu_properties: Vec<GnuProperty>,
    riscv_attributes_sec: Option<OutputSectionId>,
    riscv_attributes: Option<Vec<u8>>,
    arm_attributes: Option<bald_arm_attributes::Summary>,
    landing_pads: bool,
    sframe_sec: Option<OutputSectionId>,
    sframe: Option<bald_sframe::Plan>,
}

#[test]
fn paired_metadata_does_not_expand_phase_state() {
    assert!(std::mem::size_of::<MetadataLayout>() <= std::mem::size_of::<SplitMetadataLayout>());
}

#[test]
fn byte_preserving_package_metadata_keeps_the_string_record_size() {
    use bald_layout_types::MetadataSection;
    assert_eq!(
        std::mem::size_of::<MetadataSection<String>>(),
        std::mem::size_of::<MetadataSection<Vec<u8>>>()
    );
}
