//! Placement-target identities.

use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::GlobalId;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, PlacementTarget};
use bald_layout_types::{IPLT_ENTRY_SIZE, IpltSlotId, PLT_ENTRY_SIZE, PltSlotId};

#[test]
fn only_real_targets_expose_output_section_ids() {
    let section = OutputSectionId::from_u32(17);
    let target = PlacementTarget::from(section);

    assert_eq!(target.output_section(), Some(section));
    assert_eq!(target.output_index(), 17);
    assert_eq!(DROPPED.output_section(), None);
    assert_eq!(EH_FRAME_SEC.output_section(), None);
    assert_eq!(MERGE_SEC.output_section(), None);
}

#[test]
fn dynamic_stub_slots_scale_by_their_entry_size() {
    let plt = PltSlotId::from_u32(3);
    let iplt = IpltSlotId::from_u32(5);

    assert_eq!(plt.byte_offset(PLT_ENTRY_SIZE), 48);
    assert_eq!(iplt.byte_offset(IPLT_ENTRY_SIZE), 80);
}

#[test]
fn dynamic_stub_ids_reject_unrepresentable_values() {
    let overflow = u32::MAX as usize + 1;

    assert!(PltSlotId::try_from_usize(overflow).is_none());
    assert!(IpltSlotId::try_from_usize(overflow).is_none());
}

#[test]
fn global_got_offsets_report_niche_encoding_overflow() {
    let mut got = GotTable::new(bald_elf_types::Arch::X86_64);
    got.entries.push((GotEntry::Addr(GotTarget::Global(GlobalId::from_u32(0))), u32::MAX as u64));

    assert!(got.global_addr_offsets(1).is_none());
}
