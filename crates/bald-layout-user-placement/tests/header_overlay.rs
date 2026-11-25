use bald_address_domains::FileOffset;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;
use bald_layout_user_placement::check_pages;

fn segment(vaddr: u64, offset: u64, header: bool, size: u64) -> Segment {
    Segment {
        flags: if header { 4 } else { 5 },
        first: usize::from(header),
        last: 0,
        vaddr,
        paddr: vaddr,
        offset,
        filesz: size,
        memsz: size,
        align: 4096,
    }
}
fn output() -> OutputSection {
    OutputSection {
        offset: FileOffset::new(4096),
        ..bald_test_support_output_section::section(b".text", 6, 1, 16, 4, 0x40000000)
    }
}

#[test]
fn lld_payload_can_overlay_only_the_header_mapping() {
    let outputs = [output()];
    let order = [OutputSectionId::from_u32(0)];
    let pair = || [segment(0x40000000, 0, true, 0x158), segment(0x40000000, 4096, false, 16)];
    assert!(check_pages(&outputs, &order, &pair(), 4096, true).is_ok());
    assert!(check_pages(&outputs, &order, &pair(), 4096, false).is_err());
    // A header that extends beyond the first text section must not mask a
    // conflicting second payload mapping on the same page.
    let [header, text] = pair();
    let second = segment(0x40000010, 8192 + 16, false, 16);
    assert!(check_pages(&outputs, &order, &[header, text, second], 4096, true).is_err());
}

#[test]
fn an_unrelated_header_sized_mapping_is_not_exempt() {
    let other = segment(0x40000000, 4096, true, 0x158);
    let text = segment(0x40000000, 8192, true, 16);
    assert!(check_pages(&[], &[], &[other, text], 4096, true).is_err());
}
