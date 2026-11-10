use bald_macho_chain_encoding::{Auth, Fixup, FixupKind, SegmentSpan};
use bald_macho_chained::build_for_target;

fn format(blob: &[u8]) -> u16 {
    let word = |at| u32::from_le_bytes(blob[at..at + 4].try_into().unwrap()) as usize;
    let starts = word(4);
    let segment = starts + word(starts + 4);
    u16::from_le_bytes(blob[segment + 6..segment + 8].try_into().unwrap())
}
fn slot(image: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(image[at..at + 8].try_into().unwrap())
}
#[test]
fn old_plain_format_encodes_a_virtual_address_instead_of_an_image_offset() {
    let segments = [SegmentSpan { offset: 0, size: 0x1000, file_offset: 0 }];
    for (base, expected_format, expected_target) in [(Some(0x1_0000_0000), 2, 0x1_0000_1234), (None, 6, 0x1234)] {
        let mut image = vec![0; 0x1000];
        let mut fixups = [Fixup { offset: 0, kind: FixupKind::Rebase { target: 0x1234 }, auth: None }];
        let blob = build_for_target(&mut image, &segments, &mut fixups, &[], 0x1000, false, base).unwrap();
        assert_eq!(format(&blob), expected_format);
        assert_eq!(slot(&image, 0), expected_target);
    }
}
#[test]
fn old_arm64e_keeps_authenticated_offsets_but_unauthenticated_virtual_addresses() {
    let segments = [SegmentSpan { offset: 0, size: 0x1000, file_offset: 0 }];
    let mut image = vec![0; 0x1000];
    let mut fixups = [
        Fixup { offset: 0, kind: FixupKind::Rebase { target: 0x1234 }, auth: None },
        Fixup { offset: 8, kind: FixupKind::Rebase { target: 0x5678 }, auth: Some(Auth::default()) },
    ];
    let blob = build_for_target(&mut image, &segments, &mut fixups, &[], 0x1000, true, Some(0x1_0000_0000)).unwrap();
    assert_eq!(format(&blob), 1);
    assert_eq!(slot(&image, 0) & 0x7ff_ffff_ffff, 0x1_0000_1234);
    assert_eq!(slot(&image, 8) & 0xffff_ffff, 0x5678);
    assert_ne!(slot(&image, 8) >> 63, 0);
}
