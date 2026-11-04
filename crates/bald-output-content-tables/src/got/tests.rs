use super::{local_origin_matches, selected_origin_matches, write_addresses, zero_tagged_addresses};
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{FileId, GlobalId, InputSymbolId, SymbolId};
use bald_resolve_types::Definition;

fn entry(global: u32, offset: u64) -> (GotEntry, u64) {
    (GotEntry::Addr(GotTarget::global(GlobalId::from_u32(global))), offset)
}

#[test]
fn fixed_words_preserve_prefix_and_full_tagged_pointer_bits() {
    let entries = [entry(0, 8), entry(1, 16)];
    let mut output = [0xa5; 32];
    let values = [0xff00_0000_0040_1010, 0x1234_5678_9abc_def0];
    assert!(
        write_addresses(&mut output, &entries, |target| {
            let GotTarget::Global(g) = target else { panic!("global fixture") };
            Ok(values[g.index()])
        })
        .unwrap()
    );
    assert_eq!(&output[..8], &[0xa5; 8]);
    assert_eq!(&output[8..16], &values[0].to_le_bytes());
    assert_eq!(&output[16..24], &values[1].to_le_bytes());
    assert_eq!(&output[24..], &[0xa5; 8]);
}

#[test]
fn rare_kinds_gaps_and_overlaps_retain_generic_writer() {
    for entries in
        [vec![entry(0, 0), (GotEntry::TlsLdIndex, 8)], vec![entry(0, 0), entry(1, 16)], vec![entry(0, 0), entry(1, 0)]]
    {
        let mut output = [0xa5; 24];
        assert!(!write_addresses(&mut output, &entries, |_| panic!("fallback must not resolve")).unwrap());
        assert_eq!(output, [0xa5; 24]);
    }
}

#[test]
fn malformed_ranges_fail_before_writing() {
    for entries in [vec![entry(0, 8)], vec![entry(0, u64::MAX - 7), entry(1, 0)]] {
        let mut output = [0xa5; 8];
        assert!(write_addresses(&mut output, &entries, |_| Ok(3)).is_err());
        assert!(super::address_slots(&mut output, entries[0].1, entries.len()).is_err());
        assert_eq!(output, [0xa5; 8]);
    }
}

#[test]
fn mixed_local_global_slots_share_fixed_word_writer() {
    let entries = [entry(0, 8), (GotEntry::Addr(GotTarget::Local(FileId::from_u32(1), SymbolId::from_u32(2))), 16)];
    let mut output = [0xa5; 32];
    assert!(
        write_addresses(&mut output, &entries, |target| Ok(match target {
            GotTarget::Global(_) => 0,
            GotTarget::Local(file, symbol) => (file.get() as u64) << 32 | symbol.get() as u64,
        }))
        .unwrap()
    );
    assert_eq!(&output[..8], &[0xa5; 8]);
    assert_eq!(&output[8..16], &[0; 8]);
    assert_eq!(&output[16..24], &0x1_0000_0002u64.to_le_bytes());
    assert_eq!(&output[24..], &[0xa5; 8]);
}

#[test]
fn tagged_local_zero_span_preserves_prefix_and_rejects_shape_or_origin_changes() {
    let file = FileId::from_u32(3);
    let ids = [InputSymbolId::new(file, SymbolId::from_u32(1)), InputSymbolId::new(file, SymbolId::from_u32(2))];
    let entries = [
        (GotEntry::Addr(GotTarget::Local(file, ids[0].sym)), 8),
        (GotEntry::Addr(GotTarget::Local(file, ids[1].sym)), 16),
    ];
    let matches = |target, origin| local_origin_matches(target, origin, file, 3);
    let mut output = [0xa5; 32];
    assert!(zero_tagged_addresses(&mut output, &entries, &ids, matches).unwrap());
    assert_eq!(&output[..8], &[0xa5; 8]);
    assert_eq!(&output[8..24], &[0; 16]);
    assert_eq!(&output[24..], &[0xa5; 8]);
    let foreign = [ids[0], InputSymbolId::new(FileId::from_u32(4), ids[1].sym)];
    for origins in [&ids[..1], &ids[..0], &foreign[..], &[ids[1], ids[0]][..]] {
        let mut output = [0xa5; 32];
        assert!(!zero_tagged_addresses(&mut output, &entries, origins, matches).unwrap());
        assert_eq!(output, [0xa5; 32]);
    }
    for second in [(GotEntry::TlsLdIndex, 16), (entries[1].0, 24), (entries[1].0, 8), (entry(1, 16).0, 16)] {
        let mut output = [0xa5; 32];
        assert!(!zero_tagged_addresses(&mut output, &[entries[0], second], &ids, matches).unwrap());
        assert_eq!(output, [0xa5; 32]);
    }
    assert!(!local_origin_matches(GotTarget::Local(file, ids[1].sym), ids[1], file, 2));
}

#[test]
fn tagged_globals_follow_selected_definitions_and_aliases_fall_back_unchanged() {
    let ids = [InputSymbolId::from_usize_unchecked(8, 4), InputSymbolId::from_usize_unchecked(9, 7)];
    let entries = [entry(0, 8), entry(1, 16)];
    for (definitions, expected) in [
        ([Definition::Section(ids[0]), Definition::Section(ids[1])], true),
        ([Definition::Section(ids[1]), Definition::Section(ids[1])], false),
        ([Definition::Section(ids[0]), Definition::WeakUndef], false),
    ] {
        let mut output = [0xa5; 32];
        assert_eq!(
            zero_tagged_addresses(&mut output, &entries, &ids, |target, origin| {
                let GotTarget::Global(global) = target else { return false };
                selected_origin_matches(definitions[global.index()], origin)
            })
            .unwrap(),
            expected
        );
        if expected {
            assert_eq!(&output[8..24], &[0; 16]);
        } else {
            assert_eq!(output, [0xa5; 32]);
        }
    }
}

#[test]
fn tagged_zero_span_rejects_ranges_before_writing() {
    let id = InputSymbolId::from_usize_unchecked(0, 0);
    for entries in [vec![entry(0, 8)], vec![entry(0, u64::MAX - 7), entry(1, 0)]] {
        let mut output = [0xa5; 8];
        let ids = vec![id; entries.len()];
        assert!(zero_tagged_addresses(&mut output, &entries, &ids, |_, _| true).is_err());
        assert_eq!(output, [0xa5; 8]);
    }
}
