use bald_pe_incr_container::{
    FileWrites, PSEUDO_STATE_MAGIC, STATE_MAGIC, View, pack, payload, recorded_pseudo,
};
fn state() -> Vec<u8> {
    let mut state = STATE_MAGIC.to_vec();
    state.extend_from_slice(&0u64.to_le_bytes());
    state.extend_from_slice(&0x14cu64.to_le_bytes());
    state.extend_from_slice(b"the state tail");
    state
}
fn apply(bytes: &mut [u8], writes: Vec<(u64, Vec<u8>)>) {
    for (at, data) in writes {
        let at = at as usize;
        bytes[at..at + data.len()].copy_from_slice(&data);
    }
}
#[test]
fn narrow_and_general_edits_preserve_the_state_and_count_extents() {
    let state = state();
    let mut bytes = pack(&state, b"old", Some(&[vec![2; 40], vec![3; 48]]), 19).unwrap();
    let view = View::parse(&bytes).unwrap();
    assert_eq!(payload(&bytes), Some((state.as_slice(), view.state_at)));
    assert_eq!(view.churn(), 19u64.to_le_bytes());
    let count_changes: [FileWrites; 2] = [
        (vec![(8, vec![9; 16]), (40, vec![7; 2])], 42),
        (vec![(8, vec![9; 16])], 48),
    ];
    let updates = view.update(Some(b"new"), Some(&count_changes)).unwrap();
    assert!(updates.spill.is_none());
    apply(&mut bytes, updates.writes);
    let view = View::parse(&bytes).unwrap();
    assert_eq!(view.snapshot(), Some(b"new".as_slice()));
    let counts = view.counts().unwrap();
    assert_eq!(&counts[0][40..], &[7, 7]);
    assert_eq!(&counts[1][8..24], &[9; 16]);
    let updates = view.update(None, None).unwrap();
    apply(&mut bytes, updates.writes);
    let view = View::parse(&bytes).unwrap();
    assert!(view.snapshot().is_none());
    assert_eq!(view.counts().unwrap()[0].len(), 42);
    assert_eq!(payload(&bytes).unwrap().0, state);
}
#[test]
fn growing_counts_spill_without_moving_or_copying_the_state() {
    let mut bytes = pack(&state(), b"old", Some(&[vec![2; 40], vec![3; 48]]), 0).unwrap();
    let view = View::parse(&bytes).unwrap();
    let changes = [
        (vec![(4500, vec![7; 4])], 5000),
        (vec![(8, vec![9; 16])], 48),
    ];
    let update = view.update(None, Some(&changes)).unwrap();
    let tables = update.spill.unwrap();
    assert_eq!(&tables[0][..40], &[2; 40]);
    assert_eq!(&tables[0][4500..4504], &[7; 4]);
    assert_eq!(&tables[1][8..24], &[9; 16]);
    apply(&mut bytes, update.writes);
    let view = View::parse(&bytes).unwrap();
    assert!(view.snapshot().is_none());
    assert!(view.counts().is_none());
    assert_eq!(payload(&bytes).unwrap().0, state());
}
#[test]
fn malformed_prefixes_and_out_of_bounds_count_edits_are_rejected() {
    let bytes = pack(&state(), b"old", Some(&[vec![2; 40], vec![3; 48]]), 0).unwrap();
    for (at, value) in [(8, usize::MAX), (16, usize::MAX), (24, 8192), (56, 4)] {
        let mut corrupt = bytes.clone();
        corrupt[at..at + 8].copy_from_slice(&(value as u64).to_le_bytes());
        assert!(payload(&corrupt).is_none(), "field {at}");
    }
    for len in 8..72 {
        assert!(payload(&bytes[..len]).is_none());
    }
    let view = View::parse(&bytes).unwrap();
    assert!(view.update(Some(b"different length"), None).is_none());
    let invalid = [(vec![(40, vec![1])], 40), (Vec::new(), 48)];
    assert!(view.update(None, Some(&invalid)).is_none());
}

#[test]
fn auto_import_capabilities_survive_raw_and_packed_state_publication() {
    for (magic, expected) in [(STATE_MAGIC, false), (PSEUDO_STATE_MAGIC, true)] {
        let mut raw = state();
        raw[..8].copy_from_slice(magic);
        assert_eq!(recorded_pseudo(&raw), Some(expected));
        let mut packed = pack(&raw, b"snapshot", None, 0).unwrap();
        assert_eq!(recorded_pseudo(&packed), Some(expected));
        packed[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(recorded_pseudo(&packed), None);
    }
}
