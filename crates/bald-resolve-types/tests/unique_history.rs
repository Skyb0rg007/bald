use bald_resolve_types::UniqueState;

#[test]
fn inline_provenance_and_overflow_do_not_alias_absent_or_selected() {
    for file in [0, 1, 251, 252] {
        let state = UniqueState::lost(file);
        assert!(state.is_lost());
        assert_eq!(state.lost_file(), Some(file));
        assert_eq!(UniqueState::decode(state.encode()).lost_file(), Some(file));
    }
    for file in [253, 254, usize::MAX] {
        let state = UniqueState::lost(file);
        assert!(state.is_lost());
        assert!(state.lost_file().is_none());
        assert!(UniqueState::decode(state.encode()).is_lost());
    }
    assert!(!UniqueState::NONE.is_lost());
    assert!(!UniqueState::SELECTED.is_lost());
}
