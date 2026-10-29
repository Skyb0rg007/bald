use bald_macho_atoms::Folds;
use bald_macho_ids::AtomId;
use bald_macho_live_state::LiveSections;

#[test]
fn selected_weak_body_cannot_fold_back_to_its_losing_copy() {
    let loser = AtomId::from_indices_unchecked(0, 0);
    let winner = AtomId::from_indices_unchecked(1, 0);
    for live in [
        None,
        Some(LiveSections::from_rows(&[vec![true], vec![true]])),
        Some(LiveSections::from_rows(&[vec![false], vec![false]])),
    ] {
        // ICF chose the physically earlier losing copy; symbol resolution
        // chose the later strong body. Weak redirects must not create a cycle.
        let mut folds = Folds::from_iter([(winner, loser)]);
        super::rehome_folds(&mut folds, live.as_ref(), &[(loser, winner)]);
        assert!(!folds.contains_key(&winner));
        assert_eq!(folds.get(&loser), Some(&winner));
    }
}
