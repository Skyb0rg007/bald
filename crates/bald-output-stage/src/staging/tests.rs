use super::*;
#[test]
fn reuse_policy_belongs_to_one_staging_owner() {
    let (first, second) = (Staging::default(), Staging::default());
    second.reuse_in_place_only_when_unused();
    assert!(second.0.only_when_unused.load(Ordering::Relaxed));
    assert!(!first.0.only_when_unused.load(Ordering::Relaxed));
}
