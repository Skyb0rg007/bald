use bald_input_script::CliScriptOrder;
use bald_input_script::opening::{Extraction, gc_roots};
#[test]
fn extern_gc_roots_do_not_promote_prior_weak_binding() {
    let opening = Extraction {
        externs: vec![("weak-before".into(), 1)],
        ..Default::default()
    };
    let order = Some(Box::new(CliScriptOrder {
        opening: Some(Box::new(opening)),
        ..Default::default()
    }));
    let (roots, force) = gc_roots(&order, vec!["explicit-root".into()], false);
    assert_eq!(roots, ["explicit-root", "weak-before"]);
    assert_eq!(force.unwrap(), ["explicit-root"]);
}
#[test]
fn ordinary_roots_keep_their_allocation_and_no_force_snapshot() {
    let roots = vec!["root".into()];
    let before = roots.as_ptr();
    let (roots, force) = gc_roots(&None, roots, false);
    assert_eq!(before, roots.as_ptr());
    assert!(force.is_none());
}
