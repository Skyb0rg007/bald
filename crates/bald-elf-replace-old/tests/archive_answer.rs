use bald_elf_replace_old::archive_answer::check;
use rustc_hash::FxHashSet;
use std::cell::Cell;

#[test]
fn question_order_does_not_change_the_answer_but_a_new_generation_rechecks() {
    let calls = Cell::new(0);
    let proof = || {
        calls.set(calls.get() + 1);
        Err("archive selection changed".to_owned())
    };
    let expected = Err("archive selection changed".to_owned());
    assert_eq!(check([17; 16], &FxHashSet::from_iter([2, 1]), ["b.o", "a.o"].into_iter(), proof), expected);
    assert_eq!(calls.get(), 1);
    assert_eq!(check([17; 16], &FxHashSet::from_iter([1, 2]), ["a.o", "b.o"].into_iter(), proof), expected);
    assert_eq!(calls.get(), 1 + usize::from(cfg!(debug_assertions)));
    assert_eq!(check([18; 16], &FxHashSet::from_iter([1, 2]), ["a.o", "b.o"].into_iter(), proof), expected);
    assert_eq!(calls.get(), 2 + usize::from(cfg!(debug_assertions)));
}
