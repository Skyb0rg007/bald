use bald_elf_replace_state::{Object, State, undefined_names};

#[test]
fn reference_order_and_weak_subset_survive_recording_and_codec() {
    let symbols = [(b"strong".as_slice(), false), (b"weak".as_slice(), true), (b"another".as_slice(), false)];
    let (undefined, weak_undefined) = undefined_names(symbols.into_iter());
    assert_eq!(undefined, [b"strong".to_vec(), b"weak".to_vec(), b"another".to_vec()]);
    assert_eq!(weak_undefined, [b"weak".to_vec()]);
    let state = State { objects: vec![Object { undefined, weak_undefined, ..Object::default() }], ..State::default() };
    assert_eq!(State::decode(&state.encode()), Some(state));
}
