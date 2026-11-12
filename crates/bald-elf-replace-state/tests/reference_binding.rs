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

#[test]
fn matching_old_strengthless_state_requires_a_full_link() {
    let state = State { generation: [37; 16], output_size: 12_345, ..State::default() };
    let mut old = state.encode();
    old[7] = 0x14;
    assert!(State::identifies(&old, &state.generation, state.output_size));
    assert!(State::decode(&old).is_none());
    let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let path = std::env::temp_dir().join(format!("bald-weak-reference-state-{}-{time}", std::process::id()));
    std::fs::write(&path, &old).unwrap();
    let admission = State::read_matching(&path, &state.generation, state.output_size);
    std::fs::remove_file(path).unwrap();
    assert!(admission.is_err(), "old absent strength is unknown, not known strong");
}
