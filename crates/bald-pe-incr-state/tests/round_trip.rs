use bald_pe_incr_model::{ObjectDetail, ObjectState, OutputState, Pinned, Resolved, SectionState};
use bald_pe_incr_state::state::{PATCHED, State, name_key};

fn fixture() -> State<'static> {
    State {
        revision: [0x53; 16],
        generation: [0; 16],
        overflow_users: Vec::new(),
        symbol_shapes: Vec::new(),
        symtab_policy: Vec::new(),
        machine: 0x8664,
        image_base: 0x1_4000_0000,
        code: bald_pe_incr_refs::CodeReferences {
            entry: vec![0x1234, 0x5678],
            retained: vec![0x9876],
            data_objects: vec![0],
        },
        image_hash: [7; 16],
        outputs: vec![OutputState {
            name: b".text".to_vec(),
            chars: 0x6000_0020,
            rva: 0x1000,
            file_off: 0x400,
            size: 0x3000,
            reserve: (0x2000, 0x3000),
            cursor: 0x2010,
        }],
        names: vec![
            (
                1,
                Resolved::Defined {
                    rva: 0x1010,
                    out: 0,
                },
            ),
            (2, Resolved::Absolute(5)),
            (3, Resolved::Address(0x5000)),
        ],
        archives: vec![("a.lib".into(), [1; 16])],
        indexes: vec![("a.lib".into(), [4; 16], vec![(5, 6), (7, 8)])],
        updated_indexes: Vec::new(),
        importable: bald_pe_write_plan::Importable {
            specs: vec![bald_pe_write_plan::ImportSpec {
                dll: "k.dll".into(),
                name: Some("F".into()),
                hint: 3,
                library: "k.lib".into(),
            }],
            names: vec![(9, 1)],
        },
        objects: vec![
            ObjectState {
                name: "a.lib(m.obj)".into(),
                digest: [2; 16],
                invariants: 0x1234,
                discarded_comdats: 0x5678,
                has_directives: true,
                section_flags: bald_pe_incr_refs::policy::section_flags(
                    [(0, 0x6000_0020), (1, 0xc000_0040)].into_iter(),
                ),
                detail: Some(ObjectDetail {
                    sections: vec![SectionState {
                        key: b".text\0#0".to_vec(),
                        out: 0,
                        off: 0x10,
                        len: 5,
                        capacity: 64,
                    }],
                    pinned: vec![Pinned {
                        key: name_key(b"f"),
                        rva: 0x1010,
                        thunk_room: 64,
                    }],
                    pdb_state: vec![9; 3],
                }),
                ranges: Vec::new(),
            },
            ObjectState {
                name: "b.obj".into(),
                digest: [3; 16],
                invariants: 0,
                discarded_comdats: 0,
                has_directives: false,
                section_flags: Default::default(),
                detail: None,
                ranges: vec![(0, 0x100, 0x40), (1, 8, 16)],
            },
        ],
        guard: None,
        ordered: None,
        tls_alignments: Vec::new(),
        dependent_load_flags: None,
        exports_all: true,
        pdata: Some((0, 24)),
        merges: vec![(b".CRT".to_vec(), 1)],
        groups: vec![b".rdata$reg".to_vec()],
        modules: 2,
        spare_used: 8,
        moved: Default::default(),
        vacated: Vec::new(),
        added: Vec::new(),
        used: vec![0b10],
        referenced: vec![(5, 1)],
        referencers: vec![(1, 0)],
        referencer_objects: vec![3],
        in_patch: Default::default(),
        rest_at: 0,
        rest_capacity: 0,
        stand_ins: vec![(7, 1)],
        kept_aliases: vec![(1, 9)],
        weak_defaults: vec![3],
        missing_entry: Some(11),
        local_imports: vec![(12, 0), (12, u32::MAX)],
        chain_names: vec![(4, 0, 1), (4, u32::MAX, 0)],
        exporters: vec![(1, vec![4, 6], None), (0, vec![8], Some(vec![2, 3]))],
        guid_imports: Some(vec![b"dll".to_vec()]),
        owners: Default::default(),
        placed_owners: Vec::new(),
    }
}

#[test]
fn state_round_trips() {
    let state = fixture();
    let encoded = state.encode();
    let mut old_format = encoded.clone();
    old_format[..8].copy_from_slice(b"BPEINCRK");
    assert!(State::decode(&old_format).is_none());
    let mut decoded = State::decode(&encoded).unwrap();
    assert_eq!(decoded.encode(), encoded);
    assert_eq!(State::recorded_revision(&encoded), Some(state.revision));
    assert_eq!(decoded.code, state.code);
    assert_eq!(decoded.objects[0].discarded_comdats, 0x5678);
    assert!(decoded.exports_all);
    assert_eq!(decoded.resolve(b"missing"), None,);
    // A patch's tail, spliced over the old one, decodes to its state.
    decoded.add(name_key(b"new"), Resolved::Address(0x40));
    decoded.outputs[0].cursor += 8;
    decoded.code.retained.push(0xabcd);
    decoded.guard = Some(Box::new(bald_pe_incr_synthetic::Guard::default()));
    let (at, tail) = decoded.tail();
    let mut spliced = encoded[..at].to_vec();
    spliced.extend_from_slice(&tail);
    let again = State::decode(&spliced).unwrap();
    assert_eq!(again.resolve(b"new"), Some(Resolved::Address(0x40)));
    assert_eq!(again.outputs[0].cursor, decoded.outputs[0].cursor);
    assert_eq!(again.guard, decoded.guard);
    assert_eq!(again.encode(), decoded.encode());
}

#[test]
fn compact_section_keys_preserve_fixed_position_in_state_and_patch_tails() {
    let mut state = fixture();
    let section = &mut state.objects[0].detail.as_mut().unwrap().sections[0];
    section.key = [b"\0c\x01".as_slice(), &[7; 16]].concat();
    let encoded = state.encode();
    for magic in [b"BPEINCRR", b"BPEINCRS", b"BPEINCRT", b"BPEINCRU"] {
        let mut previous = encoded.clone();
        previous[..8].copy_from_slice(magic);
        assert!(State::decode(&previous).is_none());
    }
    let key = &state.objects[0].detail.as_ref().unwrap().sections[0].key;
    let at = encoded
        .windows(key.len())
        .position(|bytes| bytes == key)
        .unwrap()
        + key.len();
    let mut malformed = encoded.clone();
    malformed[at..at + 8].copy_from_slice(&(1u64 << 32).to_le_bytes());
    assert!(State::decode(&malformed).is_none());
    let mut decoded = State::decode(&encoded).unwrap();
    assert!(bald_pe_incr_model::keys::fixed_position(
        &decoded.objects[0].detail.as_ref().unwrap().sections[0].key
    ));
    decoded.objects[0].detail.as_mut().unwrap().sections[0].key[2] = 0;
    let (at, tail) = decoded.tail();
    let mut spliced = encoded[..at].to_vec();
    spliced.extend_from_slice(&tail);
    let decoded = State::decode(&spliced).unwrap();
    assert!(!bald_pe_incr_model::keys::fixed_position(
        &decoded.objects[0].detail.as_ref().unwrap().sections[0].key
    ));
}

#[test]
fn many_users_can_retire_without_losing_roots_or_current_users() {
    let mut state = fixture();
    state.objects = (0..24).map(|_| fixture().objects.remove(1)).collect();
    state.names = vec![(1, Resolved::Address(0x1010))];
    state.used = vec![1];
    state.referenced.clear();
    state.referencers.clear();
    state.referencer_objects.clear();
    let users: Vec<u32> = (0..24).collect();
    state.overflow_users = bald_pe_incr_dependencies::encode(vec![(0, false, users.clone())]);
    let encoded = state.encode();
    let decoded = State::decode(&encoded).unwrap();
    assert_eq!(decoded.overflow_users, state.overflow_users);
    assert!(!decoded.movable(1));
    assert!(!state.movable(1));
    state.in_patch.extend(0..23);
    assert!(!state.movable(1));
    state.in_patch.insert(23);
    assert!(state.movable(1));
    // Retired original references disappear, but an unchanged patched user
    // with a current reference still pins the target.
    state.in_patch.remove(&23);
    state.referenced = vec![(PATCHED, 23)];
    assert!(state.movable(1));
    state.referenced.push((1, 23));
    assert!(!state.movable(1));
    state.in_patch.insert(23);
    assert!(state.movable(1));
    state.overflow_users = bald_pe_incr_dependencies::encode(vec![(0, true, users)]);
    assert!(!state.movable(1));
    state.overflow_users.truncate(17);
    assert!(!state.movable(1));
}

#[test]
fn few_users_also_retire_after_their_references_are_replaced() {
    let mut state = fixture();
    state.names = vec![(1, Resolved::Address(0x1010))];
    state.used = vec![1];
    state.referencers = vec![(0, 0)];
    state.referencer_objects = vec![0, 1];
    state.referenced.clear();
    state.in_patch.insert(0);
    assert!(!state.movable(1));
    state.referenced.push((PATCHED, 1));
    assert!(state.movable(1));
    state.referenced.push((1, 1));
    assert!(!state.movable(1));
}

#[test]
fn actual_current_pe32_state_remains_packable_and_round_trips() {
    let mut state = fixture();
    state.machine = 0x14c;
    state.generation = [0x53; 16];
    let bytes = state.encode();
    let packed = bald_pe_incr_container::pack(&bytes, b"snapshot", None, 0).unwrap();
    let decoded = State::decode(&packed).unwrap();
    assert_eq!(decoded.generation, state.generation);
    assert_eq!(decoded.machine, state.machine);
    assert_eq!(decoded.objects.len(), state.objects.len());
    let mut previous = bytes;
    previous[..8].copy_from_slice(b"BPEINCRK");
    assert!(bald_pe_incr_container::pack(&previous, b"snapshot", None, 0).is_none());
}

#[test]
fn loader_facts_preserve_full_width_flags_and_validate_provider_ownership() {
    let mut state = fixture();
    state.tls_alignments = vec![(0, 8192)];
    state.dependent_load_flags = Some(u16::MAX);
    let encoded = state.encode();
    let decoded = State::decode(&encoded).unwrap();
    assert_eq!(decoded.tls_alignments, state.tls_alignments);
    assert_eq!(decoded.dependent_load_flags, Some(u16::MAX));
    for providers in [vec![(0, 3)], vec![(0, 16), (0, 32)], vec![(u32::MAX, 16)]] {
        state.tls_alignments = providers;
        assert!(State::decode(&state.encode()).is_none());
    }
}

#[test]
fn old_import_roles_are_not_reused() {
    for magic in [b"BPEINCRR", b"BPEINCRS", b"BPEINCRT", b"BPEINCRU"] {
        let mut bytes = fixture().encode();
        bytes[..8].copy_from_slice(magic);
        assert!(State::decode(&bytes).is_none());
    }
}
