use bald_pe_incr_model::{ObjectDetail, ObjectState, OutputState, Pinned, Resolved, SectionState};
use bald_pe_incr_state::state::{PATCHED, State, name_key};

fn fixture() -> State<'static> {
    State {
        binding_root: [0; 16],
        pseudo: None,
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
        roots: None,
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
        ]
        .into(),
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
                private_weak: false,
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
                private_weak: false,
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
        guid_imports_updated: false,
        guid_imports: Some(vec![
            0x8664u16.to_le_bytes().to_vec(),
            b"dll".to_vec(),
            b"name".to_vec(),
            b"name".to_vec(),
            1u16.to_le_bytes().to_vec(),
            1u16.to_le_bytes().to_vec(),
            0u16.to_le_bytes().to_vec(),
        ]),
        owners: Default::default(),
        placed_owners: Vec::new(),
    }
}

#[test]
fn weak_value_updates_keep_archive_provider_role_even_at_equal_values() {
    let mut state = fixture();
    state.weak_defaults = vec![17];
    state.names = vec![(17, Resolved::Absolute(0))].into();
    state.add_weak(17, Resolved::Absolute(7));
    assert!(state.weak_default(17));
    let bytes = state.encode();
    let mut current = State::decode(&bytes).unwrap();
    assert_eq!(current.resolve_key(17), Some(Resolved::Absolute(7)));
    assert!(current.weak_default(17));
    current.add(17, Resolved::Absolute(7));
    assert!(!current.weak_default(17));
    let direct = current.encode();
    assert!(!State::decode(&direct).unwrap().weak_default(17));
    current.add_weak(17, Resolved::Absolute(7));
    assert!(current.weak_default(17));
}

#[test]
fn optional_private_weak_presence_shares_the_existing_owner_flags() {
    let mut state = fixture();
    state.objects[0].private_weak = true;
    let bytes = state.encode();
    let current = State::decode(&bytes).unwrap();
    assert!(current.objects[0].private_weak);
    assert!(current.objects[0].has_directives);
    assert!(!current.objects[1].private_weak);
    for magic in [b"BPEINC11", b"BPEINC12"] {
        let mut old = bytes.clone();
        old[..8].copy_from_slice(magic);
        assert!(State::decode(&old).is_none());
    }
}

#[test]
fn state_round_trips() {
    let state = fixture();
    let encoded = state.encode();
    for magic in [b"BPEINCRK", b"BPEINCRX", b"BPEINCRY", b"BPEINCRZ"] {
        let mut old_format = encoded.clone();
        old_format[..8].copy_from_slice(magic);
        assert!(State::decode(&old_format).is_none());
    }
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
fn root_updates_without_an_owning_directory_are_rejected() {
    use bald_pe_incr_roots::{Action, Root, Roots};
    for update in 0..3 {
        let mut state = fixture();
        let mut roots = Roots::record(
            [Root {
                key: 1,
                action: Action::Entry,
            }]
            .into_iter(),
        );
        match update {
            0 => roots.suppress(1, true),
            1 => roots.set_boundary(1, 0, 0),
            _ => roots.set_private_size(1, 4),
        }
        state.roots = Some(Box::new(roots));
        assert!(State::decode(&state.encode()).is_none());
    }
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
    state.names = vec![(1, Resolved::Address(0x1010))].into();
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
    state.names = vec![(1, Resolved::Address(0x1010))].into();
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

fn pseudo(owner: u32, output: u32, rva: u32, capacity: u32) -> Vec<u8> {
    let site = bald_pe_incr_pseudo_state::Site {
        import: 11,
        source: 12,
        section: 13,
        offset: 0,
        bits: 64,
        rva: 0x1010,
        ordinal: 0,
    };
    bald_pe_incr_pseudo_state::record(
        bald_pe_incr_pseudo_state::Table {
            output,
            rva,
            used: 1,
            capacity,
        },
        [91, 92],
        127,
        &std::collections::BTreeMap::from([(owner, vec![site])]),
    )
    .unwrap()
}

#[test]
fn pseudo_state_is_optional_checked_and_published_in_the_mutable_tail() {
    let mut state = fixture();
    let ordinary = state.encode();
    assert_eq!(&ordinary[..8], b"BPEINC13");
    state.pseudo = Some(pseudo(0, 0, 0x1800, 3));
    let encoded = state.encode();
    assert_eq!(&encoded[..8], b"BPEINC14");
    assert_eq!(
        &encoded[8..ordinary.len() - 2],
        &ordinary[8..ordinary.len() - 2]
    );
    // The optional GUID mode and optional binding root terminate both tails.
    assert_eq!(
        &encoded[encoded.len() - 2..],
        &ordinary[ordinary.len() - 2..]
    );
    assert_eq!(State::recorded_generation(&encoded), Some(state.generation));
    assert_eq!(State::recorded_revision(&encoded), Some(state.revision));
    let mut decoded = State::decode(&encoded).unwrap();
    assert_eq!(decoded.encode(), encoded);
    decoded.pseudo = Some(pseudo(1, 0, 0x2000, 7));
    let (at, tail) = decoded.tail();
    let mut updated = encoded[..at].to_vec();
    updated.extend(tail);
    let again = State::decode(&updated).unwrap();
    assert_eq!(again.pseudo, decoded.pseudo);
    assert_eq!(again.encode(), decoded.encode());
    for bad in [
        pseudo(2, 0, 0x1800, 1),
        pseudo(0, 1, 0x1800, 1),
        pseudo(0, 0, 0x0fff, 1),
        pseudo(0, 0, 0x3ffc, 1),
    ] {
        state.pseudo = Some(bad);
        assert!(State::decode(&state.encode()).is_none());
    }
    for len in ordinary.len()..encoded.len() {
        assert!(State::decode(&encoded[..len]).is_none());
    }
    let mut corrupt = encoded.clone();
    corrupt[ordinary.len() + 20] ^= 1;
    assert!(State::decode(&corrupt).is_none());
    let mut mislabeled = encoded;
    mislabeled[..8].copy_from_slice(b"BPEINC13");
    assert!(State::decode(&mislabeled).is_none());
    for magic in [
        b"BPEINC01",
        b"BPEINC02",
        b"BPEINC03",
        b"BPEINC04",
        b"BPEINC05",
        b"BPEINC06",
        b"BPEINC07",
        b"BPEINC08",
        b"BPEINC09",
        b"BPEINC10",
        b"BPEINCRT",
        b"BPEINCRU",
        b"BPEINCRV",
        b"BPEINCRR",
        b"BPEINCRS",
    ] {
        let mut stale = ordinary.clone();
        stale[..8].copy_from_slice(magic);
        assert!(State::decode(&stale).is_none());
    }
    assert!(State::decode(&ordinary).unwrap().pseudo.is_none());
}

#[test]
fn pseudo_pe32_container_keeps_generation_and_tail_offsets() {
    let mut state = fixture();
    state.machine = 0x14c;
    state.pseudo = Some(pseudo(0, 0, 0x1800, 2));
    let raw = state.encode();
    let packed = bald_pe_incr_container::pack(&raw, b"snapshot", None, 0).unwrap();
    assert_eq!(State::recorded_generation(&packed), Some(state.generation));
    assert_eq!(State::recorded_revision(&packed), Some(state.revision));
    let mut decoded = State::decode(&packed).unwrap();
    decoded.pseudo = Some(pseudo(1, 0, 0x1900, 4));
    let (at, tail) = decoded.tail();
    let mut updated = packed[..at].to_vec();
    updated.extend(tail);
    assert_eq!(State::decode(&updated).unwrap().pseudo, decoded.pseudo);
}

#[test]
fn partial_guid_import_records_are_rejected_before_reuse() {
    let mut state = fixture();
    let complete = state.guid_imports.clone().unwrap();
    assert_eq!(complete.len(), 7);
    for count in 1..14 {
        state.guid_imports = Some(complete.iter().cycle().take(count).cloned().collect());
        assert_eq!(State::decode(&state.encode()).is_some(), count == 7);
    }
    state.guid_imports = Some(Vec::new());
    assert!(State::decode(&state.encode()).is_some());
    state.guid_imports = Some(complete.iter().cycle().take(14).cloned().collect());
    assert!(State::decode(&state.encode()).is_some());
}

#[test]
fn current_guid_import_membership_is_atomic_with_the_mutable_tail() {
    let original = fixture().encode();
    let original_imports = State::decode(&original).unwrap().guid_imports.unwrap();
    let mut current = original.clone();
    for count in [0, 14, 7] {
        let mut state = State::decode(&current).unwrap();
        state.guid_imports = Some(
            original_imports
                .iter()
                .cycle()
                .take(count)
                .cloned()
                .collect(),
        );
        state.guid_imports_updated = true;
        let (at, tail) = state.tail();
        let mut next = original[..at].to_vec();
        next.extend_from_slice(&tail);
        let decoded = State::decode(&next).unwrap();
        assert!(decoded.guid_imports_updated);
        assert_eq!(decoded.guid_imports, state.guid_imports);
        assert_eq!(&next[..at], &original[..at]);
        // Removing even the complete override cannot expose an obsolete fixed
        // import list as current: this version requires its tail mode byte.
        for cut in 1..=tail.len() {
            assert!(State::decode(&next[..next.len() - cut]).is_none());
        }
        current = next;
    }
}

#[test]
fn old_import_roles_are_not_reused() {
    for magic in [
        b"BPEINCRR",
        b"BPEINCRS",
        b"BPEINCRT",
        b"BPEINCRU",
        b"BPEINCRV",
    ] {
        let mut bytes = fixture().encode();
        bytes[..8].copy_from_slice(magic);
        assert!(State::decode(&bytes).is_none());
    }
}

#[test]
fn binding_roots_are_atomic_tail_updates_with_checked_optional_records() {
    let original = fixture().encode();
    let mut current = original.clone();
    for root in [[7; 16], [8; 16], [0; 16], [7; 16]] {
        let mut state = State::decode(&current).unwrap();
        state.binding_root = root;
        let (at, tail) = state.tail();
        let mut next = original[..at].to_vec();
        next.extend_from_slice(&tail);
        assert_eq!(State::decode(&next).unwrap().binding_root, root);
        assert_eq!(&next[..at], &original[..at]);
        assert!(State::decode(&next[..next.len() - 1]).is_none());
        let flag = next.len() - if root == [0; 16] { 1 } else { 17 };
        let mut malformed = next.clone();
        malformed[flag] = 2;
        assert!(State::decode(&malformed).is_none());
        if root != [0; 16] {
            malformed = next.clone();
            malformed[flag + 1..].fill(0);
            assert!(State::decode(&malformed).is_none());
        }
        current = next;
    }
}
