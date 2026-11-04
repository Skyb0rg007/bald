use bald_ctf_link::{Input, merge, merge_with_usage};
use bald_ctf_read::read_with_usage;
use bald_ctf_relabel::{Changed, Outcome, Source, apply, finish, prepare};
use bald_ctf_types::{Binding, Container, Dictionary, Entry, Kind, Limits, Member, ReadContext, Type, TypeId};
use bald_ctf_write::{write, write_recording_names};

fn unit(tag: &[u8], label: &[u8], symbol: &[u8]) -> Container {
    Container {
        model: 2,
        entries: vec![Entry {
            name: b".ctf".to_vec(),
            dictionary: Dictionary {
                types: vec![
                    Type { name: b"int".to_vec(), root: true, kind: Kind::Integer { size: 4, encoding: 0x0100_0020 } },
                    Type {
                        name: tag.to_vec(),
                        root: true,
                        kind: Kind::Struct {
                            size: 4,
                            members: vec![Member { name: label.to_vec(), ty: TypeId(1), offset: 0 }],
                        },
                    },
                ],
                objects: vec![Binding { name: symbol.to_vec(), ty: TypeId(2) }],
                ..Dictionary::default()
            },
        }],
    }
}

fn inputs(containers: &[Container]) -> Vec<Input> {
    containers
        .iter()
        .enumerate()
        .map(|(index, container)| Input { name: format!("unit-{index}.o").into_bytes(), container: container.clone() })
        .collect()
}

fn fresh(containers: &[Container]) -> Vec<u8> {
    write(&merge(inputs(containers), Limits::default()).unwrap(), Limits::default()).unwrap()
}

type Captured = (Vec<u8>, Vec<Vec<u8>>, Vec<u8>);

fn captured(containers: &[Container]) -> Option<Captured> {
    let limits = Limits::default();
    let raw: Vec<_> = containers.iter().map(|container| write(container, limits).unwrap()).collect();
    let keys: Vec<_> = (0..containers.len()).map(|index| format!("unit-{index}.o")).collect();
    let sources: Vec<_> = containers
        .iter()
        .enumerate()
        .map(|(index, container)| Source {
            key: &keys[index],
            ctf: &raw[index],
            elf_strings: b"\0fixed\0",
            container,
            read_usage: read_with_usage(&raw[index], ReadContext::default(), limits).unwrap().1,
            metadata_name_bytes: 10,
            symbol_count: 2,
        })
        .collect();
    let prepared = prepare(&sources, limits).unwrap()?;
    let (merged, input_usage) = merge_with_usage(inputs(containers), limits).unwrap();
    let (output, projection) = write_recording_names(&merged, limits).unwrap();
    assert_eq!(output, write(&merged, limits).unwrap());
    let projection = projection?;
    let plan = finish(prepared, &merged, &output, &projection.slots, input_usage, projection.usage).unwrap()?;
    Some((plan, raw, output))
}

fn label(raw: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    assert_eq!(old.len(), new.len());
    let mut output = raw.to_vec();
    let start = 52 + u32::from_le_bytes(raw[44..48].try_into().unwrap()) as usize;
    let mut at = start;
    while at < raw.len() {
        let end = at + raw[at..].iter().position(|&byte| byte == 0).unwrap();
        if &raw[at..end] == old {
            output[at..end].copy_from_slice(new);
        }
        at = end + 1;
    }
    output
}

fn changed<'a>(key: &'a str, ctf: &'a [u8]) -> Changed<'a> {
    Changed { key, ctf: Some(ctf), elf_strings: b"\0fixed\0" }
}

fn bytes(outcome: Outcome) -> Vec<u8> {
    match outcome {
        Outcome::Bytes(bytes) => bytes,
        Outcome::Unchanged => panic!("expected metadata change"),
    }
}

#[test]
fn member_renames_match_fresh_canonical_serialization_across_sort_boundaries_and_reverts() {
    let original = vec![unit(b"gx", b"a", b"f"), unit(b"other", b"b", b"g")];
    let (plan, raw, mut output) = captured(&original).unwrap();
    for name in [b"q", b"A", b"z", b"a"] {
        let edit = label(&raw[0], b"a", name);
        output = bytes(apply(&plan, &output, &[changed("unit-0.o", &edit)], Limits::default()).unwrap().unwrap());
        let mut desired = original.clone();
        if let Kind::Struct { members, .. } = &mut desired[0].entries[0].dictionary.types[1].kind {
            members[0].name = name.to_vec();
        }
        assert_eq!(output, fresh(&desired));
    }
}

#[test]
fn multiple_sources_and_current_label_collisions_are_proved() {
    let original = vec![unit(b"gx", b"a", b"f"), unit(b"other", b"b", b"g")];
    let (plan, raw, output) = captured(&original).unwrap();
    let a = label(&raw[0], b"a", b"q");
    let b = label(&raw[1], b"b", b"r");
    let result = bytes(
        apply(&plan, &output, &[changed("unit-0.o", &a), changed("unit-1.o", &b)], Limits::default()).unwrap().unwrap(),
    );
    let desired = vec![unit(b"gx", b"q", b"f"), unit(b"other", b"r", b"g")];
    assert_eq!(result, fresh(&desired));
    let b_collision = label(&raw[1], b"b", b"q");
    assert!(apply(&plan, &result, &[changed("unit-1.o", &b_collision)], Limits::default()).unwrap().is_none());
    let reused = label(&raw[0], b"a", b"b");
    let reused = bytes(apply(&plan, &result, &[changed("unit-0.o", &reused)], Limits::default()).unwrap().unwrap());
    assert_eq!(reused, fresh(&[unit(b"gx", b"b", b"f"), unit(b"other", b"r", b"g")]));
    let fixed_collision = label(&raw[0], b"a", b"f");
    assert!(apply(&plan, &result, &[changed("unit-0.o", &fixed_collision)], Limits::default()).unwrap().is_none());
    assert!(matches!(
        apply(&plan, &output, &[changed("unit-0.o", &raw[0])], Limits::default()).unwrap(),
        Some(Outcome::Unchanged)
    ));
}

#[test]
fn complete_authoritative_sources_heal_current_bytes_and_partial_sources_still_validate_them() {
    let original = vec![unit(b"gx", b"a", b"f"), unit(b"other", b"b", b"g")];
    let (plan, raw, output) = captured(&original).unwrap();
    let a = label(&raw[0], b"a", b"q");
    let b = label(&raw[1], b"b", b"r");
    let desired = fresh(&[unit(b"gx", b"q", b"f"), unit(b"other", b"r", b"g")]);
    for corrupt in [vec![0; output.len()], label(&output, b"f", b"h")] {
        assert!(apply(&plan, &corrupt, &[changed("unit-0.o", &a)], Limits::default()).unwrap().is_none());
        let fixed = bytes(
            apply(&plan, &corrupt, &[changed("unit-0.o", &a), changed("unit-1.o", &b)], Limits::default())
                .unwrap()
                .unwrap(),
        );
        assert_eq!(fixed, desired);
    }
    assert!(matches!(
        apply(&plan, &desired, &[changed("unit-0.o", &a), changed("unit-1.o", &b)], Limits::default()).unwrap(),
        Some(Outcome::Unchanged)
    ));
    let reverted = bytes(
        apply(&plan, &desired, &[changed("unit-0.o", &raw[0]), changed("unit-1.o", &raw[1])], Limits::default())
            .unwrap()
            .unwrap(),
    );
    assert_eq!(reverted, output);
    let mut bad_context = changed("unit-0.o", &a);
    bad_context.elf_strings = b"\0changed\0";
    assert!(apply(&plan, &desired, &[bad_context, changed("unit-1.o", &b)], Limits::default()).unwrap().is_none());
}

#[test]
fn shared_tags_shared_labels_and_nonmember_roles_decline_specialization() {
    assert!(captured(&[unit(b"gx", b"a", b"f"), unit(b"gx", b"a", b"g")]).is_none());
    assert!(captured(&[unit(b"gx", b"a", b"f"), unit(b"other", b"a", b"g")]).is_none());
    assert!(captured(&[unit(b"", b"a", b"f")]).is_none());
    for role in 0..4 {
        let mut value = unit(b"gx", b"a", b"f");
        let dictionary = &mut value.entries[0].dictionary;
        match role {
            0 => dictionary.types[0].name = b"a".to_vec(),
            1 => dictionary.objects[0].name = b"a".to_vec(),
            2 => dictionary.cu_name = b"a".to_vec(),
            3 => dictionary.types.push(Type {
                name: b"e".to_vec(),
                root: true,
                kind: Kind::Enum {
                    size: 4,
                    values: vec![bald_ctf_types::Enumerator { name: b"a".to_vec(), value: 0 }],
                },
            }),
            _ => unreachable!(),
        }
        assert!(captured(&[value]).is_none());
    }
}

#[test]
fn structural_context_fixed_name_and_collision_changes_are_rejected() {
    let original = vec![unit(b"gx", b"a", b"f"), unit(b"other", b"b", b"g")];
    let (plan, raw, output) = captured(&original).unwrap();
    let mut structure = raw[0].clone();
    structure[40] ^= 1;
    let fixed = label(&raw[0], b"int", b"Int");
    let collision = label(&raw[0], b"a", b"f");
    let nul = label(&raw[0], b"a", b"\0");
    for edit in [&structure, &fixed, &collision, &nul] {
        assert!(apply(&plan, &output, &[changed("unit-0.o", edit)], Limits::default()).unwrap().is_none());
    }
    let edit = label(&raw[0], b"a", b"q");
    let bad_context = Changed { key: "unit-0.o", ctf: Some(&edit), elf_strings: b"\0other\0" };
    assert!(apply(&plan, &output, &[bad_context], Limits::default()).unwrap().is_none());
    let mut corrupt = output.clone();
    corrupt[40] ^= 1;
    assert!(apply(&plan, &corrupt, &[changed("unit-0.o", &edit)], Limits::default()).unwrap().is_none());
    let corrupt = label(&output, b"f", b"h");
    assert!(apply(&plan, &corrupt, &[changed("unit-0.o", &edit)], Limits::default()).unwrap().is_none());
    let unsorted = label(&output, b"a", b"q");
    assert!(apply(&plan, &unsorted, &[changed("unit-0.o", &edit)], Limits::default()).unwrap().is_none());
}

#[test]
fn truncated_plans_offsets_missing_metadata_and_all_lowered_budgets_decline() {
    let original = vec![unit(b"gx", b"a", b"f"), unit(b"other", b"b", b"g")];
    let (plan, raw, output) = captured(&original).unwrap();
    let edit = label(&raw[0], b"a", b"q");
    for end in 0..plan.len() {
        assert!(apply(&plan[..end], &output, &[changed("unit-0.o", &edit)], Limits::default()).is_err());
    }
    for offset in (48..72).step_by(4) {
        let mut damaged = plan.clone();
        damaged[offset..offset + 4].fill(0xff);
        assert!(apply(&damaged, &output, &[changed("unit-0.o", &edit)], Limits::default()).is_err());
    }
    for field in 0..5 {
        let mut limits = Limits::default();
        match field {
            0 => limits.max_bytes = 1,
            1 => limits.max_strings = 1,
            2 => limits.max_types = 1,
            3 => limits.max_references = 1,
            4 => limits.max_dictionaries = 1,
            _ => unreachable!(),
        }
        assert!(apply(&plan, &output, &[changed("unit-0.o", &edit)], limits).unwrap().is_none());
    }
    assert!(
        apply(&plan, &output, &[Changed { key: "unit-0.o", ctf: None, elf_strings: b"\0fixed\0" }], Limits::default())
            .unwrap()
            .is_none()
    );
    assert!(apply(&plan, &output, &[changed("new.o", &edit)], Limits::default()).unwrap().is_none());
}

#[test]
fn forward_and_by_value_dependents_remain_exactly_shared() {
    let first = unit(b"gx", b"a", b"f");
    let second = Container {
        model: 2,
        entries: vec![Entry {
            name: b".ctf".to_vec(),
            dictionary: Dictionary {
                types: vec![
                    Type { name: b"gx".to_vec(), root: true, kind: Kind::Forward { kind: 6 } },
                    Type { name: Vec::new(), root: false, kind: Kind::Pointer(TypeId(1)) },
                    Type {
                        name: b"holder".to_vec(),
                        root: true,
                        kind: Kind::Struct {
                            size: 16,
                            members: vec![
                                Member { name: b"b".to_vec(), ty: TypeId(1), offset: 0 },
                                Member { name: b"p".to_vec(), ty: TypeId(2), offset: 64 },
                            ],
                        },
                    },
                ],
                objects: vec![Binding { name: b"g".to_vec(), ty: TypeId(3) }],
                ..Dictionary::default()
            },
        }],
    };
    let original = vec![first, second];
    let (plan, raw, output) = captured(&original).unwrap();
    let edit = label(&raw[0], b"a", b"q");
    let actual = bytes(apply(&plan, &output, &[changed("unit-0.o", &edit)], Limits::default()).unwrap().unwrap());
    let mut desired = original;
    if let Kind::Struct { members, .. } = &mut desired[0].entries[0].dictionary.types[1].kind {
        members[0].name = b"q".to_vec();
    }
    assert_eq!(actual, fresh(&desired));
}

#[test]
fn prelinked_parent_forward_archives_keep_generic_bytes_and_decline_relabeling() {
    let parent = Dictionary {
        types: vec![
            Type { name: b"s".to_vec(), root: true, kind: Kind::Forward { kind: 6 } },
            Type { name: Vec::new(), root: false, kind: Kind::Pointer(TypeId(1)) },
        ],
        ..Dictionary::default()
    };
    let child = |size| Dictionary {
        parent: Some(b".ctf".to_vec()),
        types: vec![Type { name: b"s".to_vec(), root: true, kind: Kind::Struct { size, members: Vec::new() } }],
        objects: vec![Binding { name: format!("p{size}").into_bytes(), ty: TypeId(2) }],
        ..Dictionary::default()
    };
    let value = Container {
        model: 2,
        entries: vec![
            Entry { name: b".ctf".to_vec(), dictionary: parent },
            Entry { name: b"a.c".to_vec(), dictionary: child(4) },
            Entry { name: b"b.c".to_vec(), dictionary: child(8) },
        ],
    };
    assert!(captured(std::slice::from_ref(&value)).is_none());
    let limits = Limits::default();
    let expected = merge(inputs(std::slice::from_ref(&value)), limits).unwrap();
    let (actual, _) = merge_with_usage(inputs(&[value]), limits).unwrap();
    let (bytes, projection) = write_recording_names(&actual, limits).unwrap();
    assert!(projection.is_none());
    assert_eq!(bytes, write(&expected, limits).unwrap());
    assert_eq!(bytes, write(&merge(inputs(&[actual]), limits).unwrap(), limits).unwrap());
}

#[test]
fn duplicate_program_slots_and_malformed_current_name_offsets_are_rejected() {
    let original = vec![unit(b"gx", b"a", b"f"), unit(b"other", b"b", b"g")];
    let (plan, raw, output) = captured(&original).unwrap();
    let edit = label(&raw[0], b"a", b"q");
    let number = |at| u32::from_le_bytes(plan[at..at + 4].try_into().unwrap()) as usize;
    let slots = 72 + number(48) + number(56) + number(60) * 16;
    let mut duplicate = plan.clone();
    duplicate[slots + 8..slots + 12].copy_from_slice(&plan[slots..slots + 4]);
    assert!(apply(&duplicate, &output, &[changed("unit-0.o", &edit)], Limits::default()).is_err());
    let slot = u32::from_le_bytes(plan[slots..slots + 4].try_into().unwrap()) as usize;
    let mut malformed = output;
    malformed[slot..slot + 4].fill(0xff);
    assert!(apply(&plan, &malformed, &[changed("unit-0.o", &edit)], Limits::default()).unwrap().is_none());
}

#[test]
fn short_nested_source_blobs_and_unindexed_symbol_tables_decline_without_panics() {
    let original = vec![unit(b"gx", b"a", b"f"), unit(b"other", b"b", b"g")];
    let (plan, raw, output) = captured(&original).unwrap();
    let number = |bytes: &[u8], at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let mut at = 72 + number(&plan, 48) + number(&plan, 56) + number(&plan, 60) * 16 + number(&plan, 64) * 8;
    at += 4 + number(&plan, at); // Forbidden-name pool.
    at += 4 + number(&plan, at) * 8; // Forbidden-name entry offsets.
    at += 4 + number(&plan, at); // First source key.
    let end = at + 4 + number(&plan, at);
    for size in 0..4 {
        let mut damaged = plan[..at].to_vec();
        damaged.extend_from_slice(&(size as u32).to_le_bytes());
        damaged.extend_from_slice(&raw[0][..size]);
        damaged.extend_from_slice(&plan[end..]);
        assert!(apply(&damaged, &output, &[], Limits::default()).is_err());
    }
    let mut unindexed = raw[0].clone();
    let start = number(&unindexed, 28);
    let end = number(&unindexed, 32);
    let size = end - start;
    assert!(size > 0);
    unindexed.drain(52 + start..52 + end);
    for at in [32, 36, 40, 44] {
        let shifted = number(&unindexed, at) - size;
        unindexed[at..at + 4].copy_from_slice(&(shifted as u32).to_le_bytes());
    }
    let make = |ctf| Source {
        key: "unit-0.o",
        ctf,
        elf_strings: b"\0fixed\0",
        container: &original[0],
        read_usage: Default::default(),
        metadata_name_bytes: 0,
        symbol_count: 0,
    };
    assert!(prepare(&[make(&unindexed)], Limits::default()).unwrap().is_none());
    for size in 0..4 {
        assert!(prepare(&[make(&raw[0][..size])], Limits::default()).unwrap().is_none());
    }
}

fn captured_raw(raw: &[u8], context: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let limits = Limits::default();
    let (mut container, read_usage) =
        read_with_usage(raw, ReadContext { strings: Some(context), ..ReadContext::default() }, limits).unwrap();
    container.model = 2;
    let prepared = prepare(
        &[Source {
            key: "x.o",
            ctf: raw,
            elf_strings: context,
            container: &container,
            read_usage,
            metadata_name_bytes: 0,
            symbol_count: 0,
        }],
        limits,
    )
    .unwrap()?;
    let (merged, input_usage) = merge_with_usage(vec![Input { name: b"x.o".to_vec(), container }], limits).unwrap();
    let (output, projection) = write_recording_names(&merged, limits).unwrap();
    let projection = projection?;
    let plan = finish(prepared, &merged, &output, &projection.slots, input_usage, projection.usage).unwrap()?;
    Some((plan, output))
}

#[test]
fn external_and_suffix_member_references_cannot_be_hidden_by_unused_internal_strings() {
    let limits = Limits::default();
    let model = unit(b"gxa", b"a", b"f");
    let raw = write(&model, limits).unwrap();
    let number = |bytes: &[u8], at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let structure = 52 + number(&raw, 40) + 16;
    let member = structure + 12;
    let mut external = raw.clone();
    external[member..member + 4].copy_from_slice(&0x8000_0001u32.to_le_bytes());
    assert!(captured_raw(&external, b"\0a\0f\0").is_none());
    let mut suffix = raw;
    let reference = number(&suffix, structure) + 2; // The 'a' suffix of gxa.
    suffix[member..member + 4].copy_from_slice(&(reference as u32).to_le_bytes());
    assert!(captured_raw(&suffix, b"\0f\0").is_none());
}

#[test]
fn mutable_members_cannot_host_nonmember_or_other_member_suffix_references() {
    let limits = Limits::default();
    for member_suffix in [false, true] {
        let mut model = unit(b"gx", b"foobar", b"f");
        if member_suffix {
            if let Kind::Struct { size, members } = &mut model.entries[0].dictionary.types[1].kind {
                *size = 8;
                members.push(Member { name: b"bar".to_vec(), ty: TypeId(1), offset: 32 });
            }
        } else {
            model.entries[0].dictionary.types[0].name = b"bar".to_vec();
        }
        let mut raw = write(&model, limits).unwrap();
        let number = |at| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap()) as usize;
        let type_start = 52 + number(40);
        let strings = 52 + number(44);
        let whole = raw[strings..].windows(7).position(|bytes| bytes == b"foobar\0").unwrap();
        let reference = if member_suffix { type_start + 16 + 12 + 12 } else { type_start };
        raw[reference..reference + 4].copy_from_slice(&((whole + 3) as u32).to_le_bytes());
        // The writer's standalone unused 'bar' entry remains present. Its
        // presence cannot conceal the reference into mutable 'foobar'.
        let (original, _) = read_with_usage(&raw, ReadContext::default(), limits).unwrap();
        let edit = label(&raw, b"foobar", b"foobaz");
        let (edited, _) = read_with_usage(&edit, ReadContext::default(), limits).unwrap();
        if member_suffix {
            let Kind::Struct { members: before, .. } = &original.entries[0].dictionary.types[1].kind else {
                unreachable!()
            };
            let Kind::Struct { members: after, .. } = &edited.entries[0].dictionary.types[1].kind else {
                unreachable!()
            };
            assert_eq!(before[1].name, b"bar");
            assert_eq!(after[1].name, b"baz");
        } else {
            assert_eq!(original.entries[0].dictionary.types[0].name, b"bar");
            assert_eq!(edited.entries[0].dictionary.types[0].name, b"baz");
        }
        assert!(captured_raw(&raw, b"\0f\0").is_none());
    }
}

#[test]
fn unused_duplicate_internal_names_cannot_change_output_members() {
    let mut raw = write(&unit(b"gx", b"a", b"f"), Limits::default()).unwrap();
    let size = u32::from_le_bytes(raw[48..52].try_into().unwrap()) + 2;
    raw[48..52].copy_from_slice(&size.to_le_bytes());
    raw.extend_from_slice(b"a\0");
    let (plan, output) = captured_raw(&raw, b"\0f\0").unwrap();
    let mut edit = raw.clone();
    let at = edit.len() - 2;
    edit[at] = b'q';
    assert!(
        apply(&plan, &output, &[Changed { key: "x.o", ctf: Some(&edit), elf_strings: b"\0f\0" }], Limits::default())
            .unwrap()
            .is_none()
    );
    let edit = label(&raw, b"a", b"q");
    let actual = bytes(
        apply(&plan, &output, &[Changed { key: "x.o", ctf: Some(&edit), elf_strings: b"\0f\0" }], Limits::default())
            .unwrap()
            .unwrap(),
    );
    assert_eq!(actual, fresh(&[unit(b"gx", b"q", b"f")]));
}

#[test]
fn unused_input_names_of_reachable_lengths_remain_forbidden() {
    let mut raw = write(&unit(b"gx", b"a", b"f"), Limits::default()).unwrap();
    let extra = b"q\0long-unused-input-name\0";
    let size = u32::from_le_bytes(raw[48..52].try_into().unwrap()) + extra.len() as u32;
    raw[48..52].copy_from_slice(&size.to_le_bytes());
    raw.extend_from_slice(extra);
    let (plan, mut output) = captured_raw(&raw, b"\0f\0").unwrap();
    for replacement in [b"z", b"a"] {
        for forbidden in [b"q", b"f"] {
            let edit = label(&raw, b"a", forbidden);
            let change = Changed { key: "x.o", ctf: Some(&edit), elf_strings: b"\0f\0" };
            assert!(apply(&plan, &output, &[change], Limits::default()).unwrap().is_none());
        }
        let edit = label(&raw, b"a", replacement);
        let change = Changed { key: "x.o", ctf: Some(&edit), elf_strings: b"\0f\0" };
        output = bytes(apply(&plan, &output, &[change], Limits::default()).unwrap().unwrap());
        assert_eq!(output, fresh(&[unit(b"gx", replacement, b"f")]));
    }
}

#[test]
fn source_keys_and_new_merged_nonmember_names_are_fixed_roles() {
    let limits = Limits::default();
    let container = unit(b"gx", b"a", b"f");
    let raw = write(&container, limits).unwrap();
    let read_usage = read_with_usage(&raw, ReadContext::default(), limits).unwrap().1;
    let source = |key| Source {
        key,
        ctf: &raw,
        elf_strings: b"\0f\0",
        container: &container,
        read_usage,
        metadata_name_bytes: 0,
        symbol_count: 0,
    };
    assert!(prepare(&[source("a")], limits).unwrap().is_none());
    let prepared = prepare(&[source("x.o")], limits).unwrap().unwrap();
    let (mut merged, input_usage) =
        merge_with_usage(vec![Input { name: b"x.o".to_vec(), container: container.clone() }], limits).unwrap();
    // A future merger may synthesize another CU identity. It must never
    // inherit mutable-member ownership merely because it interns that value.
    merged.entries[0].dictionary.cu_name = b"a".to_vec();
    let (output, projection) = write_recording_names(&merged, limits).unwrap();
    let projection = projection.unwrap();
    assert!(finish(prepared, &merged, &output, &projection.slots, input_usage, projection.usage).unwrap().is_none());
}

#[test]
fn optional_proof_work_is_bounded_and_numeric_words_do_not_scan_unused_strings() {
    let limits = Limits::default();
    let make = |name: &[u8], count: usize| {
        let mut model = unit(b"gx", name, b"f");
        model.entries[0].dictionary.types[1].kind = Kind::Struct {
            size: count as u64 * 4,
            members: (0..count)
                .map(|index| Member { name: name.to_vec(), ty: TypeId(1), offset: index as u64 * 32 })
                .collect(),
        };
        model
    };
    let long = make(&vec![b'a'; 512], 128);
    let raw = write(&long, limits).unwrap();
    let read_usage = read_with_usage(&raw, ReadContext::default(), limits).unwrap().1;
    assert!(
        prepare(
            &[Source {
                key: "x.o",
                ctf: &raw,
                elf_strings: b"\0f\0",
                container: &long,
                read_usage,
                metadata_name_bytes: 0,
                symbol_count: 0
            }],
            limits
        )
        .unwrap()
        .is_none()
    );

    let model = make(b"a", 1000);
    let (mut raw, projection) = write_recording_names(&model, limits).unwrap();
    let projection = projection.unwrap();
    let start = 52 + u32::from_le_bytes(raw[44..48].try_into().unwrap()) as usize;
    // Numeric type ID1 now points at a long unused string. It is not a name
    // reference and must never trigger a repeated string scan.
    let mut unused = vec![b'z'; 2048];
    unused.push(0);
    let shift = unused.len() as u32;
    for at in projection.slots {
        let at = at as usize;
        let value = u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
        if value != 0 {
            raw[at..at + 4].copy_from_slice(&(value + shift).to_le_bytes());
        }
    }
    let size = u32::from_le_bytes(raw[48..52].try_into().unwrap()) + shift;
    raw[48..52].copy_from_slice(&size.to_le_bytes());
    raw.splice(start + 1..start + 1, unused);
    let read_usage = read_with_usage(&raw, ReadContext::default(), limits).unwrap().1;
    assert!(
        prepare(
            &[Source {
                key: "x.o",
                ctf: &raw,
                elf_strings: b"\0f\0",
                container: &model,
                read_usage,
                metadata_name_bytes: 0,
                symbol_count: 0
            }],
            limits
        )
        .unwrap()
        .is_some()
    );
}
