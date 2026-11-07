use bald_ctf_link::{Input, merge};
use bald_ctf_types::{
    Binding, CHILD_BIT, Container, Dictionary, Entry, Enumerator, Kind, Limits, Member, Type, TypeId,
};

fn ty(name: &[u8], kind: Kind) -> Type {
    Type { name: name.to_vec(), root: true, kind }
}

fn unit(name: &[u8], dictionary: Dictionary) -> Input {
    Input {
        name: name.to_vec(),
        container: Container { model: 2, entries: vec![Entry { name: b".ctf".to_vec(), dictionary }] },
    }
}

fn definition(name: &[u8], size: u64) -> Input {
    unit(
        name,
        Dictionary {
            types: vec![
                ty(
                    if size == 4 { b"int" } else { b"long" },
                    Kind::Integer { size, encoding: 0x0100_0000 | (size as u32 * 8) },
                ),
                ty(
                    b"",
                    Kind::Struct { size, members: vec![Member { name: b"value".to_vec(), ty: TypeId(1), offset: 0 }] },
                ),
                ty(b"state_t", Kind::Typedef(TypeId(2))),
            ],
            objects: vec![Binding { name: name.to_vec(), ty: TypeId(3) }],
            ..Dictionary::default()
        },
    )
}

#[test]
fn ordinary_typedefs_share_the_most_common_definition_and_the_first_on_ties() {
    for (sizes, expected, shared) in [(vec![4, 8, 8], 8, 2), (vec![4, 8], 4, 1), (vec![8, 4], 8, 1)] {
        let input =
            sizes.iter().enumerate().map(|(index, &size)| definition(format!("s{index}").as_bytes(), size)).collect();
        let result = merge(input, Limits::default()).unwrap();
        let parent = &result.entries[0].dictionary;
        let alias = parent.types.iter().find(|ty| ty.name == b"state_t").unwrap();
        let Kind::Typedef(target) = alias.kind else { panic!() };
        assert!(matches!(parent.types[target.0 as usize - 1].kind, Kind::Struct { size, .. } if size == expected));
        assert_eq!(parent.objects.len(), shared);
        assert_eq!(
            result.entries[1..].iter().map(|entry| entry.dictionary.objects.len()).sum::<usize>(),
            sizes.len() - shared
        );
    }
}

fn functions(name: &[u8], size: u64) -> Input {
    unit(
        name,
        Dictionary {
            types: vec![
                ty(b"int", Kind::Integer { size: 4, encoding: 0x0100_0020 }),
                ty(
                    b"s",
                    Kind::Struct { size, members: vec![Member { name: b"value".to_vec(), ty: TypeId(1), offset: 0 }] },
                ),
                ty(b"", Kind::Function { returns: TypeId(2), args: vec![TypeId(1)], variadic: false }),
                ty(b"", Kind::Function { returns: TypeId(1), args: vec![TypeId(2), TypeId(0)], variadic: true }),
                ty(
                    b"box",
                    Kind::Struct { size, members: vec![Member { name: b"value".to_vec(), ty: TypeId(2), offset: 0 }] },
                ),
            ],
            functions: vec![
                Binding { name: [b"mk", name].concat(), ty: TypeId(3) },
                Binding { name: [b"get", name].concat(), ty: TypeId(4) },
            ],
            objects: vec![Binding { name: name.to_vec(), ty: TypeId(5) }],
            ..Dictionary::default()
        },
    )
}

#[test]
fn signatures_cite_nominal_tags_while_private_members_keep_concrete_layouts() {
    let output = merge(vec![functions(b"a", 4), functions(b"b", 8)], Limits::default()).unwrap();
    let parent = &output.entries[0].dictionary;
    assert_eq!(parent.functions.len(), 4);
    assert!(parent.objects.is_empty());
    assert!(parent.types.iter().any(|ty| ty.name == b"s" && ty.kind == Kind::Forward { kind: 6 }));
    assert!(!parent.types.iter().any(|ty| ty.name == b"box"));
    assert!(
        parent.types.iter().any(
            |ty| matches!(&ty.kind, Kind::Function { args, variadic: true, .. } if args.last() == Some(&TypeId(0)))
        )
    );
    for entry in &output.entries[1..] {
        let dictionary = &entry.dictionary;
        let box_type = dictionary.types.iter().find(|ty| ty.name == b"box").unwrap();
        let Kind::Struct { members, .. } = &box_type.kind else { panic!() };
        assert_ne!(members[0].ty.0 & CHILD_BIT, 0);
        let member_type = &dictionary.types[(members[0].ty.0 & !CHILD_BIT) as usize - 1];
        assert!(matches!(member_type.kind, Kind::Struct { .. }));
        assert_eq!(member_type.name, b"s");
        assert!(dictionary.types.iter().any(|ty| ty.name == b"s" && matches!(ty.kind, Kind::Struct { .. })));
    }
    let again = merge(vec![Input { name: b"again.o".to_vec(), container: output.clone() }], Limits::default()).unwrap();
    assert_eq!(again, output);
}

#[test]
fn a_shadowed_former_parent_typedef_stays_reachable_but_not_root_visible_in_the_child() {
    let parent = Dictionary {
        types: vec![
            ty(b"int", Kind::Integer { size: 4, encoding: 0x0100_0020 }),
            ty(b"long", Kind::Integer { size: 8, encoding: 0x0100_0040 }),
            ty(b"T", Kind::Typedef(TypeId(1))),
        ],
        objects: vec![Binding { name: b"t1".to_vec(), ty: TypeId(3) }],
        ..Dictionary::default()
    };
    let child = Dictionary {
        parent: Some(b".ctf".to_vec()),
        cu_name: b"b.c".to_vec(),
        types: vec![ty(b"T", Kind::Typedef(TypeId(2))), ty(b"", Kind::Pointer(TypeId(3)))],
        objects: vec![
            Binding { name: b"t2".to_vec(), ty: TypeId(CHILD_BIT | 1) },
            Binding { name: b"parent_pointer".to_vec(), ty: TypeId(CHILD_BIT | 2) },
        ],
        ..Dictionary::default()
    };
    let partial = Input {
        name: b"gnu.o".to_vec(),
        container: Container {
            model: 2,
            entries: vec![
                Entry { name: b".ctf".to_vec(), dictionary: parent },
                Entry { name: b"b.c".to_vec(), dictionary: child },
            ],
        },
    };
    let short = |name: &[u8]| {
        unit(
            name,
            Dictionary {
                types: vec![
                    ty(b"short", Kind::Integer { size: 2, encoding: 0x0100_0010 }),
                    ty(b"T", Kind::Typedef(TypeId(1))),
                ],
                objects: vec![Binding { name: name.to_vec(), ty: TypeId(2) }],
                ..Dictionary::default()
            },
        )
    };
    // The inherited pointer gives the former parent T a second citation.
    // Three short definitions make it lose, preserving this shadowing witness.
    let output = merge(vec![partial, short(b"c"), short(b"e"), short(b"f")], Limits::default()).unwrap();
    let child = &output.entries.iter().find(|entry| entry.dictionary.cu_name == b"b.c").unwrap().dictionary;
    assert_eq!(child.types.iter().filter(|ty| ty.name == b"T" && ty.root).count(), 1);
    assert!(child.types.iter().any(|ty| ty.name == b"T" && !ty.root));
    let binding = child.objects.iter().find(|binding| binding.name == b"t2").unwrap();
    let Kind::Typedef(target) = child.types[(binding.ty.0 & !CHILD_BIT) as usize - 1].kind else { panic!() };
    assert_eq!(output.entries[0].dictionary.types[target.0 as usize - 1].name, b"long");
}

#[test]
fn a_single_input_preserves_its_cu_name_in_the_shared_dictionary() {
    let mut original = definition(b"one.o", 4);
    original.container.entries[0].dictionary.cu_name = b"one.c".to_vec();
    let output = merge(vec![original], Limits::default()).unwrap();
    assert_eq!(output.entries.len(), 1);
    assert_eq!(output.entries[0].dictionary.cu_name, b"one.c");
    let again =
        merge(vec![Input { name: b"partial.o".to_vec(), container: output.clone() }], Limits::default()).unwrap();
    assert_eq!(again, output);
}

#[test]
fn union_function_citations_are_nominal_but_enum_function_arguments_keep_complete_definitions() {
    for is_enum in [false, true] {
        let inputs = [(b"a".as_slice(), 4), (b"b".as_slice(), 8)]
            .into_iter()
            .map(|(name, size)| {
                let mut source = functions(name, size);
                source.container.entries[0].dictionary.types[1].kind = if is_enum {
                    Kind::Enum { size, values: vec![Enumerator { name: b"V".to_vec(), value: size as i32 }] }
                } else {
                    Kind::Union { size, members: vec![Member { name: b"value".to_vec(), ty: TypeId(1), offset: 0 }] }
                };
                source
            })
            .collect();
        let output = merge(inputs, Limits::default()).unwrap();
        let parent = &output.entries[0].dictionary;
        if is_enum {
            assert!(parent.functions.is_empty());
            assert!(!parent.types.iter().any(|ty| matches!(ty.kind, Kind::Forward { kind: 8 })));
            assert!(output.entries[1..].iter().all(|entry| entry.dictionary.functions.len() == 2));
        } else {
            assert_eq!(parent.functions.len(), 4);
            assert!(parent.types.iter().any(|ty| ty.name == b"s" && ty.kind == Kind::Forward { kind: 7 }));
        }
    }
}

#[test]
fn recursive_typedef_arguments_terminate_when_other_functions_need_nominal_forwards() {
    let recursive = unit(
        b"cycle",
        Dictionary {
            types: vec![
                ty(b"X", Kind::Typedef(TypeId(2))),
                ty(b"Y", Kind::Typedef(TypeId(1))),
                ty(b"", Kind::Function { returns: TypeId(1), args: vec![], variadic: false }),
            ],
            functions: vec![Binding { name: b"cycle".to_vec(), ty: TypeId(3) }],
            ..Dictionary::default()
        },
    );
    let output = merge(vec![functions(b"a", 4), functions(b"b", 8), recursive], Limits::default()).unwrap();
    assert!(output.entries[0].dictionary.functions.iter().any(|binding| binding.name == b"cycle"));
    assert_eq!(output.entries[0].dictionary.types.iter().filter(|ty| ty.name == b"X" || ty.name == b"Y").count(), 2);
}

#[test]
fn nominal_typedefs_count_only_source_occurrences_for_ordinary_name_majorities() {
    let mut inputs = Vec::new();
    for (index, size) in [4, 8, 16].into_iter().enumerate() {
        inputs.push(unit(
            format!("node{index}").as_bytes(),
            Dictionary {
                types: vec![
                    ty(b"node", Kind::Struct { size, members: vec![] }),
                    ty(b"T", Kind::Typedef(TypeId(1))),
                    ty(b"", Kind::Pointer(TypeId(2))),
                ],
                objects: vec![Binding { name: format!("p{index}").into_bytes(), ty: TypeId(3) }],
                ..Dictionary::default()
            },
        ));
    }
    for name in [b"a", b"b", b"c", b"d"] {
        inputs.push(unit(
            name,
            Dictionary {
                types: vec![
                    ty(b"short", Kind::Integer { size: 2, encoding: 0x0100_0010 }),
                    ty(b"T", Kind::Typedef(TypeId(1))),
                ],
                objects: vec![Binding { name: name.to_vec(), ty: TypeId(2) }],
                ..Dictionary::default()
            },
        ));
    }
    let output = merge(inputs, Limits::default()).unwrap();
    let parent = &output.entries[0].dictionary;
    let alias = parent.types.iter().find(|ty| ty.name == b"T").unwrap();
    let Kind::Typedef(target) = alias.kind else { panic!() };
    assert_eq!(parent.types[target.0 as usize - 1].name, b"short");
    assert_eq!(parent.objects.len(), 4);
}

#[test]
fn conflicting_function_prototypes_vote_before_parent_eligibility_and_keep_first_on_ties() {
    for (private_shapes, named, parent_has_f) in [
        (vec![true, true, false], true, false),
        (vec![false, true, true], true, false),
        (vec![true, false], true, false),
        (vec![false, true], true, true),
        (vec![true, false, false], true, true),
        (vec![true, false], false, true),
        (vec![false, true], false, true),
    ] {
        let inputs = private_shapes
            .iter()
            .enumerate()
            .map(|(index, &private)| {
                unit(
                    format!("u{index}").as_bytes(),
                    Dictionary {
                        types: vec![
                            ty(b"int", Kind::Integer { size: 4, encoding: 0x0100_0020 }),
                            ty(
                                b"e",
                                Kind::Enum {
                                    size: 4,
                                    values: vec![Enumerator {
                                        name: if private { b"A".to_vec() } else { b"C".to_vec() },
                                        value: 8,
                                    }],
                                },
                            ),
                            ty(
                                if named { b"f" } else { b"" },
                                Kind::Function {
                                    returns: TypeId(if private { 2 } else { 1 }),
                                    args: vec![],
                                    variadic: false,
                                },
                            ),
                        ],
                        functions: vec![Binding { name: b"f".to_vec(), ty: TypeId(3) }],
                        ..Dictionary::default()
                    },
                )
            })
            .collect();
        let output = merge(inputs, Limits::default()).unwrap();
        assert_eq!(
            output.entries[0].dictionary.functions.iter().any(|binding| binding.name == b"f"),
            parent_has_f,
            "prototype privacy order {private_shapes:?}"
        );
        for (index, &private) in private_shapes.iter().enumerate() {
            let child = output
                .entries
                .iter()
                .find(|entry| entry.dictionary.cu_name == format!("u{index}").as_bytes())
                .expect("conflicting enum keeps its source child");
            assert_eq!(
                child.dictionary.functions.iter().any(|binding| binding.name == b"f"),
                private || !parent_has_f,
                "prototype privacy order {private_shapes:?}, unit {index}"
            );
        }
    }
}

#[test]
fn tied_named_function_prototypes_use_earlier_unbound_types_within_or_before_an_input() {
    let make = |name: &[u8], returns: Option<u32>, seed: bool| {
        let mut types = vec![
            ty(b"int", Kind::Integer { size: 4, encoding: 0x0100_0020 }),
            ty(b"long", Kind::Integer { size: 8, encoding: 0x0100_0040 }),
        ];
        let mut objects = Vec::new();
        if seed {
            types.push(ty(b"", Kind::Function { returns: TypeId(1), args: vec![TypeId(1)], variadic: false }));
            types.push(ty(b"", Kind::Pointer(TypeId(3))));
            objects.push(Binding { name: b"on_event".to_vec(), ty: TypeId(4) });
        }
        let functions = if let Some(returns) = returns {
            types.push(ty(
                b"lookup",
                Kind::Function { returns: TypeId(returns), args: vec![TypeId(1)], variadic: false },
            ));
            vec![Binding { name: b"lookup".to_vec(), ty: TypeId(types.len() as u32) }]
        } else {
            Vec::new()
        };
        unit(name, Dictionary { types, objects, functions, ..Dictionary::default() })
    };
    for (order, expected) in [
        (vec!["seed", "a", "b"], b"int".as_slice()),
        (vec!["a", "seed", "b"], b"long".as_slice()),
        (vec!["a", "b", "seed"], b"long".as_slice()),
        (vec!["seed", "b", "a"], b"int".as_slice()),
        (vec!["b", "seed", "a"], b"int".as_slice()),
        (vec!["b", "a", "seed"], b"int".as_slice()),
        (vec!["inline", "b"], b"int".as_slice()),
        (vec!["b", "inline"], b"int".as_slice()),
    ] {
        let input = order
            .iter()
            .map(|name| match *name {
                "seed" => make(b"seed.c", None, true),
                "a" => make(b"a.c", Some(2), false),
                "b" => make(b"b.c", Some(1), false),
                "inline" => make(b"a.c", Some(2), true),
                _ => unreachable!(),
            })
            .collect();
        let output = merge(input, Limits::default()).unwrap();
        let parent = &output.entries[0].dictionary;
        let binding = parent.functions.iter().find(|binding| binding.name == b"lookup").unwrap();
        let Kind::Function { returns, .. } = parent.types[binding.ty.0 as usize - 1].kind else { panic!() };
        assert_eq!(parent.types[returns.0 as usize - 1].name, expected, "input order {order:?}");
        assert_eq!(
            output.entries[1..]
                .iter()
                .flat_map(|entry| &entry.dictionary.functions)
                .filter(|binding| binding.name == b"lookup")
                .count(),
            1,
            "only the losing prototype stays in its source child, input order {order:?}"
        );
    }
}
