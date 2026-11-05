use bald_ctf_link::{Input, merge};
use bald_ctf_types::{Binding, CHILD_BIT, Container, Dictionary, Entry, Kind, Limits, Member, Type, TypeId};

fn ty(name: &[u8], kind: Kind) -> Type {
    Type { name: name.to_vec(), root: true, kind }
}

fn input(name: &[u8], dictionary: Dictionary) -> Input {
    Input {
        name: name.to_vec(),
        container: Container { model: 2, entries: vec![Entry { name: b".ctf".to_vec(), dictionary }] },
    }
}

#[test]
fn typedef_qualifier_array_and_aggregate_citations_share_conflicting_tag_forwards() {
    for union in [false, true] {
        let make = |name: &[u8], size| {
            let members = vec![Member { name: b"value".to_vec(), ty: TypeId(2), offset: 0 }];
            let kind = if union { Kind::Union { size, members } } else { Kind::Struct { size, members } };
            input(
                name,
                Dictionary {
                    types: vec![
                        ty(b"s", kind),
                        ty(b"int", Kind::Integer { size: 4, encoding: 0x0100_0020 }),
                        ty(b"S", Kind::Typedef(TypeId(1))),
                        ty(b"", Kind::Const(TypeId(1))),
                        ty(b"", Kind::Volatile(TypeId(3))),
                        ty(b"", Kind::Restrict(TypeId(3))),
                        ty(b"", Kind::Array { element: TypeId(1), index: TypeId(2), count: 4 }),
                        ty(
                            b"box",
                            Kind::Struct {
                                size: 16,
                                members: vec![Member { name: b"body".to_vec(), ty: TypeId(1), offset: 0 }],
                            },
                        ),
                    ],
                    objects: (3..=8)
                        .map(|id| Binding { name: [name, id.to_string().as_bytes()].concat(), ty: TypeId(id) })
                        .chain([Binding { name: [name, b"_concrete"].concat(), ty: TypeId(1) }])
                        .collect(),
                    ..Dictionary::default()
                },
            )
        };
        let output = merge(vec![make(b"a", 4), make(b"b", 8)], Limits::default()).unwrap();
        let parent = &output.entries[0].dictionary;
        assert_eq!(parent.objects.len(), 12);
        let forward = parent.types.iter().position(|ty| ty.name == b"s").unwrap();
        assert_eq!(parent.types[forward].kind, Kind::Forward { kind: if union { 7 } else { 6 } });
        assert!(parent.types.iter().any(|ty| ty.name == b"box"));
        for child in &output.entries[1..] {
            assert_eq!(child.dictionary.objects.len(), 1);
            assert!(child.dictionary.objects[0].name.ends_with(b"_concrete"));
            assert_eq!(child.dictionary.objects[0].ty, TypeId(CHILD_BIT | 1));
            assert_eq!(child.dictionary.types.len(), 1);
            assert!(matches!(child.dictionary.types[0].kind, Kind::Struct { .. } | Kind::Union { .. }));
        }
        let again =
            merge(vec![Input { name: b"again".to_vec(), container: output.clone() }], Limits::default()).unwrap();
        assert_eq!(again, output);
    }
}

#[test]
fn first_symbol_shape_stays_shared_and_only_later_differing_shapes_move_to_children() {
    let make = |name: &[u8], alias| {
        input(
            name,
            Dictionary {
                types: vec![
                    ty(b"node", Kind::Struct { size: 4, members: vec![] }),
                    ty(b"node_t", Kind::Typedef(TypeId(1))),
                    ty(b"", Kind::Pointer(TypeId(if alias { 2 } else { 1 }))),
                    ty(b"", Kind::Function { returns: TypeId(0), args: vec![TypeId(3)], variadic: false }),
                ],
                objects: vec![Binding { name: b"head".to_vec(), ty: TypeId(if alias { 2 } else { 1 }) }],
                functions: vec![Binding { name: b"sum".to_vec(), ty: TypeId(4) }],
                ..Dictionary::default()
            },
        )
    };
    for first_alias in [false, true] {
        let output = merge(
            vec![make(b"first", first_alias), make(b"other", !first_alias), make(b"same", first_alias)],
            Limits::default(),
        )
        .unwrap();
        let parent = &output.entries[0].dictionary;
        assert_eq!(parent.objects.len(), 1);
        assert_eq!(parent.functions.len(), 1);
        assert_eq!(parent.objects[0].name, b"head");
        let target = &parent.types[parent.objects[0].ty.0 as usize - 1];
        assert_eq!(matches!(target.kind, Kind::Typedef(_)), first_alias);
        assert_eq!(output.entries.len(), 2);
        let child = &output.entries[1];
        assert_eq!(child.name, b"other");
        assert_eq!(child.dictionary.objects.len(), 1);
        assert_eq!(child.dictionary.functions.len(), 1);
        assert_ne!(child.dictionary.objects[0].ty, parent.objects[0].ty);
        assert_ne!(child.dictionary.functions[0].ty, parent.functions[0].ty);
        let again =
            merge(vec![Input { name: b"again".to_vec(), container: output.clone() }], Limits::default()).unwrap();
        assert_eq!(again, output);
    }
}
