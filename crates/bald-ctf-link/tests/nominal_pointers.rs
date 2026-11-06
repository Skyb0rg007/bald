use bald_ctf_link::{Input, merge};
use bald_ctf_types::{Binding, CHILD_BIT, Container, Dictionary, Entry, Kind, Limits, Member, Type, TypeId};

fn ty(name: &[u8], kind: Kind) -> Type {
    Type { name: name.to_vec(), root: true, kind }
}
fn field(name: &[u8], target: u32) -> Member {
    Member { name: name.to_vec(), ty: TypeId(target), offset: 0 }
}
fn unit(name: &[u8], size: u64) -> Input {
    let types = vec![
        ty(b"node", Kind::Struct { size, members: vec![field(b"next", 2)] }),
        ty(b"", Kind::Pointer(TypeId(1))),
        ty(b"list_head", Kind::Struct { size: 8, members: vec![field(b"first", 2)] }),
    ];
    let dictionary =
        Dictionary { types, objects: vec![Binding { name: name.to_vec(), ty: TypeId(3) }], ..Dictionary::default() };
    Input {
        name: name.to_vec(),
        container: Container { model: 2, entries: vec![Entry { name: b".ctf".to_vec(), dictionary }] },
    }
}

#[test]
fn pointer_to_conflicting_tag_does_not_conflict_identical_containing_types() {
    let output = merge(vec![unit(b"l1", 8), unit(b"l2", 16)], Limits::default()).unwrap();
    let parent = &output.entries[0].dictionary;
    let list = parent.types.iter().position(|ty| ty.name == b"list_head").unwrap();
    assert!(matches!(parent.types[list].kind, Kind::Struct { size: 8, .. }));
    assert_eq!(parent.objects.len(), 2);
    assert!(parent.objects.iter().all(|binding| binding.ty == TypeId(list as u32 + 1)));
    assert_eq!(parent.types.iter().filter(|ty| ty.name == b"node").count(), 1);
    assert!(parent.types.iter().any(|ty| ty.name == b"node" && ty.kind == Kind::Forward { kind: 6 }));
    for entry in &output.entries[1..] {
        assert_eq!(entry.dictionary.types.len(), 1);
        assert!(matches!(entry.dictionary.types[0].kind, Kind::Struct { .. }));
    }
    let linked =
        merge(vec![Input { name: b"again.o".to_vec(), container: output.clone() }], Limits::default()).unwrap();
    assert_eq!(linked, output);
}

#[test]
fn ambiguous_parent_forward_is_not_copied_beside_child_definition() {
    let parent = Dictionary {
        types: vec![ty(b"s", Kind::Forward { kind: 6 }), ty(b"", Kind::Pointer(TypeId(1)))],
        ..Dictionary::default()
    };
    let child = |size| Dictionary {
        parent: Some(b".ctf".to_vec()),
        types: vec![ty(b"s", Kind::Struct { size, members: vec![] })],
        objects: vec![Binding { name: format!("p{size}").into_bytes(), ty: TypeId(2) }],
        ..Dictionary::default()
    };
    let container = Container {
        model: 2,
        entries: vec![
            Entry { name: b".ctf".to_vec(), dictionary: parent },
            Entry { name: b"a.c".to_vec(), dictionary: child(4) },
            Entry { name: b"b.c".to_vec(), dictionary: child(8) },
        ],
    };
    let output = merge(vec![Input { name: b"gnu.o".to_vec(), container }], Limits::default()).unwrap();
    let parent = &output.entries[0].dictionary;
    assert_eq!(parent.types.len(), 2);
    assert_eq!(parent.objects.len(), 2);
    assert!(parent.objects.iter().all(|binding| binding.ty.0 & CHILD_BIT == 0));
    for entry in &output.entries[1..] {
        assert_eq!(entry.dictionary.types.len(), 1);
        assert!(matches!(entry.dictionary.types[0].kind, Kind::Struct { .. }));
    }
}

#[test]
fn qualifiers_and_typedefs_share_nominal_values_and_keep_concrete_tags_in_children() {
    for wrapper in
        [Kind::Const(TypeId(1)), Kind::Volatile(TypeId(1)), Kind::Restrict(TypeId(1)), Kind::Typedef(TypeId(1))]
    {
        let make = |name: &[u8], size| {
            let alias_name: &[u8] = if matches!(wrapper, Kind::Typedef(_)) { b"N" } else { b"" };
            let dictionary = Dictionary {
                types: vec![
                    ty(b"node", Kind::Struct { size, members: vec![] }),
                    ty(b"", Kind::Pointer(TypeId(6))),
                    ty(b"head", Kind::Struct { size: 8, members: vec![field(b"first", 2)] }),
                    ty(alias_name, wrapper.clone()),
                    ty(b"", Kind::Const(TypeId(4))),
                    ty(b"", Kind::Volatile(TypeId(5))),
                ],
                objects: vec![
                    Binding { name: name.to_vec(), ty: TypeId(3) },
                    Binding { name: [name, b"_value"].concat(), ty: TypeId(4) },
                ],
                ..Dictionary::default()
            };
            Input {
                name: name.to_vec(),
                container: Container { model: 2, entries: vec![Entry { name: b".ctf".to_vec(), dictionary }] },
            }
        };
        // The input budget includes 15 type references and six bindings.
        // Internal nominal aliases and the emitted dictionaries each use
        // their own validated reference budget.
        let limits = Limits { max_references: 21, ..Limits::default() };
        let output = merge(vec![make(b"a", 4), make(b"b", 8), make(b"c", 16)], limits).unwrap();
        let parent = &output.entries[0].dictionary;
        assert!(parent.types.iter().any(|ty| ty.name == b"head"));
        assert_eq!(parent.objects.len(), 6);
        assert_eq!(parent.objects.iter().filter(|binding| binding.name.ends_with(b"_value")).count(), 3);
        assert!(parent.objects.iter().all(|binding| binding.ty.0 & CHILD_BIT == 0));
        for child in &output.entries[1..] {
            assert!(child.dictionary.objects.is_empty());
            assert_eq!(child.dictionary.types.len(), 1);
            assert!(matches!(child.dictionary.types[0].kind, Kind::Struct { .. }));
        }
        let linked =
            merge(vec![Input { name: b"again.o".to_vec(), container: output.clone() }], Limits::default()).unwrap();
        assert_eq!(linked, output);
    }
}

#[test]
fn nominal_pointer_edges_can_make_an_intermediate_recursive_tag_concrete_again() {
    let make = |name: &[u8], target| Input {
        name: name.to_vec(),
        container: Container {
            model: 2,
            entries: vec![Entry {
                name: b".ctf".to_vec(),
                dictionary: Dictionary {
                    types: vec![
                        ty(b"a", Kind::Struct { size: 8, members: vec![field(b"next", 3)] }),
                        ty(b"b", Kind::Struct { size: 8, members: vec![field(b"next", 4)] }),
                        ty(b"", Kind::Pointer(TypeId(2))),
                        ty(b"", Kind::Pointer(TypeId(target))),
                    ],
                    objects: vec![Binding { name: name.to_vec(), ty: TypeId(1) }],
                    ..Dictionary::default()
                },
            }],
        },
    };
    let output = merge(vec![make(b"first", 2), make(b"second", 1)], Limits::default()).unwrap();
    let parent = &output.entries[0].dictionary;
    assert_eq!(parent.types.iter().filter(|ty| ty.name == b"a").count(), 1);
    assert!(parent.types.iter().any(|ty| ty.name == b"a" && matches!(ty.kind, Kind::Struct { .. })));
    assert!(parent.types.iter().any(|ty| ty.name == b"b" && matches!(ty.kind, Kind::Forward { .. })));
    assert_eq!(parent.objects.len(), 2);
    let again = merge(vec![Input { name: b"again".to_vec(), container: output.clone() }], Limits::default()).unwrap();
    assert_eq!(again, output);
}

#[test]
fn pointers_to_conflicted_enums_keep_complete_variants_and_functions_in_children() {
    let make = |name: &[u8], value| Input {
        name: name.to_vec(),
        container: Container {
            model: 2,
            entries: vec![Entry {
                name: b".ctf".to_vec(),
                dictionary: Dictionary {
                    types: vec![
                        ty(
                            b"e",
                            Kind::Enum {
                                size: 4,
                                values: vec![bald_ctf_types::Enumerator { name: b"V".to_vec(), value }],
                            },
                        ),
                        ty(b"", Kind::Pointer(TypeId(1))),
                        ty(b"", Kind::Function { returns: TypeId(4), args: vec![TypeId(2)], variadic: false }),
                        ty(b"int", Kind::Integer { size: 4, encoding: 0x0100_0020 }),
                    ],
                    functions: vec![Binding { name: name.to_vec(), ty: TypeId(3) }],
                    ..Dictionary::default()
                },
            }],
        },
    };
    let output = merge(vec![make(b"f1", 0), make(b"f2", 5)], Limits::default()).unwrap();
    let parent = &output.entries[0].dictionary;
    assert!(parent.functions.is_empty());
    assert!(
        !parent
            .types
            .iter()
            .any(|ty| matches!(ty.kind, Kind::Enum { .. } | Kind::Forward { kind: 8 } | Kind::Pointer(_)))
    );
    assert_eq!(output.entries.len(), 3);
    for child in &output.entries[1..] {
        assert_eq!(child.dictionary.functions.len(), 1);
        assert!(child.dictionary.types.iter().any(|ty| matches!(ty.kind, Kind::Enum { .. })));
        assert!(child.dictionary.types.iter().any(|ty| matches!(ty.kind, Kind::Pointer(id) if id.0 & CHILD_BIT != 0)));
    }
    let again = merge(vec![Input { name: b"again.o".to_vec(), container: output.clone() }], Limits::default()).unwrap();
    assert_eq!(again, output);
}
