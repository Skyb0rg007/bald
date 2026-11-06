use bald_ctf_link::{Input, merge};
use bald_ctf_types::{
    Binding, CHILD_BIT, Container, Dictionary, Entry, Enumerator, Kind, Label, Limits, Member, Type, TypeId,
};

fn ty(name: &[u8], kind: Kind) -> Type {
    Type { name: name.to_vec(), root: true, kind }
}

fn int(size: u64) -> Type {
    ty(b"int", Kind::Integer { size, encoding: 0x0100_0020 })
}

fn structure(size: u64, target: u32) -> Type {
    ty(b"node", Kind::Struct { size, members: vec![Member { name: b"next".to_vec(), ty: TypeId(target), offset: 0 }] })
}

fn input(name: &[u8], types: Vec<Type>) -> Input {
    Input {
        name: name.to_vec(),
        container: Container {
            model: 2,
            entries: vec![Entry { name: b".ctf".to_vec(), dictionary: Dictionary { types, ..Dictionary::default() } }],
        },
    }
}

fn run(inputs: Vec<Input>) -> Container {
    merge(inputs, Limits::default()).unwrap()
}

fn total_types(output: &Container) -> usize {
    output.entries.iter().map(|e| e.dictionary.types.len()).sum()
}

#[test]
fn shared_types_root_visibility_and_qualified_types() {
    let mut hidden = int(4);
    hidden.root = false;
    let first = input(b"a.c", vec![hidden, ty(b"", Kind::Const(TypeId(1))), ty(b"intptr", Kind::Pointer(TypeId(2)))]);
    let second = input(b"b.c", vec![int(4), ty(b"", Kind::Const(TypeId(1))), ty(b"intptr", Kind::Pointer(TypeId(2)))]);
    let output = run(vec![first, second]);
    assert_eq!(output.entries.len(), 1);
    assert_eq!(total_types(&output), 3);
    assert!(output.entries[0].dictionary.types[0].root);
    assert_eq!(output.entries[0].dictionary.types[2].kind, Kind::Pointer(TypeId(2)));
}

#[test]
fn recursive_graphs_are_shared_without_recursive_walks() {
    let types = vec![structure(8, 2), ty(b"", Kind::Pointer(TypeId(1)))];
    let output = run(vec![input(b"a", types.clone()), input(b"b", types)]);
    assert_eq!(output.entries.len(), 1);
    assert_eq!(total_types(&output), 2);
    assert_eq!(output.entries[0].dictionary.types[1].kind, Kind::Pointer(TypeId(1)));
}

#[test]
fn conflicting_layouts_stay_private_but_named_pointer_targets_are_shared() {
    let first = input(
        b"same.c",
        vec![int(4), structure(8, 3), ty(b"", Kind::Pointer(TypeId(2))), ty(b"N", Kind::Typedef(TypeId(2)))],
    );
    let second = input(
        b"same.c",
        vec![int(4), structure(16, 3), ty(b"", Kind::Pointer(TypeId(2))), ty(b"N", Kind::Typedef(TypeId(2)))],
    );
    let output = run(vec![first, second]);
    assert_eq!(output.entries.len(), 3);
    assert_eq!(output.entries[0].dictionary.types[0], int(4));
    let parent = &output.entries[0].dictionary;
    let forward = TypeId(parent.types.iter().position(|ty| ty.name == b"node").unwrap() as u32 + 1);
    assert_eq!(parent.types[(forward.0 - 1) as usize].kind, Kind::Forward { kind: 6 });
    assert!(parent.types.iter().any(|ty| ty.kind == Kind::Pointer(forward)));
    assert!(parent.types.iter().any(|ty| ty.name == b"N" && ty.kind == Kind::Typedef(forward)));
    assert_eq!(output.entries[1].name, b"same.c");
    assert_eq!(output.entries[2].name, b"same.c#2");
    for entry in &output.entries[1..] {
        assert_eq!(entry.dictionary.parent.as_deref(), Some(b".ctf".as_slice()));
        assert_eq!(entry.dictionary.cu_name, b"same.c");
        assert_eq!(entry.dictionary.types.len(), 1);
        let Kind::Struct { members, .. } = &entry.dictionary.types[0].kind else { panic!() };
        assert_eq!(members[0].ty, TypeId(2));
    }
}

#[test]
fn unambiguous_forward_resolves_and_redirects_all_references() {
    let mut first = input(b"a", vec![ty(b"node", Kind::Forward { kind: 6 }), ty(b"", Kind::Pointer(TypeId(1)))]);
    first.container.entries[0].dictionary.variables.push(Binding { name: b"p".to_vec(), ty: TypeId(2) });
    let output = run(vec![first, input(b"b", vec![ty(b"node", Kind::Struct { size: 0, members: vec![] })])]);
    assert_eq!(output.entries.len(), 1);
    assert_eq!(total_types(&output), 2);
    assert!(!output.entries[0].dictionary.types.iter().any(|t| matches!(t.kind, Kind::Forward { .. })));
    assert_eq!(output.entries[0].dictionary.types[0].kind, Kind::Pointer(TypeId(2)));
    assert_eq!(output.entries[0].dictionary.variables[0].ty, TypeId(1));
}

#[test]
fn ambiguous_forward_and_tag_namespaces_are_preserved() {
    let output = run(vec![
        input(
            b"a",
            vec![ty(b"node", Kind::Forward { kind: 6 }), ty(b"node", Kind::Union { size: 0, members: vec![] })],
        ),
        input(b"b", vec![ty(b"node", Kind::Struct { size: 4, members: vec![] })]),
        input(b"c", vec![ty(b"node", Kind::Struct { size: 8, members: vec![] })]),
    ]);
    assert_eq!(output.entries[0].dictionary.types.len(), 2);
    assert!(matches!(output.entries[0].dictionary.types[0].kind, Kind::Forward { kind: 6 }));
    assert!(matches!(output.entries[0].dictionary.types[1].kind, Kind::Union { .. }));
    assert!(output.entries.iter().flat_map(|e| &e.dictionary.types).any(|t| matches!(t.kind, Kind::Forward { .. })));
    assert_eq!(total_types(&output), 4);
}

#[test]
fn enum_storage_is_canonical_int_size_and_narrow_fields_keep_their_encoding() {
    let make = |size| {
        vec![
            ty(b"E", Kind::Enum { size, values: vec![Enumerator { name: b"VALUE".to_vec(), value: 7 }] }),
            ty(b"", Kind::Slice { size: 2, base: TypeId(1), offset: 1, bits: 9 }),
        ]
    };
    let output = run(vec![input(b"gcc-short-enums", make(2)), input(b"gnu-partial", make(4))]);
    assert_eq!(output.entries.len(), 1);
    assert_eq!(total_types(&output), 2);
    assert!(matches!(output.entries[0].dictionary.types[0].kind, Kind::Enum { size: 4, .. }));
    assert_eq!(
        output.entries[0].dictionary.types[1].kind,
        Kind::Slice { size: 2, base: TypeId(1), offset: 1, bits: 9 }
    );
}

#[test]
fn conflicting_enumerator_keeps_the_first_enum_shared() {
    let make = |name: &[u8], value| {
        ty(name, Kind::Enum { size: 4, values: vec![Enumerator { name: b"VALUE".to_vec(), value }] })
    };
    let output = run(vec![input(b"a", vec![make(b"a", 1)]), input(b"b", vec![make(b"b", 2)])]);
    assert_eq!(output.entries[0].dictionary.types[0].name, b"a");
    assert_eq!(output.entries.len(), 2);
    assert_eq!(output.entries[1].dictionary.types[0].name, b"b");
    assert_eq!(total_types(&output), 2);
}

#[test]
fn bindings_with_conflicting_names_are_preserved_by_translation_unit() {
    let mut first = input(
        b"a",
        vec![int(4), ty(b"", Kind::Function { returns: TypeId(1), args: vec![TypeId(1)], variadic: true })],
    );
    let mut second = input(b"b", first.container.entries[0].dictionary.types.clone());
    let a = &mut first.container.entries[0].dictionary;
    a.objects.push(Binding { name: b"conflict".to_vec(), ty: TypeId(1) });
    a.variables.push(Binding { name: b"unique".to_vec(), ty: TypeId(1) });
    a.functions.push(Binding { name: b"function".to_vec(), ty: TypeId(2) });
    let b = &mut second.container.entries[0].dictionary;
    b.functions.push(Binding { name: b"conflict".to_vec(), ty: TypeId(2) });
    b.functions.push(Binding { name: b"function".to_vec(), ty: TypeId(2) });
    let output = run(vec![first, second]);
    assert_eq!(output.entries.len(), 2);
    assert_eq!(output.entries[0].dictionary.functions.len(), 1);
    assert_eq!(output.entries[0].dictionary.variables.len(), 1);
    assert_eq!(output.entries[0].dictionary.objects[0].name, b"conflict");
    assert_eq!(output.entries[1].name, b"b");
    assert_eq!(output.entries[1].dictionary.functions[0].name, b"conflict");
    assert!(output.entries[1].dictionary.types.is_empty());
}

#[test]
fn relinking_existing_children_keeps_local_and_parent_reference_spaces() {
    let types = vec![int(4), structure(8, 1), ty(b"", Kind::Pointer(TypeId(2)))];
    let other = vec![int(4), structure(16, 1), ty(b"", Kind::Pointer(TypeId(2)))];
    let first = run(vec![input(b"a", types), input(b"b", other)]);
    let linked = run(vec![Input { name: b"linked.o".to_vec(), container: first.clone() }]);
    assert_eq!(linked, first);
    for child in &linked.entries[1..] {
        let Kind::Struct { members, .. } = &child.dictionary.types[0].kind else { panic!() };
        assert_eq!(members[0].ty, TypeId(1));
        assert_eq!(child.dictionary.types.len(), 1);
    }
}

#[test]
fn formerly_shared_parent_types_are_copied_into_existing_children() {
    let parent = Dictionary { types: vec![structure(4, 0)], ..Dictionary::default() };
    let child = Dictionary {
        parent: Some(b"oldparent".to_vec()),
        cu_name: b"original.c".to_vec(),
        types: vec![ty(b"Ptr", Kind::Pointer(TypeId(1)))],
        ..Dictionary::default()
    };
    let linked = Input {
        name: b"linked".to_vec(),
        container: Container {
            model: 2,
            entries: vec![
                Entry { name: b"oldparent".to_vec(), dictionary: parent },
                Entry { name: b"oldchild".to_vec(), dictionary: child },
            ],
        },
    };
    let output = run(vec![linked, input(b"new", vec![structure(8, 0)])]);
    let original = output.entries.iter().find(|e| e.dictionary.cu_name == b"original.c").unwrap();
    assert_eq!(original.dictionary.types.len(), 1);
    assert!(matches!(original.dictionary.types[0].kind, Kind::Struct { size: 4, .. }));
    assert!(output.entries[0].dictionary.types.iter().any(|ty| matches!(ty.kind, Kind::Pointer(_))));
}

#[test]
fn labels_preserve_prefixes_after_deduplication() {
    let mut duplicate = int(4);
    duplicate.root = false;
    let mut first = input(b"a", vec![int(4), duplicate, ty(b"", Kind::Pointer(TypeId(1)))]);
    first.container.entries[0].dictionary.labels = vec![
        Label { name: b"one".to_vec(), last_type: TypeId(1) },
        Label { name: b"two".to_vec(), last_type: TypeId(2) },
        Label { name: b"three".to_vec(), last_type: TypeId(3) },
    ];
    let output = run(vec![first]);
    let child = &output.entries[1].dictionary;
    assert_eq!(child.types.len(), 2);
    assert_eq!(
        child.labels.iter().map(|l| l.last_type.0).collect::<Vec<_>>(),
        vec![CHILD_BIT | 1, CHILD_BIT | 1, CHILD_BIT | 2]
    );
    assert_eq!(child.types[1].kind, Kind::Pointer(TypeId(CHILD_BIT | 1)));
    let relink = run(vec![Input { name: b"linked".to_vec(), container: output.clone() }]);
    assert_eq!(relink, output);
}

#[test]
fn deep_qualifier_chains_do_not_require_recursive_traversal() {
    let mut types = vec![int(4)];
    for index in 1..20_000 {
        types.push(ty(b"", Kind::Const(TypeId(index))));
    }
    let output = run(vec![input(b"a", types.clone()), input(b"b", types)]);
    assert_eq!(output.entries.len(), 1);
    assert_eq!(total_types(&output), 20_000);
}

#[test]
fn model_and_resource_limit_errors_are_reported() {
    let mut second = input(b"b", vec![int(4)]);
    second.container.model = 1;
    assert!(merge(vec![input(b"a", vec![int(4)]), second], Limits::default()).is_err());
    let limits = Limits { max_types: 1, ..Limits::default() };
    assert!(merge(vec![input(b"a", vec![int(4)]), input(b"b", vec![int(4)])], limits).is_err());
}

#[test]
fn limits_cover_all_inputs_and_expanding_inherited_private_types() {
    let string_limits = Limits { max_strings: 12, ..Limits::default() };
    assert!(merge(vec![input(b"a", vec![int(4)]), input(b"b", vec![int(4)])], string_limits).is_err());
    let parent = Entry {
        name: b"parent".to_vec(),
        dictionary: Dictionary { types: vec![structure(4, 0)], ..Dictionary::default() },
    };
    let child = |name: &[u8]| Entry {
        name: name.to_vec(),
        dictionary: Dictionary { parent: Some(b"parent".to_vec()), ..Dictionary::default() },
    };
    let archive = Input {
        name: b"archive".to_vec(),
        container: Container { model: 2, entries: vec![parent, child(b"a"), child(b"b")] },
    };
    let type_limits = Limits { max_types: 2, ..Limits::default() };
    assert!(merge(vec![archive, input(b"new", vec![structure(8, 0)])], type_limits).is_err());
}

#[test]
fn parent_range_labels_in_children_are_remapped_with_private_parent_types() {
    let parent = Entry {
        name: b"parent".to_vec(),
        dictionary: Dictionary { types: vec![structure(4, 0)], ..Dictionary::default() },
    };
    let child = Entry {
        name: b"child".to_vec(),
        dictionary: Dictionary {
            parent: Some(b"parent".to_vec()),
            labels: vec![Label { name: b"old".to_vec(), last_type: TypeId(1) }],
            ..Dictionary::default()
        },
    };
    let archive = Input { name: b"archive".to_vec(), container: Container { model: 2, entries: vec![parent, child] } };
    let output = run(vec![archive, input(b"new", vec![structure(8, 0)])]);
    let child = output.entries.iter().find(|entry| entry.name == b"child").unwrap();
    assert_eq!(child.dictionary.types.len(), 1);
    assert_eq!(child.dictionary.labels[0].last_type, TypeId(CHILD_BIT | 1));
}

fn forward_chain(length: usize, ambiguous_leaf: bool, cycle: bool) -> Vec<Input> {
    let mut first = Vec::new();
    let mut second = Vec::new();
    for index in 0..length {
        let name = format!("tag{index}").into_bytes();
        let mut forward = ty(&name, Kind::Forward { kind: 6 });
        forward.root = false;
        first.push(forward);
        let next = if index + 1 < length {
            Some(index + 1)
        } else if cycle {
            Some(0)
        } else {
            None
        };
        let a_members = next
            .map(|next| Member { name: b"next".to_vec(), ty: TypeId((next * 2 + 1) as u32), offset: 0 })
            .into_iter()
            .collect();
        let b_members = next
            .map(|next| Member { name: b"next".to_vec(), ty: TypeId(next as u32 + 1), offset: 0 })
            .into_iter()
            .collect();
        first.push(ty(&name, Kind::Struct { size: 8, members: a_members }));
        second.push(ty(
            &name,
            Kind::Struct { size: if ambiguous_leaf && index + 1 == length { 16 } else { 8 }, members: b_members },
        ));
    }
    vec![input(b"first", first), input(b"second", second)]
}

#[test]
fn forward_resolution_propagates_through_long_chains_in_one_refinement() {
    let output = run(forward_chain(2_000, false, false));
    assert_eq!(output.entries.len(), 1);
    assert_eq!(total_types(&output), 2_000);
    assert!(output.entries[0].dictionary.types.iter().all(|ty| matches!(ty.kind, Kind::Struct { .. })));
}

#[test]
fn nominal_citations_stop_leaf_ambiguity_from_privatizing_identical_outer_layouts() {
    let output = run(forward_chain(1_000, true, false));
    assert_eq!(output.entries.len(), 3);
    assert_eq!(total_types(&output), 1_002);
    assert_eq!(
        output
            .entries
            .iter()
            .flat_map(|entry| &entry.dictionary.types)
            .filter(|ty| matches!(ty.kind, Kind::Forward { .. }))
            .count(),
        1
    );
    assert_eq!(output.entries[0].dictionary.types.len(), 1_000);
    for child in &output.entries[1..] {
        assert_eq!(child.dictionary.types.len(), 1);
        assert_eq!(child.dictionary.types[0].name, b"tag999");
    }
    let again = run(vec![Input { name: b"again".to_vec(), container: output.clone() }]);
    assert_eq!(again, output);
}

#[test]
fn mutually_dependent_concrete_candidates_can_resolve_together() {
    let output = run(forward_chain(100, false, true));
    assert_eq!(output.entries.len(), 1);
    assert_eq!(total_types(&output), 100);
    assert!(output.entries[0].dictionary.types.iter().all(|ty| matches!(ty.kind, Kind::Struct { .. })));
}

#[test]
fn private_type_visibility_is_merged_within_each_translation_unit() {
    let mut hidden = ty(b"int", Kind::Integer { size: 8, encoding: 0x0100_0040 });
    hidden.root = false;
    let mut visible = hidden.clone();
    visible.root = true;
    let output = run(vec![input(b"a", vec![int(4), hidden]), input(b"b", vec![visible.clone()])]);
    // GNU counts the hidden original too: the common 64-bit definition is
    // shared, while a's visible 32-bit int shadows it in that child.
    assert_eq!(output.entries.len(), 2);
    assert_eq!(output.entries[0].dictionary.types, vec![visible]);
    assert_eq!(output.entries[1].dictionary.types, vec![int(4)]);
    assert!(output.entries[1].dictionary.types[0].root);
}

#[test]
fn synthetic_forward_marker_names_cannot_collide_with_input_names() {
    let names = [b"W".as_slice(), b"M".as_slice(), b"S\xff\xff\xff\xff\xff\xff\xff\xff".as_slice()];
    let mut types: Vec<_> = names.iter().map(|name| ty(name, Kind::Integer { size: 4, encoding: 32 })).collect();
    types.push(ty(b"W", Kind::Forward { kind: 6 }));
    types.push(ty(b"", Kind::Pointer(TypeId(4))));
    let output = run(vec![input(b"a", types), input(b"b", vec![ty(b"W", Kind::Struct { size: 0, members: vec![] })])]);
    assert_eq!(output.entries.len(), 1);
    assert_eq!(total_types(&output), 5);
    let types = &output.entries[0].dictionary.types;
    assert_eq!(
        types
            .iter()
            .filter(|ty| matches!(ty.kind, Kind::Integer { .. }))
            .map(|ty| ty.name.as_slice())
            .collect::<Vec<_>>(),
        names
    );
    assert!(!types.iter().any(|ty| matches!(ty.kind, Kind::Forward { .. })));
    let concrete = types.iter().position(|ty| matches!(ty.kind, Kind::Struct { .. })).unwrap();
    assert!(types.iter().any(|ty| ty.kind == Kind::Pointer(TypeId(concrete as u32 + 1))));
}

#[test]
fn many_forwards_share_one_large_definition_under_original_reference_limits() {
    const FORWARDS: usize = 2_000;
    const MEMBERS: usize = 10_000;
    let mut forward = ty(b"node", Kind::Forward { kind: 6 });
    forward.root = false;
    let mut types = vec![forward; FORWARDS];
    types.push(int(4));
    let members = (0..MEMBERS)
        .map(|index| Member {
            name: format!("member{index}").into_bytes(),
            ty: TypeId(FORWARDS as u32 + 1),
            offset: index as u64 * 32,
        })
        .collect();
    types.push(ty(b"node", Kind::Struct { size: MEMBERS as u64 * 4, members }));
    let limits = Limits { max_types: FORWARDS + 2, max_references: MEMBERS, ..Limits::default() };
    let output = merge(vec![input(b"a", types)], limits).unwrap();
    assert_eq!(output.entries.len(), 1);
    assert_eq!(total_types(&output), 2);
    let Kind::Struct { members, .. } = &output.entries[0].dictionary.types[1].kind else { panic!() };
    assert_eq!(members.len(), MEMBERS);
    assert!(members.iter().all(|member| member.ty == TypeId(1)));
}

#[test]
fn function_signatures_share_types_while_bindings_keep_symbol_names() {
    let make = |name: &[u8]| {
        let mut source = input(
            name,
            vec![int(4), ty(name, Kind::Function { returns: TypeId(1), args: vec![TypeId(1)], variadic: true })],
        );
        source.container.entries[0].dictionary.functions.push(Binding { name: name.to_vec(), ty: TypeId(2) });
        source
    };
    let output = run(vec![make(b"first"), make(b"second")]);
    let parent = &output.entries[0].dictionary;
    assert_eq!(parent.types.len(), 2);
    assert!(parent.types[1].name.is_empty());
    assert_eq!(
        parent.functions.iter().map(|binding| binding.name.as_slice()).collect::<Vec<_>>(),
        vec![b"first".as_slice(), b"second".as_slice()]
    );
    assert!(parent.functions.iter().all(|binding| binding.ty == TypeId(2)));
}

#[test]
fn redundant_variables_are_pruned_but_distinct_variable_types_are_preserved() {
    let mut source = input(b"source", vec![int(4), int(8)]);
    // The second scalar is a hidden, differently sized definition.
    source.container.entries[0].dictionary.types[1].root = false;
    let dict = &mut source.container.entries[0].dictionary;
    dict.objects.push(Binding { name: b"same".to_vec(), ty: TypeId(1) });
    dict.variables.push(Binding { name: b"same".to_vec(), ty: TypeId(1) });
    dict.objects.push(Binding { name: b"different".to_vec(), ty: TypeId(1) });
    dict.variables.push(Binding { name: b"different".to_vec(), ty: TypeId(2) });
    dict.variables.push(Binding { name: b"variable-only".to_vec(), ty: TypeId(1) });
    let output = run(vec![source]);
    let mut variables: Vec<_> = output
        .entries
        .iter()
        .flat_map(|entry| &entry.dictionary.variables)
        .map(|binding| binding.name.as_slice())
        .collect();
    variables.sort();
    assert_eq!(variables, vec![b"different".as_slice(), b"variable-only".as_slice()]);
}

#[test]
fn anonymous_constructor_names_do_not_prevent_sharing() {
    let kinds = [
        Kind::Pointer(TypeId(1)),
        Kind::Const(TypeId(1)),
        Kind::Volatile(TypeId(1)),
        Kind::Restrict(TypeId(1)),
        Kind::Array { element: TypeId(1), index: TypeId(1), count: 8 },
        Kind::Slice { size: 4, base: TypeId(1), offset: 0, bits: 1 },
    ];
    let mut types = vec![int(4)];
    for (index, kind) in kinds.iter().enumerate() {
        let first = if matches!(kind, Kind::Slice { .. }) { Vec::new() } else { format!("first{index}").into_bytes() };
        let second =
            if matches!(kind, Kind::Slice { .. }) { Vec::new() } else { format!("second{index}").into_bytes() };
        types.push(ty(&first, kind.clone()));
        types.push(ty(&second, kind.clone()));
    }
    let output = run(vec![input(b"names", types)]);
    assert_eq!(total_types(&output), kinds.len() + 1);
    assert!(output.entries[0].dictionary.types[1..].iter().all(|ty| ty.name.is_empty()));
}

#[test]
fn parent_labels_remap_the_whole_prefix_instead_of_only_the_boundary_type() {
    let first = ty(b"A", Kind::Integer { size: 4, encoding: 32 });
    let second = ty(b"B", Kind::Integer { size: 4, encoding: 32 });
    let mut duplicate = first.clone();
    duplicate.root = false;
    let parent = Entry {
        name: b".ctf".to_vec(),
        dictionary: Dictionary { types: vec![first, second, duplicate], ..Dictionary::default() },
    };
    let child = Entry {
        name: b"child".to_vec(),
        dictionary: Dictionary {
            parent: Some(b".ctf".to_vec()),
            labels: vec![Label { name: b"whole-parent".to_vec(), last_type: TypeId(3) }],
            ..Dictionary::default()
        },
    };
    let output =
        run(vec![Input { name: b"archive".to_vec(), container: Container { model: 2, entries: vec![parent, child] } }]);
    assert_eq!(output.entries[0].dictionary.types.len(), 2);
    assert_eq!(output.entries[1].dictionary.labels[0].last_type, TypeId(2));
}

#[test]
fn many_empty_children_of_a_large_shared_parent_keep_no_local_type_copies() {
    const TYPES: usize = 20_000;
    const CHILDREN: usize = 1_000;
    let types =
        (0..TYPES).map(|index| ty(format!("T{index}").as_bytes(), Kind::Integer { size: 4, encoding: 32 })).collect();
    let mut entries = vec![Entry { name: b".ctf".to_vec(), dictionary: Dictionary { types, ..Dictionary::default() } }];
    entries.extend((0..CHILDREN).map(|index| Entry {
        name: format!("child{index}").into_bytes(),
        dictionary: Dictionary { parent: Some(b".ctf".to_vec()), ..Dictionary::default() },
    }));
    let output = run(vec![Input { name: b"archive".to_vec(), container: Container { model: 2, entries } }]);
    assert_eq!(output.entries.len(), CHILDREN + 1);
    assert_eq!(total_types(&output), TYPES);
    assert!(output.entries[1..].iter().all(|entry| entry.dictionary.types.is_empty()));
}

#[test]
fn standalone_cu_names_do_not_create_empty_children_for_shared_types() {
    let sources = (0..20)
        .map(|index| {
            let mut source = input(format!("unit{index}.o").as_bytes(), vec![int(4)]);
            source.container.entries[0].dictionary.cu_name = format!("unit{index}.c").into_bytes();
            source
        })
        .collect();
    let output = run(sources);
    assert_eq!(output.entries.len(), 1);
    assert_eq!(output.entries[0].name, b".ctf");
    assert_eq!(output.entries[0].dictionary.types, vec![int(4)]);
}

#[test]
fn standalone_cu_names_are_preserved_when_types_require_children() {
    let mut first = input(b"first.o", vec![ty(b"s", Kind::Struct { size: 4, members: vec![] })]);
    first.container.entries[0].dictionary.cu_name = b"first.c".to_vec();
    let mut second = input(b"second.o", vec![ty(b"s", Kind::Struct { size: 8, members: vec![] })]);
    second.container.entries[0].dictionary.cu_name = b"second.c".to_vec();
    let output = run(vec![first, second]);
    assert_eq!(output.entries.len(), 3);
    assert_eq!(output.entries[1].dictionary.cu_name, b"first.c");
    assert_eq!(output.entries[2].dictionary.cu_name, b"second.c");
}
