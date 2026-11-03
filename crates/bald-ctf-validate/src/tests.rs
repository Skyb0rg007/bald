use super::*;
use bald_ctf_types::{Binding, Entry, Enumerator, Label, Member};

fn ty(kind: Kind) -> Type {
    Type { name: Vec::new(), root: false, kind }
}

fn integer() -> Type {
    ty(Kind::Integer { size: 4, encoding: 0x0100_0020 })
}

fn entry(name: &[u8], parent: Option<&[u8]>, types: Vec<Type>) -> Entry {
    Entry {
        name: name.to_vec(),
        dictionary: Dictionary { parent: parent.map(<[u8]>::to_vec), types, ..Dictionary::default() },
    }
}

fn container(types: Vec<Type>) -> Container {
    Container { model: 2, entries: vec![entry(b".ctf", None, types)] }
}

fn valid(value: &Container) {
    validate(value, Limits::default()).unwrap();
}

fn invalid(value: &Container, message: &str) {
    let error = validate(value, Limits::default()).unwrap_err();
    assert!(format!("{error:#}").contains(message), "{error:#}");
}

#[test]
fn empty_and_unknown_are_valid() {
    valid(&Container::default());
    valid(&container(vec![ty(Kind::Unknown), ty(Kind::Integer { size: 0, encoding: 0 })]));
}

#[test]
fn recursive_and_void_types_are_valid() {
    let value = container(vec![
        ty(Kind::Pointer(TypeId(1))),
        ty(Kind::Const(TypeId(2))),
        ty(Kind::Typedef(TypeId(4))),
        ty(Kind::Volatile(TypeId(3))),
        ty(Kind::Pointer(TypeId(0))),
        ty(Kind::Function { returns: TypeId(0), args: vec![TypeId(0), TypeId(1)], variadic: true }),
        ty(Kind::Array { element: TypeId(0), index: TypeId(0), count: 0 }),
        ty(Kind::Struct { size: 0, members: vec![Member { name: vec![], ty: TypeId(0), offset: 0 }] }),
    ]);
    valid(&value);
}

#[test]
fn references_use_correct_dictionary_and_exact_boundaries() {
    let mut value = Container {
        model: 0,
        entries: vec![
            entry(b"p", None, vec![integer()]),
            entry(b"c", Some(b"p"), vec![ty(Kind::Pointer(TypeId(1))), ty(Kind::Pointer(TypeId(CHILD_BIT | 2)))]),
        ],
    };
    valid(&value);
    value.entries[1].dictionary.types[1].kind = Kind::Pointer(TypeId(CHILD_BIT));
    invalid(&value, "invalid CTF child type ID");
    value.entries[1].dictionary.types[1].kind = Kind::Pointer(TypeId(2));
    invalid(&value, "unresolved CTF type ID");
    value.entries[1].dictionary.types[1].kind = Kind::Pointer(TypeId(CHILD_BIT | 3));
    invalid(&value, "unresolved CTF type ID");
    invalid(&container(vec![ty(Kind::Pointer(TypeId(CHILD_BIT | 1)))]), "root dictionary");
    invalid(&container(vec![ty(Kind::Pointer(TypeId(u32::MAX)))]), "root dictionary");
}

#[test]
fn duplicate_child_member_names_are_not_ambiguous_parents() {
    let value = Container {
        model: 1,
        entries: vec![
            entry(b"p", None, vec![integer()]),
            entry(b"p", Some(b"p"), vec![ty(Kind::Pointer(TypeId(1)))]),
            entry(b"p", Some(b"p"), vec![ty(Kind::Pointer(TypeId(CHILD_BIT | 1)))]),
        ],
    };
    valid(&value);
}

#[test]
fn missing_ambiguous_nested_and_cyclic_parents_are_rejected() {
    invalid(&Container { entries: vec![entry(b"c", Some(b"missing"), vec![])], model: 0 }, "missing parent");
    invalid(
        &Container {
            entries: vec![entry(b"p", None, vec![]), entry(b"p", None, vec![]), entry(b"c", Some(b"p"), vec![])],
            model: 0,
        },
        "ambiguous parent",
    );
    invalid(
        &Container { entries: vec![entry(b"a", Some(b"b"), vec![]), entry(b"b", Some(b"a"), vec![])], model: 0 },
        "cyclic parent",
    );
    invalid(&Container { entries: vec![entry(b"a", Some(b"a"), vec![])], model: 0 }, "cyclic parent");
    invalid(
        &Container {
            entries: vec![entry(b"p", None, vec![]), entry(b"c", Some(b"p"), vec![]), entry(b"g", Some(b"c"), vec![])],
            model: 0,
        },
        "nested or cyclic",
    );
    invalid(&Container { entries: vec![entry(b"c", Some(b""), vec![])], model: 0 }, "empty parent");
}

#[test]
fn raw_byte_names_and_unused_parent_labels_are_valid() {
    let mut value = container(vec![integer()]);
    value.entries[0].name = vec![0xff, b'\n'];
    value.entries[0].dictionary.parent_label = vec![0xfe];
    value.entries[0].dictionary.cu_name = vec![0x80];
    value.entries[0].dictionary.types[0].name = vec![0xfe];
    valid(&value);
}

#[test]
fn every_name_slot_rejects_nul() {
    for slot in 0..11 {
        let mut value = container(vec![
            integer(),
            ty(Kind::Struct { size: 4, members: vec![Member { name: b"m".to_vec(), ty: TypeId(1), offset: 0 }] }),
            ty(Kind::Enum { size: 4, values: vec![Enumerator { name: b"v".to_vec(), value: -1 }] }),
        ]);
        let d = &mut value.entries[0].dictionary;
        d.objects.push(Binding { name: b"o".to_vec(), ty: TypeId(1) });
        d.functions.push(Binding { name: b"f".to_vec(), ty: TypeId(1) });
        d.variables.push(Binding { name: b"v".to_vec(), ty: TypeId(1) });
        d.labels.push(Label { name: b"l".to_vec(), last_type: TypeId(1) });
        let bad = b"a\0b".to_vec();
        match slot {
            0 => value.entries[0].name = bad,
            1 => d.parent = Some(bad),
            2 => d.parent_label = bad,
            3 => d.cu_name = bad,
            4 => d.types[0].name = bad,
            5 => {
                if let Kind::Struct { members, .. } = &mut d.types[1].kind {
                    members[0].name = bad;
                }
            }
            6 => {
                if let Kind::Enum { values, .. } = &mut d.types[2].kind {
                    values[0].name = bad;
                }
            }
            7 => d.objects[0].name = bad,
            8 => d.functions[0].name = bad,
            9 => d.labels[0].name = bad,
            10 => d.variables[0].name = bad,
            _ => unreachable!(),
        }
        invalid(&value, "embedded NUL");
    }
}

#[test]
fn binding_and_label_references_are_validated() {
    for slot in 0..4 {
        let mut value = container(vec![integer()]);
        let bad = Binding { name: b"bad".to_vec(), ty: TypeId(2) };
        let d = &mut value.entries[0].dictionary;
        match slot {
            0 => d.objects.push(bad),
            1 => d.functions.push(bad),
            2 => d.variables.push(bad),
            3 => d.labels.push(Label { name: b"bad".to_vec(), last_type: TypeId(2) }),
            _ => unreachable!(),
        }
        invalid(&value, "unresolved CTF type ID");
    }
    let mut value = container(vec![]);
    let d = &mut value.entries[0].dictionary;
    d.objects.push(Binding { name: b"unknown".to_vec(), ty: TypeId(0) });
    d.labels.push(Label { name: b"empty".to_vec(), last_type: TypeId(0) });
    valid(&value);
}

#[test]
fn budgets_are_global_and_exact() {
    let value = Container {
        model: 0,
        entries: vec![entry(b"", None, vec![integer()]), entry(b"", None, vec![ty(Kind::Pointer(TypeId(1)))])],
    };
    // Each dict header52, entry/name/label/cu strings3, anonymous type1;
    // records16 and12. Pointer contributes one reference.
    let exact = Limits { max_bytes: 140, max_types: 2, max_references: 1, max_strings: 8, max_dictionaries: 2 };
    validate(&value, exact).unwrap();
    for dimension in 0..5 {
        let mut limits = exact;
        match dimension {
            0 => limits.max_bytes -= 1,
            1 => limits.max_types -= 1,
            2 => limits.max_references -= 1,
            3 => limits.max_strings -= 1,
            4 => limits.max_dictionaries -= 1,
            _ => unreachable!(),
        }
        assert!(validate(&value, limits).is_err());
    }
    let mut overflow = usize::MAX;
    assert!(charge(&mut overflow, 1, usize::MAX, "test").is_err());
}

#[test]
fn all_forward_kinds_are_supported() {
    for kind in 6..=8 {
        valid(&container(vec![ty(Kind::Forward { kind })]));
    }
    for kind in [0, 1, 5, 9, 14, 255] {
        invalid(&container(vec![ty(Kind::Forward { kind })]), "forward target kind");
    }
}

#[test]
fn malformed_scalar_encodings_are_rejected() {
    invalid(&container(vec![ty(Kind::Integer { size: 4, encoding: 0x1000_0020 })]), "integer encoding");
    invalid(&container(vec![ty(Kind::Integer { size: 1, encoding: 9 })]), "exceeds its size");
    invalid(&container(vec![ty(Kind::Integer { size: u64::MAX, encoding: 0 })]), "short size record");
    for format in 1..=12 {
        valid(&container(vec![ty(Kind::Float { size: 16, encoding: (format << 24) | 128 })]));
    }
    invalid(&container(vec![ty(Kind::Float { size: 4, encoding: 32 })]), "floating-point encoding");
    valid(&container(vec![ty(Kind::Enum { size: u64::MAX, values: vec![] })]));
    invalid(
        &container(vec![ty(Kind::Enum { size: 4, values: vec![Enumerator { name: vec![], value: 0 }] })]),
        "enumerator name",
    );
}

#[test]
fn large_and_overlapping_members_are_supported_without_overflow() {
    for kind in [6, 7] {
        let members = vec![
            Member { name: b"a".to_vec(), ty: TypeId(0), offset: u64::MAX },
            Member { name: b"b".to_vec(), ty: TypeId(0), offset: u64::MAX },
        ];
        let aggregate =
            if kind == 6 { Kind::Struct { size: u64::MAX, members } } else { Kind::Union { size: u64::MAX, members } };
        valid(&container(vec![ty(aggregate)]));
    }
    invalid(
        &container(vec![ty(Kind::Struct {
            size: 1,
            members: vec![Member { name: vec![], ty: TypeId(0), offset: 9 }],
        })]),
        "offset exceeds",
    );
}

#[test]
fn slices_accept_qualified_enums_and_reject_invalid_bases() {
    let mut value = container(vec![
        ty(Kind::Enum { size: 4, values: vec![] }),
        ty(Kind::Const(TypeId(1))),
        ty(Kind::Slice { size: 1, base: TypeId(2), offset: 3, bits: 5 }),
    ]);
    valid(&value);
    value.entries[0].dictionary.types[2].kind = Kind::Slice { size: 1, base: TypeId(0), offset: 0, bits: 1 };
    invalid(&value, "void base");
    value.entries[0].dictionary.types[2].kind = Kind::Slice { size: 1, base: TypeId(2), offset: 31, bits: 2 };
    invalid(&value, "exceeds base size");
    value.entries[0].dictionary.types[2].kind = Kind::Slice { size: 1, base: TypeId(3), offset: 0, bits: 1 };
    invalid(&value, "no scalar base");
}

#[test]
fn deep_graphs_use_constant_call_stack() {
    let count = 100_000_u32;
    let mut types = Vec::new();
    types.push(integer());
    for n in 1..count {
        types.push(ty(Kind::Typedef(TypeId(n))));
    }
    types.push(ty(Kind::Slice { size: 1, base: TypeId(count), offset: 0, bits: 1 }));
    valid(&container(types));
    let mut types = Vec::new();
    for n in 1..count {
        types.push(ty(Kind::Const(TypeId(n + 1))));
    }
    types.push(ty(Kind::Const(TypeId(1))));
    valid(&container(types));
}

#[test]
fn cumulative_budgets_keep_parent_scopes_separate() {
    let first = container(vec![integer()]);
    let second = container(vec![integer()]);
    let limits = Limits { max_types: 1, ..Limits::default() };
    validate(&first, limits).unwrap();
    validate(&second, limits).unwrap();
    assert!(validate_many([&first, &second], limits).is_err());
    let parent = Container { model: 0, entries: vec![entry(b"p", None, vec![])] };
    let child = Container { model: 0, entries: vec![entry(b"c", Some(b"p"), vec![])] };
    assert!(validate_many([&parent, &child], Limits::default()).is_err());
}

#[test]
fn root_visible_names_are_unique_within_c_namespaces() {
    let mut value = container(vec![integer(), integer()]);
    for ty in &mut value.entries[0].dictionary.types {
        ty.name = b"same".to_vec();
        ty.root = true;
    }
    invalid(&value, "duplicate root-visible name");
    value.entries[0].dictionary.types[1].root = false;
    valid(&value);
    value.entries[0].dictionary.types[1].root = true;
    value.entries[0].dictionary.types[1].kind = Kind::Struct { size: 0, members: vec![] };
    valid(&value);
    let mut forward = ty(Kind::Forward { kind: 6 });
    forward.root = true;
    forward.name = b"same".to_vec();
    value.entries[0].dictionary.types.push(forward);
    invalid(&value, "duplicate root-visible name");
    value.entries[0].dictionary.types[2].kind = Kind::Forward { kind: 7 };
    valid(&value);
}

#[test]
fn errors_do_not_copy_arbitrarily_large_names() {
    let mut value = container(vec![integer()]);
    value.entries[0].name = vec![b'x'; 100_000];
    let limits = Limits { max_strings: 2, ..Limits::default() };
    let error = validate(&value, limits).unwrap_err();
    assert!(format!("{error:#}").len() < 1024);
}

#[test]
fn zero_function_arguments_preserve_unknowns_without_ambiguous_sentinels() {
    valid(&container(vec![ty(Kind::Function { returns: TypeId(0), args: vec![], variadic: false })]));
    valid(&container(vec![ty(Kind::Function { returns: TypeId(0), args: vec![TypeId(0)], variadic: true })]));
    valid(&container(vec![ty(Kind::Function {
        returns: TypeId(0),
        args: vec![TypeId(0), TypeId(1)],
        variadic: false,
    })]));
    invalid(
        &container(vec![ty(Kind::Function { returns: TypeId(0), args: vec![TypeId(0)], variadic: false })]),
        "varargs sentinel",
    );
}

#[test]
fn usage_reports_the_budget_dimensions() {
    let value = container(vec![integer(), ty(Kind::Pointer(TypeId(1)))]);
    assert_eq!(
        usage(&value, Limits::default()).unwrap(),
        Usage { bytes: 89, strings: 9, types: 2, references: 1, dictionaries: 1 }
    );
}
