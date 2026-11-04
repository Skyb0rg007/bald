use std::process::Command;

use bald_ctf_types::{
    Binding, CHILD_BIT, Container, Dictionary, Endian, Entry, Enumerator, Kind, Label, Limits, Member, ReadContext,
    Type, TypeId,
};

use super::write;

fn fixture(endian: Endian) -> Container {
    let kinds = [
        Kind::Unknown,
        Kind::Integer { size: 4, encoding: 0x0100_0020 },
        Kind::Float { size: 4, encoding: 0x0100_0020 },
        Kind::Pointer(TypeId(2)),
        Kind::Array { element: TypeId(2), index: TypeId(2), count: 7 },
        Kind::Function { returns: TypeId(2), args: vec![TypeId(4)], variadic: false },
        Kind::Struct {
            size: (1 << 29) + 4,
            members: vec![Member { name: b"far".to_vec(), ty: TypeId(2), offset: 1 << 32 }],
        },
        Kind::Union {
            size: u64::from(u32::MAX) + 1,
            members: vec![Member { name: b"u".to_vec(), ty: TypeId(2), offset: 0 }],
        },
        Kind::Enum { size: u64::from(u32::MAX) + 9, values: vec![Enumerator { name: b"minus".to_vec(), value: -1 }] },
        Kind::Forward { kind: 6 },
        Kind::Typedef(TypeId(2)),
        Kind::Volatile(TypeId(2)),
        Kind::Const(TypeId(2)),
        Kind::Restrict(TypeId(4)),
        Kind::Slice { size: 4, base: TypeId(2), offset: 1, bits: 3 },
        Kind::Function { returns: TypeId(2), args: vec![TypeId(4), TypeId(2)], variadic: true },
    ];
    let types = kinds
        .into_iter()
        .enumerate()
        .map(|(i, kind)| Type {
            name: if matches!(kind, Kind::Slice { .. }) { vec![] } else { format!("t{i}").into_bytes() },
            root: i != 14,
            kind,
        })
        .collect();
    Container {
        model: 0,
        entries: vec![Entry {
            name: b".ctf".to_vec(),
            dictionary: Dictionary {
                endian,
                types,
                objects: vec![
                    Binding { name: b"a".to_vec(), ty: TypeId(7) },
                    Binding { name: b"z".to_vec(), ty: TypeId(2) },
                ],
                functions: vec![
                    Binding { name: b"f".to_vec(), ty: TypeId(6) },
                    Binding { name: b"g".to_vec(), ty: TypeId(16) },
                ],
                variables: vec![Binding { name: b"v".to_vec(), ty: TypeId(5) }],
                labels: vec![Label { name: b"all".to_vec(), last_type: TypeId(16) }],
                parent_label: b"parent label".to_vec(),
                cu_name: b"unit.c".to_vec(),
                ..Dictionary::default()
            },
        }],
    }
}

fn decode(bytes: &[u8]) -> Container {
    bald_ctf_read::read(bytes, ReadContext::default(), Limits::default()).unwrap()
}

#[test]
fn all_kinds_both_endians_roundtrip() {
    for endian in [Endian::Little, Endian::Big] {
        let container = fixture(endian);
        let bytes = write(&container, Limits::default()).unwrap();
        assert_eq!(&bytes[..4], if endian == Endian::Little { &[0xf2, 0xdf, 4, 6] } else { &[0xdf, 0xf2, 4, 6] });
        assert_eq!(decode(&bytes), container);
        assert_eq!(write(&decode(&bytes), Limits::default()).unwrap(), bytes);
    }
}

#[test]
fn archive_has_le_header_and_preserves_be_child() {
    let mut container = fixture(Endian::Little);
    container.model = 2;
    container.entries.push(Entry {
        name: b"child.c".to_vec(),
        dictionary: Dictionary {
            endian: Endian::Big,
            parent: Some(b".ctf".to_vec()),
            cu_name: b"child.c".to_vec(),
            types: vec![Type { name: b"child_int".to_vec(), root: true, kind: Kind::Typedef(TypeId(2)) }],
            variables: vec![Binding { name: b"local".to_vec(), ty: TypeId(CHILD_BIT | 1) }],
            ..Dictionary::default()
        },
    });
    let bytes = write(&container, Limits::default()).unwrap();
    assert_eq!(&bytes[..8], &0x8b47_f2a4_d762_3eebu64.to_le_bytes());
    assert_eq!(&bytes[8..16], &2u64.to_le_bytes());
    assert_eq!(&bytes[16..24], &2u64.to_le_bytes());
    let ctfs = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    assert_eq!(ctfs, 72);
    let size = u64::from_le_bytes(bytes[ctfs..ctfs + 8].try_into().unwrap()) as usize;
    assert_eq!(&bytes[ctfs + 8..ctfs + 12], &[0xf2, 0xdf, 4, 6]);
    assert!(size > 52 + 8);
    assert_eq!(decode(&bytes), container);
}

#[test]
fn symbol_indexes_are_sorted_and_internal() {
    let mut container = fixture(Endian::Little);
    container.entries[0].dictionary.objects.reverse();
    let bytes = write(&container, Limits::default()).unwrap();
    assert_eq!(decode(&bytes).entries[0].dictionary.objects[0].name, b"a");
    let offset = u32::from_le_bytes(bytes[28..32].try_into().unwrap()) as usize + 52;
    for word in bytes[offset..offset + 8].as_chunks::<4>().0 {
        assert_eq!(u32::from_le_bytes(*word) & CHILD_BIT, 0);
    }
}

#[test]
fn deterministic_strings_and_limits() {
    let container = fixture(Endian::Little);
    let bytes = write(&container, Limits::default()).unwrap();
    let equal = write(&container, Limits::default()).unwrap();
    assert_eq!(bytes, equal);
    let exact = Limits { max_bytes: bytes.len(), ..Limits::default() };
    assert!(write(&container, Limits { max_bytes: bytes.len() - 1, ..exact }).is_err());
    assert!(write(&container, Limits { max_strings: 1, ..exact }).is_err());
    assert!(write(&container, Limits { max_types: 1, ..exact }).is_err());
    assert!(write(&container, Limits { max_references: 1, ..exact }).is_err());
    assert!(write(&container, Limits { max_dictionaries: 0, ..exact }).is_err());
}

#[test]
fn long_member_threshold_and_size_sentinel() {
    for size in [(1 << 29) - 1, 1 << 29, u64::from(u32::MAX) - 1, u64::from(u32::MAX), u64::MAX] {
        let mut container = fixture(Endian::Big);
        container.entries[0].dictionary.types[6].kind =
            Kind::Struct { size, members: vec![Member { name: b"at_zero".to_vec(), ty: TypeId(2), offset: 0 }] };
        let bytes = write(&container, Limits::default()).unwrap();
        assert_eq!(decode(&bytes), container);
    }
}

#[test]
fn gnu_objdump_accepts_native_archive() {
    if !std::path::Path::new("/usr/bin/objdump").exists()
        || !std::path::Path::new("/usr/bin/objcopy").exists()
        || !std::path::Path::new("/usr/bin/cc").exists()
    {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("input.c");
    let object = temp.path().join("input.o");
    let ctf = temp.path().join("native.ctf");
    std::fs::write(&source, b"int anchor;\n").unwrap();
    let container = Container {
        model: 2,
        entries: vec![
            Entry {
                name: b".ctf".to_vec(),
                dictionary: Dictionary {
                    types: vec![Type {
                        name: b"native_int".to_vec(),
                        root: true,
                        kind: Kind::Integer { size: 4, encoding: 0x0100_0020 },
                    }],
                    objects: vec![Binding { name: b"anchor".to_vec(), ty: TypeId(1) }],
                    ..Dictionary::default()
                },
            },
            Entry {
                name: b"child.c".to_vec(),
                dictionary: Dictionary {
                    parent: Some(b".ctf".to_vec()),
                    cu_name: b"child.c".to_vec(),
                    types: vec![Type { name: b"native_alias".to_vec(), root: true, kind: Kind::Typedef(TypeId(1)) }],
                    ..Dictionary::default()
                },
            },
        ],
    };
    std::fs::write(&ctf, write(&container, Limits::default()).unwrap()).unwrap();
    assert!(Command::new("/usr/bin/cc").arg("-c").arg(&source).arg("-o").arg(&object).status().unwrap().success());
    assert!(
        Command::new("/usr/bin/objcopy")
            .arg("--add-section")
            .arg(format!(".ctf={}", ctf.display()))
            .arg(&object)
            .status()
            .unwrap()
            .success()
    );
    let output = Command::new("/usr/bin/objdump").arg("--ctf=.ctf").arg(&object).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(text.contains("native_int"), "{text}");
    assert!(text.contains("native_alias"), "{text}");
    assert!(text.contains("anchor -> 0x1"), "{text}");
    for endian in [Endian::Little, Endian::Big] {
        std::fs::write(&ctf, write(&fixture(endian), Limits::default()).unwrap()).unwrap();
        assert!(
            Command::new("/usr/bin/objcopy")
                .arg("--update-section")
                .arg(format!(".ctf={}", ctf.display()))
                .arg(&object)
                .status()
                .unwrap()
                .success()
        );
        let output = Command::new("/usr/bin/objdump").arg("--ctf=.ctf").arg(&object).output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(text.contains("t8"), "{text}");
        assert!(text.contains("minus"), "{text}");
        assert!(text.contains("g -> 0x10"), "{text}");
        assert!(text.contains("[0x100000000] far: ID 0x2"), "{text}");
    }
}

#[test]
fn gnu_member_iteration_reads_long_layout_threshold_in_both_endians() {
    if ["/usr/bin/objdump", "/usr/bin/objcopy", "/usr/bin/cc"].iter().any(|tool| !std::path::Path::new(tool).exists()) {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("input.c");
    let object = temp.path().join("input.o");
    let ctf = temp.path().join("native.ctf");
    std::fs::write(&source, "int anchor;\n").unwrap();
    assert!(Command::new("/usr/bin/cc").arg("-c").arg(&source).arg("-o").arg(&object).status().unwrap().success());
    let mut first = true;
    for endian in [Endian::Little, Endian::Big] {
        for size in [(1 << 29) - 1, 1 << 29, (1 << 29) + 4, u64::from(u32::MAX) - 1] {
            for union in [false, true] {
                let offset = if union || size < 1 << 29 { 0 } else { (size - 4) * 8 };
                let members = vec![Member { name: b"tail".to_vec(), ty: TypeId(1), offset }];
                let kind = if union { Kind::Union { size, members } } else { Kind::Struct { size, members } };
                let container = Container {
                    model: 0,
                    entries: vec![Entry {
                        name: b".ctf".to_vec(),
                        dictionary: Dictionary {
                            endian,
                            types: vec![
                                Type {
                                    name: b"int".to_vec(),
                                    root: true,
                                    kind: Kind::Integer { size: 4, encoding: 0x0100_0020 },
                                },
                                Type { name: b"boundary".to_vec(), root: true, kind },
                            ],
                            ..Dictionary::default()
                        },
                    }],
                };
                let bytes = write(&container, Limits::default()).unwrap();
                assert_eq!(decode(&bytes), container);
                std::fs::write(&ctf, bytes).unwrap();
                let flag = if first { "--add-section" } else { "--update-section" };
                first = false;
                assert!(
                    Command::new("/usr/bin/objcopy")
                        .arg(flag)
                        .arg(format!(".ctf={}", ctf.display()))
                        .arg(&object)
                        .status()
                        .unwrap()
                        .success()
                );
                let output = Command::new("/usr/bin/objdump").arg("--ctf=.ctf").arg(&object).output().unwrap();
                let text = String::from_utf8_lossy(&output.stdout);
                assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
                assert!(
                    text.contains(&format!("[0x{offset:x}] tail: ID 0x1")),
                    "{endian:?} size={size} union={union}\n{text}"
                );
            }
        }
    }
}

#[test]
fn zero_local_types_and_identity_only_archive_members_survive() {
    let container = Container {
        model: 2,
        entries: vec![
            Entry {
                name: b".ctf".to_vec(),
                dictionary: Dictionary {
                    types: vec![Type {
                        name: b"int".to_vec(),
                        root: true,
                        kind: Kind::Integer { size: 4, encoding: 0x0100_0020 },
                    }],
                    ..Dictionary::default()
                },
            },
            Entry {
                name: b"bindings.c".to_vec(),
                dictionary: Dictionary {
                    parent: Some(b".ctf".to_vec()),
                    cu_name: b"bindings.c".to_vec(),
                    objects: vec![Binding { name: b"parent_object".to_vec(), ty: TypeId(1) }],
                    variables: vec![Binding { name: b"void_variable".to_vec(), ty: TypeId(0) }],
                    ..Dictionary::default()
                },
            },
            Entry {
                name: b"identity.c".to_vec(),
                dictionary: Dictionary {
                    parent: Some(b".ctf".to_vec()),
                    cu_name: b"identity.c".to_vec(),
                    ..Dictionary::default()
                },
            },
        ],
    };
    let bytes = write(&container, Limits::default()).unwrap();
    assert_eq!(decode(&bytes), container);
    let names = u64::from_le_bytes(bytes[24..32].try_into().unwrap()) as usize;
    let ctfs = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let mut previous_end = ctfs;
    for (entry, row) in container.entries.iter().zip(bytes[40..ctfs].as_chunks::<16>().0) {
        let name = names + u64::from_le_bytes(row[..8].try_into().unwrap()) as usize;
        assert_eq!(&bytes[name..name + entry.name.len() + 1], [&entry.name[..], &[0]].concat());
        let start = ctfs + u64::from_le_bytes(row[8..].try_into().unwrap()) as usize;
        assert_eq!(start % 8, 0);
        assert!(start >= previous_end && start - previous_end <= 7);
        let size = u64::from_le_bytes(bytes[start..start + 8].try_into().unwrap()) as usize;
        let dict = &bytes[start + 8..start + size];
        let strings = u32::from_le_bytes(dict[44..48].try_into().unwrap()) as usize;
        let string_size = u32::from_le_bytes(dict[48..52].try_into().unwrap()) as usize;
        assert_eq!(size, 8 + 52 + strings + string_size);
        previous_end = start + size;
    }
}

#[test]
fn archive_framing_is_included_in_output_byte_limit() {
    let mut container = Container::default();
    for i in 0..16 {
        container.entries.push(Entry { name: format!("entry{i:02}").into_bytes(), dictionary: Dictionary::default() });
    }
    let bytes = write(&container, Limits::default()).unwrap();
    let tight = Limits { max_bytes: bytes.len() - 1, ..Limits::default() };
    // The represented dictionary budget fits. The additional GNU archive
    // directory, length words and padding still have to obey the byte limit.
    bald_ctf_validate::validate(&container, tight).unwrap();
    assert!(write(&container, tight).is_err());
}

#[test]
fn zero_function_arguments_preserve_varargs_sentinel_distinction() {
    for endian in [Endian::Little, Endian::Big] {
        for args in [vec![], vec![TypeId(0), TypeId(2)], vec![TypeId(2), TypeId(0)]] {
            let mut container = fixture(endian);
            container.entries[0].dictionary.types[5].kind = Kind::Function { returns: TypeId(0), args, variadic: true };
            let bytes = write(&container, Limits::default()).unwrap();
            assert_eq!(decode(&bytes), container);
        }
        let mut container = fixture(endian);
        container.entries[0].dictionary.types[5].kind =
            Kind::Function { returns: TypeId(0), args: vec![TypeId(2), TypeId(0)], variadic: false };
        assert!(write(&container, Limits::default()).is_err());
    }
}

#[test]
fn duplicate_archive_member_names_share_string_storage() {
    let mut container =
        Container { model: 2, entries: vec![Entry { name: b".ctf".to_vec(), dictionary: Dictionary::default() }] };
    for cu in [b"one.c", b"two.c"] {
        container.entries.push(Entry {
            name: b"duplicate.c".to_vec(),
            dictionary: Dictionary { parent: Some(b".ctf".to_vec()), cu_name: cu.to_vec(), ..Dictionary::default() },
        });
    }
    let bytes = write(&container, Limits::default()).unwrap();
    assert_eq!(decode(&bytes), container);
    let first = u64::from_le_bytes(bytes[56..64].try_into().unwrap());
    let second = u64::from_le_bytes(bytes[72..80].try_into().unwrap());
    assert_eq!(first, second);
    let names = u64::from_le_bytes(bytes[24..32].try_into().unwrap()) as usize;
    assert_eq!(&bytes[names..], b".ctf\0duplicate.c\0");
}
