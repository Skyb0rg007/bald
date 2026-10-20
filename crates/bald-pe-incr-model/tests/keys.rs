use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_NODUPLICATES};
use bald_pe_comdat::Comdat;
use bald_pe_incr_model::keys::{numbered, section_key, section_keys};
use bald_pe_write_types::InputSectionId;

#[test]
fn sparse_keys_match_canonical_ordinals_and_forward_associative_parents() {
    let names: [&[u8]; 8] = [
        b".tls$M",
        b".tls$M",
        b".text$A",
        b".CRT$XLC",
        b".CRT$XLD",
        b".text$B",
        b".CRT$XLE",
        b".tls$M",
    ];
    let mut bytes = vec![0u8; 20 + names.len() * 40];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&(names.len() as u16).to_le_bytes());
    for (si, name) in names.iter().enumerate() {
        bytes[20 + si * 40..20 + si * 40 + name.len()].copy_from_slice(name);
    }
    let object = CoffObject::parse("keys.obj", &bytes).unwrap();
    let roles = [
        None,
        None,
        Some(Comdat::Leader {
            key: b"a",
            selection: IMAGE_COMDAT_SELECT_ANY,
        }),
        Some(Comdat::Associative {
            parent: InputSectionId::from_usize_unchecked(2),
        }),
        Some(Comdat::Associative {
            parent: InputSectionId::from_usize_unchecked(6),
        }),
        Some(Comdat::Leader {
            key: b"b",
            selection: IMAGE_COMDAT_SELECT_NODUPLICATES,
        }),
        Some(Comdat::Associative {
            parent: InputSectionId::from_usize_unchecked(5),
        }),
        Some(Comdat::Discarded),
    ];
    let all = section_keys(&object, &roles);
    assert_eq!(all[0], b".tls$M\0#0");
    assert_eq!(all[1], b".tls$M\0#1");
    assert_eq!(all[7], b".tls$M\0#2");
    let mut ordinals = std::collections::BTreeMap::<&[u8], usize>::new();
    for si in 0..names.len() {
        let ordinal = if numbered(roles[si]) {
            let next = ordinals.entry(names[si]).or_default();
            let value = *next;
            *next += 1;
            value
        } else {
            0
        };
        assert_eq!(
            section_key(&object, &roles, si, ordinal),
            all[si],
            "section {si}"
        );
    }
}

fn object_bytes(names: &[&[u8]]) -> Vec<u8> {
    let mut bytes = vec![0; 20 + names.len() * 40];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&(names.len() as u16).to_le_bytes());
    for (index, name) in names.iter().enumerate() {
        bytes[20 + index * 40..20 + index * 40 + name.len()].copy_from_slice(name);
    }
    bytes
}

#[test]
fn associative_siblings_with_equal_names_have_distinct_identities() {
    let bytes = object_bytes(&[b".text", b".rdata", b".rdata", b".rdata"]);
    let object = CoffObject::parse("siblings.obj", &bytes).unwrap();
    let roles = [
        Some(Comdat::Leader {
            key: b"entry",
            selection: IMAGE_COMDAT_SELECT_ANY,
        }),
        Some(Comdat::Associative {
            parent: InputSectionId::from_usize_unchecked(0),
        }),
        Some(Comdat::Associative {
            parent: InputSectionId::from_usize_unchecked(0),
        }),
        Some(Comdat::Associative {
            parent: InputSectionId::from_usize_unchecked(0),
        }),
    ];
    let keys = section_keys(&object, &roles);
    assert_ne!(keys[1], keys[2]);
    assert_ne!(keys[2], keys[3]);
    for (index, key) in keys.iter().enumerate() {
        assert_eq!(&section_key(&object, &roles, index, 0), key);
    }
}

#[test]
fn forward_association_chains_include_their_distinct_roots() {
    let bytes = object_bytes(&[b".data", b".data", b".rdata", b".rdata", b".text", b".text"]);
    let object = CoffObject::parse("forward.obj", &bytes).unwrap();
    let roles = [
        Some(Comdat::Associative {
            parent: InputSectionId::from_usize_unchecked(2),
        }),
        Some(Comdat::Associative {
            parent: InputSectionId::from_usize_unchecked(3),
        }),
        Some(Comdat::Associative {
            parent: InputSectionId::from_usize_unchecked(4),
        }),
        Some(Comdat::Associative {
            parent: InputSectionId::from_usize_unchecked(5),
        }),
        Some(Comdat::Leader {
            key: b"first",
            selection: IMAGE_COMDAT_SELECT_ANY,
        }),
        Some(Comdat::Leader {
            key: b"second",
            selection: IMAGE_COMDAT_SELECT_ANY,
        }),
    ];
    let keys = section_keys(&object, &roles);
    assert_ne!(keys[0], keys[1]);
    for (index, key) in keys.iter().enumerate() {
        assert_eq!(&section_key(&object, &roles, index, 0), key);
    }
}

#[test]
fn deep_associations_keep_bounded_keys_without_recursive_expansion() {
    let names = vec![b".rdata".as_slice(); 4096];
    let bytes = object_bytes(&names);
    let object = CoffObject::parse("deep.obj", &bytes).unwrap();
    let mut roles = vec![Some(Comdat::Leader {
        key: b"root",
        selection: IMAGE_COMDAT_SELECT_ANY,
    })];
    roles.extend((1..names.len()).map(|index| {
        Some(Comdat::Associative {
            parent: InputSectionId::from_usize_unchecked(index - 1),
        })
    }));
    let keys = section_keys(&object, &roles);
    assert!(keys.iter().all(|key| key.len() == 19));
    assert_eq!(
        section_key(&object, &roles, names.len() - 1, 0),
        *keys.last().unwrap()
    );
}

#[test]
fn compact_keys_keep_each_sections_own_effects_through_association_chains() {
    use bald_pe_incr_model::keys::{fixed_position, shared};
    for selection in [IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_NODUPLICATES] {
        for root in [b".text".as_slice(), b".ctors"] {
            let names: Vec<&[u8]> = [root]
                .into_iter()
                .chain((0..70).map(|i| {
                    if i % 2 == 0 {
                        b".tls$M".as_slice()
                    } else {
                        b".text"
                    }
                }))
                .collect();
            let bytes = object_bytes(&names);
            let object = CoffObject::parse("effects.obj", &bytes).unwrap();
            let mut roles = vec![Some(Comdat::Leader {
                key: b"root",
                selection,
            })];
            roles.extend((1..names.len()).map(|index| {
                Some(Comdat::Associative {
                    parent: InputSectionId::from_usize_unchecked(index - 1),
                })
            }));
            for (si, key) in section_keys(&object, &roles).iter().enumerate() {
                assert_eq!(key.len(), 19);
                assert_eq!(fixed_position(key), names[si] != b".text", "section {si}");
                assert_eq!(shared(key), selection == IMAGE_COMDAT_SELECT_ANY);
                assert_eq!(section_key(&object, &roles, si, 0), *key);
            }
        }
    }
    for name in [
        b".CRT$XCU".as_slice(),
        b".ctors",
        b".dtors",
        b".init_array",
        b".fini_array.1",
    ] {
        let key = [name, b"\0#0"].concat();
        assert!(fixed_position(&key));
        assert!(!shared(&key));
    }
    assert!(!fixed_position(b".ctors_extra\0#0"));
}
