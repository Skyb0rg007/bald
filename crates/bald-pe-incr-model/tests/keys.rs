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
