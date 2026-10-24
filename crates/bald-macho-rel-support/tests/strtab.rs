mod reference;

use bald_macho_rel_support::Strtab;

#[test]
fn indexed_names_preserve_the_original_offsets_through_edits_and_growth() {
    for seed in 0..32u64 {
        for long in [false, true] {
            let mut actual = Strtab::new();
            let mut expected = reference::Strtab::new();
            let mut state = 0x123456789abcdef0u64 ^ seed;
            let mut transient = Vec::new();
            for i in 0..4096 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let id = state as usize % 1024;
                transient.clear();
                if long {
                    transient.extend_from_slice(b"_ZN17component_name".repeat(12).as_slice());
                }
                transient.extend_from_slice(format!("symbol_{id}").as_bytes());
                if id.is_multiple_of(7) {
                    transient.extend_from_slice(&[0, 0xff, 0]);
                }
                let name = if i % 11 == 0 { &[][..] } else { &transient };
                assert_eq!(actual.intern(name).unwrap(), expected.intern(name).unwrap());
                transient.fill(0xa5);
            }
            for id in (0..1024usize).rev() {
                let mut name = if long {
                    b"_ZN17component_name".repeat(12)
                } else {
                    vec![]
                };
                name.extend_from_slice(format!("symbol_{id}").as_bytes());
                if id.is_multiple_of(7) {
                    name.extend_from_slice(&[0, 0xff, 0]);
                }
                assert_eq!(
                    actual.intern(&name).unwrap(),
                    expected.intern(&name).unwrap()
                );
            }
        }
    }
}

#[test]
fn singleton_empty_and_prefix_names_preserve_ids() {
    for first in [b"a".as_slice(), b"ab", b"\0", b"a\0b", b"\xff\xfe"] {
        let mut actual = Strtab::default();
        let mut expected = reference::Strtab::default();
        for name in [
            &[][..],
            first,
            first,
            &first[..first.len() - 1],
            b"next",
            first,
            &[][..],
        ] {
            assert_eq!(actual.intern(name).unwrap(), expected.intern(name).unwrap());
        }
    }
}
