mod reference;

use bald_pe_implib_archive::{write, write_named};

#[test]
fn named_archives_match_frozen_writer() {
    for count in [0, 1, 2, 15, 32, 257, 1024] {
        let members: Vec<_> = (0..count).map(|i| vec![i as u8; i % 129]).collect();
        let symbols: Vec<_> = (0..count)
            .flat_map(|i| {
                [
                    (format!("s{i:08x}").into_bytes(), i),
                    (b"alias".to_vec(), i),
                ]
            })
            .collect();
        for named in [0, 1, count / 2, count, count * 2 + 3] {
            for order in 0..4 {
                let mut names: Vec<_> = (0..named)
                    .map(|i| {
                        let index = match order {
                            0 | 1 => i,
                            2 => (i * 37 + 17) % (count + 3),
                            _ => i / 2,
                        };
                        let name = match i % 7 {
                            0 => String::new(),
                            1 => "x".repeat(15),
                            2 => "x".repeat(16),
                            3 => format!("directory/object_{i:08x}.o"),
                            4 => format!("unicode_λ_{i}.o"),
                            _ => format!("m{i}.o"),
                        };
                        (index, name)
                    })
                    .collect();
                if order == 1 {
                    names.reverse();
                }
                // Even unusable indices still contribute their long names.
                names.push((usize::MAX, "ignored_long_object_name.o".into()));
                for dll in ["t.dll", "a_library_with_a_long_name.dll"] {
                    let expected = reference::write_named(dll, &members, &names, &symbols).unwrap();
                    let actual = write_named(dll.as_bytes(), &members, &names, &symbols).unwrap();
                    assert_eq!(
                        actual, expected,
                        "count={count}, named={named}, order={order}, dll={dll}"
                    );
                }
            }
        }
        assert_eq!(
            write(b"t.dll", &members, &symbols).unwrap(),
            reference::write("t.dll", &members, &symbols).unwrap()
        );
    }
}

#[test]
fn indexed_member_number_limit_keeps_its_error() {
    let members = vec![Vec::new(); 65536];
    let symbols = vec![(b"last".to_vec(), 65535)];
    let names = vec![(65535, "last_object.o".into())];
    let error = write_named(b"t.dll", &members, &names, &symbols).unwrap_err();
    let expected = reference::write_named("t.dll", &members, &names, &symbols).unwrap_err();
    assert_eq!(error.to_string(), expected.to_string());
    assert!(error.downcast_ref::<std::num::TryFromIntError>().is_some());
    assert!(
        expected
            .downcast_ref::<std::num::TryFromIntError>()
            .is_some()
    );
    assert_eq!(
        error.to_string(),
        "PE import-library has too many members for its second linker member"
    );
}

#[test]
fn index_payloads_preserve_padding_sort_stability_and_member_offsets() {
    for (members, symbols) in [
        (0, 0),
        (1, 0),
        (1, 1),
        (2, 17),
        (17, 1),
        (257, 4096),
        (2048, 8192),
    ] {
        let members: Vec<_> = (0..members).map(|i| vec![i as u8; i % 33]).collect();
        for width in [0, 1, 2, 15, 16, 17, 257] {
            for seed in [0usize, 1, 7] {
                let mut symbols: Vec<_> = (0..symbols)
                    .map(|i| {
                        let name = (0..width)
                            .map(|at| 1 + ((i / 3 * 17 + at + seed) % 255) as u8)
                            .collect();
                        (name, (i * 37 + seed) % members.len())
                    })
                    .collect();
                if seed != 0 {
                    symbols.reverse();
                }
                for dll in ["x.dll", "long_library_name.dll"] {
                    assert_eq!(
                        write(dll.as_bytes(), &members, &symbols).unwrap(),
                        reference::write(dll, &members, &symbols).unwrap()
                    );
                }
            }
        }
    }
}

#[test]
fn unreferenced_members_above_the_u16_limit_remain_valid() {
    let members = vec![Vec::new(); 65536];
    for symbols in [
        vec![],
        vec![
            (b"last_addressable".to_vec(), 65534),
            (b"first".to_vec(), 0),
        ],
    ] {
        assert_eq!(
            write(b"x.dll", &members, &symbols).unwrap(),
            reference::write("x.dll", &members, &symbols).unwrap()
        );
    }
}

#[test]
fn invalid_offsets_still_panic_before_member_number_errors() {
    let members = vec![Vec::new(); 65536];
    for invalid in [65536, usize::MAX] {
        let symbols = vec![
            (b"number_overflow".to_vec(), 65535),
            (b"invalid".to_vec(), invalid),
        ];
        assert!(std::panic::catch_unwind(|| write(b"x.dll", &members, &symbols)).is_err());
        assert!(
            std::panic::catch_unwind(|| reference::write("x.dll", &members, &symbols)).is_err()
        );
    }
}
