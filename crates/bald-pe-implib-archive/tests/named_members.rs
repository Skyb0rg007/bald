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
                    let actual = write_named(dll, &members, &names, &symbols).unwrap();
                    assert_eq!(
                        actual, expected,
                        "count={count}, named={named}, order={order}, dll={dll}"
                    );
                }
            }
        }
        assert_eq!(
            write("t.dll", &members, &symbols).unwrap(),
            reference::write("t.dll", &members, &symbols).unwrap()
        );
    }
}

#[test]
fn indexed_member_number_limit_keeps_its_error() {
    let members = vec![Vec::new(); 65536];
    let symbols = vec![(b"last".to_vec(), 65535)];
    let names = vec![(65535, "last_object.o".into())];
    let error = write_named("t.dll", &members, &names, &symbols).unwrap_err();
    let expected = reference::write_named("t.dll", &members, &names, &symbols).unwrap_err();
    assert_eq!(error.to_string(), expected.to_string());
    assert_eq!(
        error.to_string(),
        "PE import-library has too many members for its second linker member"
    );
}
