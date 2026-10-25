mod reference;

use bald_pe_write_types::find_mangle;

#[test]
fn scratch_prefixes_keep_priority_and_first_match_at_all_boundaries() {
    for length in [0, 1, 7, 16, 58, 59, 60, 61, 62, 63, 64, 65, 127, 256, 4096] {
        for stem in ["x".repeat(length), format!("λ{}", "y".repeat(length))] {
            for leading in ["", "_"] {
                let query = format!("{leading}{stem}");
                let plain = query.strip_prefix('_').unwrap_or(&query);
                let names: Vec<Vec<u8>> = [
                    format!("{query}@4"),
                    format!("{query}@8"),
                    format!("@{plain}@4"),
                    format!("@{plain}@8"),
                    format!("{plain}@@4"),
                    format!("{plain}@@8"),
                    format!("?{plain}@@YAXXZ"),
                    format!("?{plain}@@YAHXZ"),
                    format!("?{query}@@YAHXZ"),
                    "irrelevant".into(),
                ]
                .into_iter()
                .map(String::into_bytes)
                .collect();
                for mode in 0..4 {
                    let (i386, gnu) = (mode & 1 != 0, mode & 2 != 0);
                    for mask in 0..1024 {
                        let mut defined: Vec<_> = names
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| mask & (1 << i) != 0)
                            .map(|(_, s)| s.as_slice())
                            .collect();
                        if mask & 1 != 0 {
                            defined.reverse();
                        }
                        let expected =
                            reference::find_mangle(&query, i386, gnu, defined.iter().copied());
                        let actual = find_mangle(&query, i386, gnu, defined.iter().copied());
                        assert_eq!(actual, expected);
                        assert_eq!(actual.map(|s| s.as_ptr()), expected.map(|s| s.as_ptr()));
                    }
                }
            }
        }
    }
}

#[test]
fn unusual_utf8_names_and_non_utf8_symbol_tails_keep_literal_matching() {
    for query in [
        "", "_", "__", "_a@b", "?x", "_x\0y", "_🦀", "_{}%\\", "漢字",
    ] {
        let plain = query.strip_prefix('_').unwrap_or(query);
        let mut names = vec![
            format!("{query}@").into_bytes(),
            format!("@{plain}@").into_bytes(),
            format!("{plain}@@").into_bytes(),
            format!("?{plain}@@Y").into_bytes(),
        ];
        for name in &mut names {
            name.extend_from_slice(&[0xff, 0, 0x80]);
        }
        for mode in 0..4 {
            for skip in 0..5 {
                let defined: Vec<_> = names.iter().skip(skip).map(Vec::as_slice).collect();
                let a = find_mangle(query, mode & 1 != 0, mode & 2 != 0, defined.iter().copied());
                let b = reference::find_mangle(
                    query,
                    mode & 1 != 0,
                    mode & 2 != 0,
                    defined.iter().copied(),
                );
                assert_eq!(a, b);
                assert_eq!(a.map(|s| s.as_ptr()), b.map(|s| s.as_ptr()));
            }
        }
    }
}
