use bald_pe_write_types::find_mangle;

/// Find a decorated spelling of `query` in `defined`, returning its index.
fn find(query: &str, i386: bool, gnu: bool, defined: &[Vec<u8>]) -> Option<usize> {
    let found = find_mangle(query, i386, gnu, defined.iter().map(Vec::as_slice))?;
    Some(defined.iter().position(|symbol| symbol.as_ptr() == found.as_ptr()).unwrap())
}

#[test]
fn long_and_short_names_take_spellings_by_priority_then_first_match() {
    for length in [1, 7, 58, 59, 60, 61, 62, 63, 64, 65, 127, 4096] {
        for stem in ["x".repeat(length), format!("λ{}", "y".repeat(length))] {
            let query = format!("_{stem}");
            let spellings: Vec<Vec<u8>> = [
                format!("{query}@4"),
                format!("{query}@8"),
                format!("@{stem}@4"),
                format!("{stem}@@8"),
                format!("?{stem}@@YAXXZ"),
                format!("?{query}@@YAHXZ"),
                "irrelevant".into(),
            ]
            .into_iter()
            .map(String::into_bytes)
            .collect();
            // Reversed, so the order of the defined list and of the
            // spellings' priority disagree.
            let mut defined = spellings.clone();
            defined.reverse();
            let index = |spelling: usize| Some(spellings.len() - 1 - spelling);
            assert_eq!(find(&query, true, false, &defined), index(1), "length {length}");
            assert_eq!(find(&query, true, true, &defined), index(1));
            assert_eq!(find(&query, false, false, &defined), index(5));
            assert_eq!(find(&query, false, true, &defined), None);
            // Without stdcall or fastcall spellings, MSVC's vectorcall and
            // C++ spellings remain; GNU accepts neither.
            let msvc_only = &defined[1..4];
            assert_eq!(find(&query, true, false, msvc_only), Some(2));
            assert_eq!(find(&query, true, false, &msvc_only[..2]), Some(1));
            assert_eq!(find(&query, true, true, msvc_only), None);
            assert_eq!(find(&stem, true, false, &defined), None, "i386 names need a leading underscore");
        }
    }
}

#[test]
fn unusual_utf8_names_and_non_utf8_symbol_tails_keep_literal_matching() {
    for query in ["__", "_a@b", "_x\0y", "_🦀", "_{}%\\"] {
        let plain = &query[1..];
        for (spelling, i386, gnu) in [
            (format!("{query}@"), true, true),
            (format!("@{plain}@"), true, true),
            (format!("{plain}@@"), true, false),
            (format!("?{plain}@@Y"), true, false),
            (format!("?{query}@@Y"), false, false),
        ] {
            let mut symbol = spelling.into_bytes();
            symbol.extend_from_slice(&[0xff, 0, 0x80]);
            let defined = [b"other".to_vec(), symbol];
            assert_eq!(find(query, i386, gnu, &defined), Some(1), "{query:?}");
            assert_eq!(find(query, i386, !gnu, &defined), gnu.then_some(1), "{query:?}");
        }
    }
}
