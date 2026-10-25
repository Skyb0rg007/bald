use bald_pdb_model::injected::virtual_name;

fn check(name: &str) {
    let expected = name.to_ascii_lowercase().replace('/', "\\");
    let actual = virtual_name(name);
    assert_eq!(actual, expected, "name={name:?}");
    assert_eq!(actual.capacity(), expected.capacity());
}

#[test]
fn ascii_lowercasing_and_separator_replacement_commute_for_utf8_names() {
    for name in [
        "",
        "view.natvis",
        "VIEW.NATVIS",
        "/",
        "\\",
        "A/B\\C",
        "../A/./B",
        "A\0B/C.NATVIS",
        "目录/Ä/VIEW.Σ.Natvis",
        "😀/Z/é/İ",
    ] {
        check(name);
    }
    assert_eq!(
        virtual_name("目录/Ä/VIEW.Σ.Natvis"),
        "目录\\Ä\\view.Σ.natvis"
    );
    for code in 0..128 {
        let c = char::from_u32(code).unwrap();
        check(&format!("PREFIX/{c}/Ä/VIEW.NATVIS/.."));
    }
    let alphabet: Vec<_> = "A/a\\Z/\0éÄΣ😀.natvis".chars().collect();
    for length in 0..1024 {
        let name: String = alphabet.iter().copied().cycle().take(length).collect();
        check(&name);
    }
}
