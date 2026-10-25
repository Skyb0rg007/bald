pub fn virtual_input(case: &str) -> String {
    match case {
        "empty" => String::new(),
        "lower" => "view.natvis".into(),
        "upper" => "VIEW.NATVIS".into(),
        "normalized" => "folder\\view.natvis".into(),
        "mixed" => "Directory/Subdir/VIEW.Natvis".repeat(8),
        "slashes" => "/".repeat(256),
        "unicode" => "目录/VIEW/é😀Β.Natvis".repeat(8),
        "nul" => "A\0B/C.NATVIS".into(),
        _ => {
            let length: usize = case.parse().unwrap();
            "Directory/VIEW.Natvis"
                .bytes()
                .cycle()
                .take(length)
                .map(char::from)
                .collect()
        }
    }
}
