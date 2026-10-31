use bald_coff_types::IMAGE_FILE_MACHINE_AMD64;
use bald_pe_implib::import_library;
use bald_pe_write_types::ExportSymbol;

fn symbol(name: &str) -> ExportSymbol {
    ExportSymbol {
        symbol: None,
        name: name.to_owned().into(),
        ordinal: 1,
        explicit_ordinal: false,
        is_data: false,
        noname: false,
        private: false,
        is_constant: false,
        forwarder: None,
        renames: None,
    }
}

#[test]
fn long_dll_names_go_through_the_long_name_table() {
    let mut data = symbol("value");
    data.is_data = true;
    let name = "averylonglibraryname1.dll";
    let archive = import_library(
        IMAGE_FILE_MACHINE_AMD64,
        name.as_bytes(),
        &[symbol("run"), data],
    )
    .unwrap();
    let parsed = bald_coff_archive::Archive::parse(&archive).unwrap();
    assert_eq!(parsed.members.len(), 8);
    let header = |at: usize| &archive[at..at + 16];
    let mut at = 8;
    let mut names = Vec::new();
    while at < archive.len() {
        names.push(String::from_utf8_lossy(header(at)).trim_end().to_owned());
        let size: usize = std::str::from_utf8(&archive[at + 48..at + 58])
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        at += 60 + size + (size & 1);
    }
    assert_eq!(names[..3], ["/", "/", "//"]);
    assert!(names[3..].iter().all(|name| name.starts_with('/')));
    let actual: Vec<_> = parsed
        .names
        .iter()
        .skip(3)
        .map(|name| name.as_bytes())
        .collect();
    assert!(actual.contains(&b"averylonglibraryname1_dll_d000000.o".as_slice()));
    assert!(actual.contains(&b"averylonglibraryname1_dll_d000004.o".as_slice()));
    assert!(
        archive
            .windows(name.len() + 1)
            .any(|b| b == format!("{name}\0").as_bytes())
    );
    let index: Vec<&[u8]> = parsed.index.iter().map(|(symbol, _)| *symbol).collect();
    assert!(index.contains(&b"run".as_slice()));
    assert!(index.contains(&b"__imp_value".as_slice()));
    assert!(!index.contains(&b"value".as_slice()));
}
