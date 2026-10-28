mod reference;

use bald_pe_implib::{definition_file, lld_link_definition_file};
use bald_pe_write_types::{ExportRenames, ExportSymbol};

fn check(exports: &[ExportSymbol]) {
    for dll in [None, Some("example.dll"), Some(""), Some("λ space.dll")] {
        for internal in [None, Some(false), Some(true)] {
            assert_eq!(
                definition_file(dll.map(str::as_bytes), exports, internal),
                reference::definition_file(dll, exports, internal)
            );
        }
    }
    assert_eq!(
        lld_link_definition_file(exports),
        reference::lld_link_definition_file(exports)
    );
}

fn symbol(i: usize, name: &str) -> ExportSymbol {
    ExportSymbol {
        name: name.to_owned().into(),
        symbol: match i % 4 {
            0 => None,
            1 => Some(name.to_owned().into()),
            2 => Some(format!("_{name}").into()),
            _ => Some(format!("__internal_{i}@8").into()),
        },
        ordinal: i as u16,
        explicit_ordinal: i & 1 != 0,
        is_data: i & 2 != 0,
        noname: i & 4 != 0,
        private: i & 8 != 0,
        is_constant: i & 16 != 0,
        forwarder: match i % 5 {
            0 => Some("library.target".into()),
            1 => Some(String::new().into()),
            _ => None,
        },
        renames: (i.is_multiple_of(3)).then(|| {
            Box::new(ExportRenames {
                export_as: Some(if i.is_multiple_of(2) {
                    String::new().into()
                } else {
                    format!("visible_{i}").into()
                }),
                import_name: Some(format!("import_{i}").into()),
                mangled_from: Some(format!("original_{i}").into()),
                killed: false,
                unprefixed: i.is_multiple_of(2),
            })
        }),
    }
}

#[test]
fn every_ordinal_and_export_flag_matches_original_text() {
    let exports: Vec<_> = (0..=u16::MAX)
        .map(|i| symbol(usize::from(i), &format!("export_{i:05}")))
        .collect();
    check(&exports);
}

#[test]
fn empty_lists_and_unusual_names_keep_verbatim_output() {
    check(&[]);
    let names = [
        "",
        "λ_é",
        "a b",
        "quoted\"name",
        "x\0y",
        "line\nbreak",
        "_stdcall@8",
        "__double",
        "?Class@@Y",
        "@fastcall@8",
    ];
    for count in [1, 2, 17, 257, 4096] {
        for seed in [0, 1, 7] {
            let exports: Vec<_> = (0..count)
                .map(|i| symbol(i + seed, names[(i + seed) % names.len()]))
                .collect();
            check(&exports);
        }
    }
}
