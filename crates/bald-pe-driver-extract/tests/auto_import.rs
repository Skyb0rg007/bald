use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, SymbolId};
use bald_pe_driver_extract::auto_import::object;

#[test]
fn generated_aliases_preserve_exact_names_and_weak_fallback_records() {
    let names: &[&[u8]] = &[
        b"ordinary",
        b"d\xffabcdef",
        b"d\xc3abcdef",
        b"d\xc3\xa9abcde",
        b"d=abcdxx",
        b"=dabcdef",
        b"d==abcxx",
        b"d abcdxx",
        b"d\tabcdxx",
        b"a-long-name\xff=\"\\",
    ];
    let aliases: Vec<_> = names
        .iter()
        .map(|name| (name.to_vec(), [b"__imp_".as_slice(), name].concat()))
        .collect();
    for machine in [IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64] {
        let bytes = object(machine, &aliases).unwrap();
        let parsed = CoffObject::parse("<auto-import>", &bytes).unwrap();
        assert_eq!(parsed.header.machine, machine);
        assert!(parsed.directives().next().is_none());
        for (index, (source, target)) in aliases.iter().enumerate() {
            let weak = SymbolId::from_u32((3 * index + 1) as u32);
            let (fallback, search) = parsed.weak_external(weak).unwrap();
            assert_eq!(search, 3);
            assert_eq!(parsed.symbol_name(&parsed.symbols[weak.index()]), source);
            assert_eq!(
                parsed.symbol_name(&parsed.symbols[fallback.index()]),
                target
            );
        }
    }
}

#[test]
fn generated_aliases_reject_empty_and_nul_names() {
    for name in [b"".as_slice(), b"embedded\0nul"] {
        assert!(
            object(
                IMAGE_FILE_MACHINE_AMD64,
                &[(name.to_vec(), b"target".to_vec())]
            )
            .is_err()
        );
        assert!(
            object(
                IMAGE_FILE_MACHINE_AMD64,
                &[(b"source".to_vec(), name.to_vec())]
            )
            .is_err()
        );
    }
}
