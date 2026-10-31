use bald_pe_implib_names::import_symbol;
use bald_pe_write_types::ExportSymbol;
use std::collections::HashSet;

#[test]
fn fixup_bound_x64_import_offers_decorated_symbol_even_when_exported_too() {
    let export = ExportSymbol {
        name: "sf".into(),
        symbol: Some("sf@8".into()),
        ordinal: 1,
        explicit_ordinal: false,
        is_data: false,
        noname: false,
        private: false,
        is_constant: false,
        forwarder: None,
        renames: None,
    };
    let names = HashSet::from([b"sf".as_slice(), b"sf@8".as_slice()]);
    let (symbol, kind) = import_symbol(bald_coff_types::IMAGE_FILE_MACHINE_AMD64, &export, &names);
    assert_eq!(symbol, "sf@8");
    assert_eq!(kind, bald_coff_archive::IMPORT_NAME_UNDECORATE);
}
