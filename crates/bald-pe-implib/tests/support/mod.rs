use bald_pe_write_types::ExportSymbol;

pub fn export(name: &str, symbol: Option<&str>, ordinal: u16) -> ExportSymbol {
    ExportSymbol {
        symbol: symbol.map(|symbol| symbol.to_owned().into()),
        name: name.to_owned().into(),
        ordinal,
        explicit_ordinal: false,
        is_data: false,
        noname: false,
        private: false,
        is_constant: false,
        forwarder: None,
        renames: None,
    }
}
