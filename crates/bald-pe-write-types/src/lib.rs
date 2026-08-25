//! Shared PE writer output records.

#[derive(Clone, Debug)]
pub struct ExportSymbol {
    pub name: String,
    pub ordinal: u16,
    pub is_data: bool,
    /// Omit this export from the name-pointer table; consumers bind by ordinal.
    pub noname: bool,
    /// Keep the DLL export but omit it from generated import libraries.
    pub private: bool,
    /// Loader destination for a forwarded export (`MODULE.symbol`).
    pub forwarder: Option<String>,
}
