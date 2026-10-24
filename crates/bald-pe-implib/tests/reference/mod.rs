//! Frozen definition writers from main da95c85fd.
use bald_pe_write_types::ExportSymbol;

pub fn definition_file(
    dll_name: Option<&str>,
    exports: &[ExportSymbol],
    internal: Option<bool>,
) -> Vec<u8> {
    let mut out = dll_name.map_or_else(String::new, |name| format!("LIBRARY {name}\n"));
    out.push_str("EXPORTS\n");
    for symbol in exports {
        out.push_str("  ");
        out.push_str(&symbol.name);
        if let Some(forwarder) = &symbol.forwarder {
            out.push('=');
            out.push_str(forwarder);
        } else if let (Some(i386), Some(local)) = (internal, &symbol.symbol) {
            let c_name = match local.strip_prefix('_') {
                Some(c_name) if i386 => c_name,
                _ => local,
            };
            if c_name != symbol.name {
                out.push_str(" = ");
                out.push_str(c_name);
            }
        }
        out.push_str(&format!(" @{}", symbol.ordinal));
        if symbol.noname {
            out.push_str(" NONAME");
        }
        if symbol.is_data {
            out.push_str(" DATA");
        }
        if symbol.private {
            out.push_str(" PRIVATE");
        }
        out.push('\n');
    }
    out.into_bytes()
}

/// lld-link's `-output-def` file: `EXPORTS` and each export's name and
/// ordinal, `DATA` for data, as lld-link 23's writeDefFile() lists them.
/// The name is the export table's: EXPORTAS's string where one renames it.
pub fn lld_link_definition_file(exports: &[ExportSymbol]) -> Vec<u8> {
    let mut out = String::from("EXPORTS\n");
    for symbol in exports {
        let data = if symbol.is_data { " DATA" } else { "" };
        let name = symbol.export_as().unwrap_or(&symbol.name);
        out.push_str(&format!("    {name} @{}{data}\n", symbol.ordinal));
    }
    out.into_bytes()
}
