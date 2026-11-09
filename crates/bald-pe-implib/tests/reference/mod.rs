//! Independent text writers; GNU formatting follows the audit34 PEGNU16 oracle.
use bald_pe_write_types::ExportSymbol;
use bstr::ByteSlice;

pub fn definition_file(dll_name: Option<&str>, exports: &[ExportSymbol], internal: Option<bool>) -> Vec<u8> {
    let mut out = dll_name.map_or_else(String::new, |name| format!("LIBRARY {name}\n"));
    out.push_str("EXPORTS\n");
    for symbol in exports {
        out.push_str(if internal.is_some() { "    " } else { "  " });
        out.push_str(&symbol.name.to_string());
        if let Some(forwarder) = &symbol.forwarder {
            out.push_str(if internal.is_some() { " = " } else { "=" });
            out.push_str(&forwarder.to_string());
        } else if let (Some(i386), Some(local)) = (internal, &symbol.symbol) {
            let c_name = match local.strip_prefix(b"_") {
                Some(c_name) if i386 => c_name,
                _ => local,
            };
            if c_name != symbol.name {
                out.push_str(" = ");
                out.push_str(std::str::from_utf8(c_name).unwrap());
            }
        }
        out.push_str(&format!(" @{}", symbol.ordinal));
        if internal.is_some() && symbol.private {
            out.push_str(" PRIVATE");
        }
        if internal.is_some() && symbol.is_constant {
            out.push_str(" CONSTANT");
        }
        if symbol.noname {
            out.push_str(" NONAME");
        }
        if symbol.is_data {
            out.push_str(" DATA");
        }
        if internal.is_none() && symbol.private {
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
        let name = symbol.export_as().unwrap_or(symbol.name.as_bstr());
        out.push_str(&format!("    {name} @{}{data}\n", symbol.ordinal));
    }
    out.into_bytes()
}
