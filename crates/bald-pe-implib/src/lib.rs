//! MinGW-compatible DLL side outputs: module-definition and import-library
//! files. The import archive uses COFF's compact "short import" members, which
//! carry the DLL and symbol names directly and are understood by lld-link,
//! GNU-compatible tools, and bald's own archive reader.

use bald_coff::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64};
use bald_coff_archive::{
    IMPORT_NAME_NAME, IMPORT_NAME_ORDINAL, IMPORT_TYPE_CODE, IMPORT_TYPE_DATA,
};
use bald_pe_write_types::ExportSymbol;

pub fn definition_file(dll_name: &str, exports: &[ExportSymbol]) -> Vec<u8> {
    let mut out = format!("LIBRARY {dll_name}\nEXPORTS\n");
    for symbol in exports {
        out.push_str("  ");
        out.push_str(&symbol.name);
        if let Some(forwarder) = &symbol.forwarder {
            out.push('=');
            out.push_str(forwarder);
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

pub fn import_library(machine: u16, dll_name: &str, exports: &[ExportSymbol]) -> Vec<u8> {
    debug_assert!(matches!(
        machine,
        IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64
    ));
    let public: Vec<&ExportSymbol> = exports.iter().filter(|symbol| !symbol.private).collect();
    let members: Vec<Vec<u8>> = public
        .iter()
        .map(|symbol| short_import(machine, dll_name, symbol))
        .collect();
    let symbol_count = public.len() * 2;
    let names_size: usize = public
        .iter()
        .map(|symbol| symbol.name.len() + 1 + "__imp_".len() + symbol.name.len() + 1)
        .sum();
    let index_size = 4 + symbol_count * 4 + names_size;
    let first_member_end = 8 + 60 + index_size + (index_size & 1);
    let mut member_offsets = Vec::with_capacity(members.len());
    let mut cursor = first_member_end;
    for member in &members {
        member_offsets.push(cursor as u32);
        cursor += 60 + member.len() + (member.len() & 1);
    }

    let mut index = Vec::with_capacity(index_size);
    index.extend_from_slice(&(symbol_count as u32).to_be_bytes());
    for &offset in &member_offsets {
        index.extend_from_slice(&offset.to_be_bytes());
        index.extend_from_slice(&offset.to_be_bytes());
    }
    for symbol in &public {
        index.extend_from_slice(symbol.name.as_bytes());
        index.push(0);
        index.extend_from_slice(b"__imp_");
        index.extend_from_slice(symbol.name.as_bytes());
        index.push(0);
    }

    let mut out = b"!<arch>\n".to_vec();
    push_member(&mut out, "/", &index);
    for (symbol, member) in public.iter().zip(members) {
        let display = format!("{}/", symbol.name);
        push_member(&mut out, &display, &member);
    }
    out
}

fn short_import(machine: u16, dll_name: &str, symbol: &ExportSymbol) -> Vec<u8> {
    let data_size = symbol.name.len() + 1 + dll_name.len() + 1;
    let mut out = Vec::with_capacity(20 + data_size);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0xffffu16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // version
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // deterministic timestamp
    out.extend_from_slice(&(data_size as u32).to_le_bytes());
    out.extend_from_slice(&symbol.ordinal.to_le_bytes());
    let import_type = if symbol.is_data {
        IMPORT_TYPE_DATA
    } else {
        IMPORT_TYPE_CODE
    };
    let name_type = if symbol.noname {
        IMPORT_NAME_ORDINAL
    } else {
        IMPORT_NAME_NAME
    };
    out.extend_from_slice(&(import_type | (name_type << 2)).to_le_bytes());
    out.extend_from_slice(symbol.name.as_bytes());
    out.push(0);
    out.extend_from_slice(dll_name.as_bytes());
    out.push(0);
    out
}

fn push_member(out: &mut Vec<u8>, name: &str, body: &[u8]) {
    let mut header = [b' '; 60];
    let name = name.as_bytes();
    header[..name.len().min(16)].copy_from_slice(&name[..name.len().min(16)]);
    let size = body.len().to_string();
    header[48..48 + size.len()].copy_from_slice(size.as_bytes());
    header[58] = b'`';
    header[59] = b'\n';
    out.extend_from_slice(&header);
    out.extend_from_slice(body);
    if !body.len().is_multiple_of(2) {
        out.push(b'\n');
    }
}
