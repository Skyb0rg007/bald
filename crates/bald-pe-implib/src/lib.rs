//! MinGW-compatible DLL side outputs: module-definition and import-library
//! files. The import archive uses COFF's compact "short import" members, which
//! carry the DLL and symbol names directly and are understood by lld-link,
//! GNU-compatible tools, and bald's own archive reader.

use anyhow::{Context, Result, bail};
use bald_coff_archive::{
    IMPORT_NAME_NAME, IMPORT_NAME_NOPREFIX, IMPORT_NAME_ORDINAL, IMPORT_NAME_UNDECORATE,
    IMPORT_TYPE_CODE, IMPORT_TYPE_DATA,
};
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
};
use bald_pe_write_types::{ExportSymbol, kill_at};
use std::collections::HashSet;
mod descriptor;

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

/// The symbol an import library offers for `export`: on i386 the C name
/// with its leading underscore, which the member's NOPREFIX name type takes
/// off again for the loader (`_add` imports `add`, `_mul@8` imports
/// `mul@8`). C++ (`?`) and fastcall (`@`) names are decorated already, as
/// are lld-link's MSVC stdcall exports (`_mul@8` imports `_mul@8`).
fn import_symbol(machine: u16, export: &ExportSymbol, names: &HashSet<&str>) -> (String, u16) {
    let name = &export.name;
    if machine != IMAGE_FILE_MACHINE_I386
        || name.starts_with(['?', '@'])
        || (name.starts_with('_') && name.contains('@') && export.symbol.as_ref() == Some(name))
    {
        return (name.clone(), IMPORT_NAME_NAME);
    }
    // `--kill-at`: the stdcall or fastcall symbol, its decoration undone for
    // the loader. An `--add-stdcall-alias` alias, whose decorated name is
    // exported too, is the plain C name's.
    if let Some(symbol) = &export.symbol {
        let c_name = symbol.strip_prefix('_').unwrap_or(symbol);
        if kill_at(c_name) == Some(name.as_str()) && !names.contains(c_name) {
            return (symbol.clone(), IMPORT_NAME_UNDECORATE);
        }
    }
    (format!("_{name}"), IMPORT_NAME_NOPREFIX)
}

pub fn import_library(machine: u16, dll_name: &str, exports: &[ExportSymbol]) -> Result<Vec<u8>> {
    if !matches!(
        machine,
        IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64 | IMAGE_FILE_MACHINE_I386
    ) {
        return Err(bald_error::unsupported(format!(
            "unsupported PE import-library machine 0x{machine:04x}"
        )));
    }
    if dll_name.as_bytes().contains(&0) {
        bail!("PE import-library DLL name contains a NUL byte");
    }
    let public: Vec<&ExportSymbol> = exports.iter().filter(|symbol| !symbol.private).collect();
    let exported: HashSet<&str> = public.iter().map(|symbol| symbol.name.as_str()).collect();
    let names: Vec<(String, u16)> = public
        .iter()
        .map(|symbol| import_symbol(machine, symbol, &exported))
        .collect();
    // The descriptor members first, as lld-link /implib and llvm-dlltool
    // order them, then each import's short member and its symbol pair.
    let mut members = Vec::with_capacity(public.len() + 3);
    let mut index_symbols = Vec::with_capacity(public.len() * 2 + 3);
    for (member, symbol) in descriptor::members(machine, dll_name)? {
        index_symbols.push((symbol, members.len()));
        members.push(member);
    }
    for (symbol, name) in public.iter().zip(&names) {
        index_symbols.push((name.0.clone().into_bytes(), members.len()));
        index_symbols.push((format!("__imp_{}", name.0).into_bytes(), members.len()));
        members.push(short_import(machine, dll_name, symbol, name)?);
    }
    let symbol_count =
        u32::try_from(index_symbols.len()).context("PE import-library symbol count exceeds u32")?;
    let index_size = index_symbols.iter().try_fold(4usize, |total, (name, _)| {
        total
            .checked_add(name.len() + 5)
            .context("PE import-library index size overflows usize")
    })?;
    // Every member is named for the DLL, as lld-link's are: GNU ld sorts
    // `.idata$*` contributions by archive member name, and the lookup
    // table's terminator must follow the DLL's imports.
    let member_name = format!("{dll_name}/");
    let mut member_offsets = Vec::with_capacity(members.len());
    let mut cursor = 8 + 60 + index_size + (index_size & 1);
    for member in &members {
        member_offsets
            .push(u32::try_from(cursor).context("PE import-library member offset exceeds u32")?);
        cursor = cursor
            .checked_add(60 + member.len() + (member.len() & 1))
            .context("PE import-library member range overflows usize")?;
    }
    let mut index = Vec::with_capacity(index_size);
    index.extend_from_slice(&symbol_count.to_be_bytes());
    for &(_, member) in &index_symbols {
        index.extend_from_slice(&member_offsets[member].to_be_bytes());
    }
    for (name, _) in &index_symbols {
        index.extend_from_slice(name);
        index.push(0);
    }
    let mut out = Vec::with_capacity(cursor);
    out.extend_from_slice(b"!<arch>\n");
    push_member(&mut out, "/", &index)?;
    for member in &members {
        push_member(&mut out, &member_name, member)?;
    }
    debug_assert_eq!(out.len(), cursor);
    Ok(out)
}

fn short_import(
    machine: u16,
    dll_name: &str,
    symbol: &ExportSymbol,
    (name, name_type): &(String, u16),
) -> Result<Vec<u8>> {
    if name.as_bytes().contains(&0) {
        bail!(
            "PE import-library symbol `{}` contains a NUL byte",
            name.escape_debug()
        );
    }
    let data_size = name
        .len()
        .checked_add(1)
        .and_then(|size| size.checked_add(dll_name.len()))
        .and_then(|size| size.checked_add(1))
        .context("PE short-import name storage overflows usize")?;
    let data_size_u32 =
        u32::try_from(data_size).context("PE short-import name storage exceeds u32")?;
    let capacity = 20usize
        .checked_add(data_size)
        .context("PE short-import member size overflows usize")?;
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0xffffu16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // version
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // deterministic timestamp
    out.extend_from_slice(&data_size_u32.to_le_bytes());
    out.extend_from_slice(&symbol.ordinal.to_le_bytes());
    let import_type = if symbol.is_data {
        IMPORT_TYPE_DATA
    } else {
        IMPORT_TYPE_CODE
    };
    let name_type = if symbol.noname {
        IMPORT_NAME_ORDINAL
    } else {
        *name_type
    };
    out.extend_from_slice(&(import_type | (name_type << 2)).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.extend_from_slice(dll_name.as_bytes());
    out.push(0);
    Ok(out)
}

fn push_member(out: &mut Vec<u8>, name: &str, body: &[u8]) -> Result<()> {
    let mut header = [b' '; 60];
    let name = name.as_bytes();
    header[..name.len().min(16)].copy_from_slice(&name[..name.len().min(16)]);
    let size = body.len().to_string();
    if size.len() > 10 {
        bail!("PE import-library member exceeds the archive size field");
    }
    header[48..48 + size.len()].copy_from_slice(size.as_bytes());
    header[58] = b'`';
    header[59] = b'\n';
    out.extend_from_slice(&header);
    out.extend_from_slice(body);
    if !body.len().is_multiple_of(2) {
        out.push(b'\n');
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symbol(name: &str) -> ExportSymbol {
        ExportSymbol {
            symbol: None,
            name: name.to_owned(),
            ordinal: 1,
            is_data: false,
            noname: false,
            private: false,
            forwarder: None,
        }
    }

    #[test]
    fn builds_archive_with_public_symbol_pair() {
        let archive =
            import_library(IMAGE_FILE_MACHINE_AMD64, "example.dll", &[symbol("run")]).unwrap();
        assert!(archive.starts_with(b"!<arch>\n"));
        assert!(archive.windows(4).any(|bytes| bytes == b"run\0"));
        assert!(archive.windows(10).any(|bytes| bytes == b"__imp_run\0"));
    }

    #[test]
    fn rejects_unsupported_machine() {
        let error = import_library(0, "example.dll", &[]).unwrap_err();
        assert!(error.to_string().contains("unsupported"));
    }

    #[test]
    fn rejects_embedded_nul_names() {
        let error = import_library(IMAGE_FILE_MACHINE_AMD64, "bad\0.dll", &[]).unwrap_err();
        assert!(error.to_string().contains("DLL name contains a NUL"));

        let error = import_library(
            IMAGE_FILE_MACHINE_AMD64,
            "example.dll",
            &[symbol("bad\0name")],
        )
        .unwrap_err();
        assert!(error.to_string().contains("contains a NUL byte"));
    }
}
