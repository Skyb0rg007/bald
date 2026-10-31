//! Byte-preserving symbol naming for GNU and LLD import libraries.
use bald_coff_archive::{IMPORT_NAME_NAME, IMPORT_NAME_NOPREFIX, IMPORT_NAME_UNDECORATE};
use bald_coff_types::IMAGE_FILE_MACHINE_I386;
use bald_pe_write_types::{ExportSymbol, kill_at_bytes as kill_at, lld_decorated};
use bstr::{BString, ByteSlice};
use std::collections::HashSet;
pub mod renames;

/// The symbol GNU ld's import library offers for `export`: on i386 the C
/// name with its leading underscore, which the member's NOPREFIX name type
/// takes off again for the loader (`_add` imports `add`, `_mul@8` imports
/// `mul@8`). C++ (`?`), fastcall (`@`) and vectorcall (`x@@N`) names are
/// decorated already.
pub fn import_symbol(
    machine: u16,
    export: &ExportSymbol,
    names: &HashSet<&[u8]>,
) -> (BString, u16) {
    let name = &export.name;
    if machine == IMAGE_FILE_MACHINE_I386
        && export.renames.as_ref().is_some_and(|names| names.killed)
    {
        return (
            BString::from(bstr::concat([b"_".as_slice(), name.as_slice()])),
            IMPORT_NAME_NOPREFIX,
        );
    }
    if machine == bald_coff_types::IMAGE_FILE_MACHINE_AMD64
        && let Some(symbol) = &export.symbol
        && export.mangled_from().is_some()
        && kill_at(symbol) == Some(name.as_slice())
    {
        return (symbol.clone(), IMPORT_NAME_UNDECORATE);
    }
    if machine != IMAGE_FILE_MACHINE_I386
        || name.first().is_some_and(|b| matches!(b, b'?' | b'@'))
        || name.find(b"@@").is_some()
        || (name.starts_with(b"_") && name.contains(&b'@') && export.symbol.as_ref() == Some(name))
    {
        return (name.clone(), IMPORT_NAME_NAME);
    }
    // `--kill-at`: the stdcall or fastcall symbol, its decoration undone for
    // the loader. An `--add-stdcall-alias` alias, whose decorated name is
    // exported too, is the plain C name's.
    if let Some(symbol) = &export.symbol
        && export.mangled_from().is_some()
    {
        if machine == IMAGE_FILE_MACHINE_I386
            && decorated_base(symbol, true).is_some()
            && renames::applied(IMPORT_NAME_UNDECORATE, symbol) == *name
            && !names.contains(symbol.strip_prefix(b"_").unwrap_or(symbol))
        {
            return (symbol.clone(), IMPORT_NAME_UNDECORATE);
        }
        let c_name = symbol.strip_prefix(b"_").unwrap_or(symbol);
        if kill_at(c_name) == Some(name.as_slice()) && !names.contains(c_name) {
            return (symbol.clone(), IMPORT_NAME_UNDECORATE);
        }
    }
    (
        BString::from(bstr::concat([b"_".as_slice(), name.as_slice()])),
        IMPORT_NAME_NOPREFIX,
    )
}

/// The symbol lld-link's import library offers for `export`, and its name
/// type: lld-link 23's (see [`lld_link_naming`]) wherever the name it
/// imports is the one the export table lists, or else one that is. Bald
/// does not copy lld-link's imports that bind to no export.
pub fn lld_link_import_symbol(machine: u16, export: &ExportSymbol, mingw: bool) -> (BString, u16) {
    let (symbol, name_type) = lld_link_naming(machine, export, mingw);
    // NONAME imports by ordinal, and EXPORTAS and `==` name the import.
    if export.noname
        || export.export_as().is_some()
        || export.import_name().is_some()
        || renames::applied(name_type, &symbol) == export.name
    {
        return (symbol, name_type);
    }
    bound_import_symbol(machine, export, mingw)
}

/// The symbol lld-link 23's import library offers for `export`, and its
/// name type: llvm's writeImportLibrary() and getNameType() given
/// lld-link's export `Name` (the target, as a symbol), `ExtName` (the
/// export's name, as one) and `SymbolName` (what findMangle() found for
/// `Name`). The member is named for `ExtName` (`/EXPORT:d1=_std@4` offers
/// `d1`) unless findMangle() found the symbol, when it is the symbol with
/// `ExtName` in place of `Name` (`/EXPORT:ren=std` of `_std@4` offers
/// `_ren@4`) and the loader undecorates it. Otherwise a symbol `_x@N` is
/// imported as it is, any other `_x` without its `_`, and the rest as they
/// are. So an i386 rename of a decorated symbol, `baz=_std@4`, imports
/// `_baz` where the export table lists `baz`, and lld-link's binds nothing.
///
/// In MinGW mode (`-lldmingw`) a stdcall `x@N` is a C name, and a symbol
/// `_x@N` is imported without its `_`, as llvm's getNameType() takes them.
fn lld_link_naming(machine: u16, export: &ExportSymbol, mingw: bool) -> (BString, u16) {
    let name = &export.name;
    let i386 = machine == IMAGE_FILE_MACHINE_I386;
    if i386 && export.renames.as_ref().is_some_and(|names| names.killed) {
        return (
            BString::from(bstr::concat([b"_".as_slice(), name.as_slice()])),
            IMPORT_NAME_NOPREFIX,
        );
    }
    let external = if i386 && !export.unprefixed() && !lld_decorated(name.as_bytes(), mingw) {
        BString::from(bstr::concat([b"_".as_slice(), name.as_slice()]))
    } else {
        name.clone()
    };
    let symbol = export.symbol.as_ref().unwrap_or(&external);
    if let Some(from) = export.mangled_from() {
        let offered = replace(symbol, from, &external).unwrap_or_else(|| symbol.to_owned());
        return (offered, IMPORT_NAME_UNDECORATE);
    }
    let name_type = if i386 && symbol.starts_with(b"_") && (mingw || !symbol.contains(&b'@')) {
        IMPORT_NAME_NOPREFIX
    } else {
        IMPORT_NAME_NAME
    };
    (external, name_type)
}

/// A symbol and name type that import `export`'s name as the table lists
/// it, for an export lld-link 23 names otherwise: the decorated target with
/// the name in place of its C name, undecorated by the loader, as lld-link
/// names a target findMangle() found (`baz=_std@4` offers `_baz@4`,
/// `baz=@fast@8` `@baz@8`), else a name decorated already as it is
/// (`_ren@4=foo` offers `_ren@4`), else i386's `_` and NOPREFIX.
fn bound_import_symbol(machine: u16, export: &ExportSymbol, mingw: bool) -> (BString, u16) {
    let name = &export.name;
    let i386 = machine == IMAGE_FILE_MACHINE_I386;
    if let Some(symbol) = &export.symbol
        && let Some((start, end)) = decorated_base(symbol, i386)
    {
        let offered = BString::from(bstr::concat([
            &symbol[..start],
            name.as_slice(),
            &symbol[end..],
        ]));
        if renames::applied(IMPORT_NAME_UNDECORATE, &offered) == name {
            return (offered, IMPORT_NAME_UNDECORATE);
        }
    }
    if i386 && !lld_decorated(name.as_bytes(), mingw) {
        (
            BString::from(bstr::concat([b"_".as_slice(), name.as_slice()])),
            IMPORT_NAME_NOPREFIX,
        )
    } else {
        (name.clone(), IMPORT_NAME_NAME)
    }
}

/// Where the C name sits in a decorated symbol: C++ `?x@@...` anywhere,
/// and on i386 stdcall `_x@N`, fastcall `@x@N` and vectorcall `x@@N`.
fn decorated_base(symbol: &[u8], i386: bool) -> Option<(usize, usize)> {
    let digits = |size: &[u8]| !size.is_empty() && size.iter().all(u8::is_ascii_digit);
    if let Some(rest) = symbol.strip_prefix(b"?") {
        return rest.find(b"@@").map(|end| (1, end + 1));
    }
    if !i386 {
        return None;
    }
    if let Some(at) = symbol.find(b"@@") {
        return digits(&symbol[at + 2..]).then_some((0, at));
    }
    let rest = symbol
        .first()
        .filter(|&&b| b == b'@' || b == b'_')
        .map(|_| &symbol[1..])?;
    let at = rest.rfind_byte(b'@')?;
    (at != 0 && digits(&rest[at + 1..])).then_some((1, at + 1))
}

fn replace(symbol: &[u8], from: &[u8], to: &[u8]) -> Option<BString> {
    let found = |from: &[u8], to: &[u8]| {
        let at = symbol.find(from)?;
        Some(BString::from(bstr::concat([
            &symbol[..at],
            to,
            &symbol[at + from.len()..],
        ])))
    };
    found(from, to).or_else(|| found(from.strip_prefix(b"_")?, to.strip_prefix(b"_")?))
}
