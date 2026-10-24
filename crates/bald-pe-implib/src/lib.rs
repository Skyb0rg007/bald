//! MinGW-compatible DLL side outputs: module-definition and import-library
//! files. The import archive uses COFF's compact "short import" members, which
//! carry the DLL and symbol names directly and are understood by lld-link,
//! GNU-compatible tools, and bald's own archive reader.

use anyhow::{Context, Result, bail};
use bald_coff_archive::{
    IMPORT_NAME_EXPORTAS, IMPORT_NAME_NAME, IMPORT_NAME_NOPREFIX, IMPORT_NAME_ORDINAL,
    IMPORT_NAME_UNDECORATE, IMPORT_TYPE_CODE, IMPORT_TYPE_DATA,
};
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
};
use bald_pe_write_types::{ExportSymbol, kill_at, lld_decorated};

/// IMPORT_OBJECT_CONST, which bald_coff_archive reads but does not name.
const IMPORT_TYPE_CONST: u16 = 2;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
mod descriptor;
mod renames;

/// A `.def` file for `exports`, naming the DLL `dll_name`; an executable's
/// (`None`) lists only its exports, as GNU ld and lld write it. With
/// `internal` (GNU ld's; `Some(i386)`), an export of another symbol than
/// its name (`--kill-at`, `--add-stdcall-alias`, a `.def` rename) names it,
/// `name = internal`, by its C name, so tools reading the file import the
/// symbol it really is.
pub fn definition_file(
    dll_name: Option<&str>,
    exports: &[ExportSymbol],
    internal: Option<bool>,
) -> Vec<u8> {
    let size = definition_capacity(dll_name, exports, internal);
    let mut out = String::with_capacity(size);
    if let Some(name) = dll_name {
        out.push_str("LIBRARY ");
        out.push_str(name);
        out.push('\n');
    }
    out.push_str("EXPORTS\n");
    for symbol in exports {
        out.push_str("  ");
        out.push_str(&symbol.name);
        if let Some(forwarder) = &symbol.forwarder {
            out.push('=');
            out.push_str(forwarder);
        } else if let Some(c_name) = internal_name(symbol, internal)
            && c_name != symbol.name
        {
            out.push_str(" = ");
            out.push_str(c_name);
        }
        write!(out, " @{}", symbol.ordinal).expect("writing to a String cannot fail");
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
    debug_assert_eq!(out.len(), size);
    out.into_bytes()
}

fn internal_name(symbol: &ExportSymbol, internal: Option<bool>) -> Option<&str> {
    let i386 = internal?;
    let local = symbol.symbol.as_deref()?;
    Some(if i386 {
        local.strip_prefix('_').unwrap_or(local)
    } else {
        local
    })
}

// Count bytes without formatting or allocating each line. The size pass also
// keeps small files with long names on one allocation under the CLI allocator.
fn definition_capacity(
    dll: Option<&str>,
    exports: &[ExportSymbol],
    internal: Option<bool>,
) -> usize {
    let mut size = 8usize; // EXPORTS and newline
    let mut add = |n| {
        size = size
            .checked_add(n)
            .expect("PE definition file exceeds address space")
    };
    if let Some(name) = dll {
        add(9); // LIBRARY, space and newline
        add(name.len());
    }
    for symbol in exports {
        add(5); // indentation, space-at and newline
        add(symbol.name.len());
        add(symbol
            .ordinal
            .checked_ilog10()
            .map_or(1, |n| n as usize + 1));
        if let Some(forwarder) = &symbol.forwarder {
            add(1);
            add(forwarder.len());
        } else if let Some(local) = internal_name(symbol, internal)
            && local != symbol.name
        {
            add(3);
            add(local.len());
        }
        add(usize::from(symbol.noname) * 7
            + usize::from(symbol.is_data) * 5
            + usize::from(symbol.private) * 8);
    }
    size
}

/// lld-link's `-output-def` file: `EXPORTS` and each export's name and
/// ordinal, `DATA` for data, as lld-link 23's writeDefFile() lists them.
/// The name is the export table's: EXPORTAS's string where one renames it.
pub fn lld_link_definition_file(exports: &[ExportSymbol]) -> Vec<u8> {
    let mut out = String::from("EXPORTS\n");
    for symbol in exports {
        let data = if symbol.is_data { " DATA" } else { "" };
        let name = symbol.export_as().unwrap_or(&symbol.name);
        writeln!(out, "    {name} @{}{data}", symbol.ordinal)
            .expect("writing to a String cannot fail");
    }
    out.into_bytes()
}

/// The symbol GNU ld's import library offers for `export`: on i386 the C
/// name with its leading underscore, which the member's NOPREFIX name type
/// takes off again for the loader (`_add` imports `add`, `_mul@8` imports
/// `mul@8`). C++ (`?`), fastcall (`@`) and vectorcall (`x@@N`) names are
/// decorated already.
fn import_symbol(machine: u16, export: &ExportSymbol, names: &HashSet<&str>) -> (String, u16) {
    let name = &export.name;
    if machine != IMAGE_FILE_MACHINE_I386
        || name.starts_with(['?', '@'])
        || name.contains("@@")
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

/// The symbol lld-link's import library offers for `export`, and its name
/// type: lld-link 23's (see [`lld_link_naming`]) wherever the name it
/// imports is the one the export table lists, or else one that is. Bald
/// does not copy lld-link's imports that bind to no export.
fn lld_link_import_symbol(machine: u16, export: &ExportSymbol, mingw: bool) -> (String, u16) {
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
fn lld_link_naming(machine: u16, export: &ExportSymbol, mingw: bool) -> (String, u16) {
    let name = &export.name;
    let i386 = machine == IMAGE_FILE_MACHINE_I386;
    let external = if i386 && !export.unprefixed() && !lld_decorated(name.as_bytes(), mingw) {
        format!("_{name}")
    } else {
        name.clone()
    };
    let symbol = export.symbol.as_deref().unwrap_or(&external);
    if let Some(from) = export.mangled_from() {
        let offered = replace(symbol, from, &external).unwrap_or_else(|| symbol.to_owned());
        return (offered, IMPORT_NAME_UNDECORATE);
    }
    let name_type = if i386 && symbol.starts_with('_') && (mingw || !symbol.contains('@')) {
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
fn bound_import_symbol(machine: u16, export: &ExportSymbol, mingw: bool) -> (String, u16) {
    let name = &export.name;
    let i386 = machine == IMAGE_FILE_MACHINE_I386;
    if let Some(symbol) = &export.symbol
        && let Some((start, end)) = decorated_base(symbol, i386)
    {
        let offered = format!("{}{name}{}", &symbol[..start], &symbol[end..]);
        if renames::applied(IMPORT_NAME_UNDECORATE, &offered) == name {
            return (offered, IMPORT_NAME_UNDECORATE);
        }
    }
    if i386 && !lld_decorated(name.as_bytes(), mingw) {
        (format!("_{name}"), IMPORT_NAME_NOPREFIX)
    } else {
        (name.clone(), IMPORT_NAME_NAME)
    }
}

/// Where the C name sits in a decorated symbol: C++ `?x@@...` anywhere,
/// and on i386 stdcall `_x@N`, fastcall `@x@N` and vectorcall `x@@N`.
fn decorated_base(symbol: &str, i386: bool) -> Option<(usize, usize)> {
    let digits = |size: &str| !size.is_empty() && size.bytes().all(|b| b.is_ascii_digit());
    if let Some(rest) = symbol.strip_prefix('?') {
        return rest.find("@@").map(|end| (1, end + 1));
    }
    if !i386 {
        return None;
    }
    if let Some((base, size)) = symbol.split_once("@@") {
        return digits(size).then_some((0, base.len()));
    }
    let rest = symbol.strip_prefix(['@', '_'])?;
    let (base, size) = rest.rsplit_once('@')?;
    (!base.is_empty() && digits(size)).then_some((1, 1 + base.len()))
}

/// `symbol` with its first `from` replaced by `to`, or, if it has none and
/// both start with `_`, `from`'s rest by `to`'s (llvm's replace()).
fn replace(symbol: &str, from: &str, to: &str) -> Option<String> {
    let found = |from: &str, to: &str| {
        let at = symbol.find(from)?;
        Some(format!(
            "{}{to}{}",
            &symbol[..at],
            &symbol[at + from.len()..]
        ))
    };
    found(from, to).or_else(|| found(from.strip_prefix('_')?, to.strip_prefix('_')?))
}

/// Whose rules name an import library's symbols.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Naming {
    /// GNU ld's `--out-implib` for the DLL it links.
    Gnu,
    /// lld-link's `/implib`, whose exports name MSVC symbols (MinGW ones
    /// under `-lldmingw`).
    Msvc { mingw: bool },
    /// GNU ld linking against a DLL directly (`pe_implied_import_dll`):
    /// each export name is the symbol, with i386's leading underscore
    /// unless it starts with `@`.
    Dll,
}

pub fn import_library(machine: u16, dll_name: &str, exports: &[ExportSymbol]) -> Result<Vec<u8>> {
    gnu_import_library(machine, dll_name, exports, GnuExtras::default())
}

/// An object an import library carries whole: its member name, bytes and
/// defined external names.
pub type ImplibModule<'a> = (String, &'a [u8], Vec<Vec<u8>>);

/// What GNU ld's import-library options add.
#[derive(Clone, Copy, Default)]
pub struct GnuExtras<'a> {
    /// `--exclude-modules-for-implib`: these objects (name, bytes, defined
    /// external names) whole, as members named for themselves.
    pub objects: &'a [ImplibModule<'a>],
}

/// GNU ld's import library, with what `extras` adds.
pub fn gnu_import_library(
    machine: u16,
    dll_name: &str,
    exports: &[ExportSymbol],
    extras: GnuExtras<'_>,
) -> Result<Vec<u8>> {
    let (mut members, mut index_symbols) = import_members(machine, dll_name, exports, Naming::Gnu)?;
    let mut names = Vec::new();
    for (name, bytes, defined) in extras.objects {
        for symbol in defined {
            index_symbols.push((symbol.clone(), members.len()));
        }
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        names.push((members.len(), base.to_owned()));
        members.push(bytes.to_vec());
    }
    bald_pe_implib_archive::write_named(dll_name, &members, &names, &index_symbols)
}

/// The import library GNU ld makes of a DLL it links against directly.
/// Each export's `ordinal` is its hint: its index in the DLL's name table.
pub fn dll_import_library(
    machine: u16,
    dll_name: &str,
    exports: &[ExportSymbol],
) -> Result<Vec<u8>> {
    write_import_library(machine, dll_name, exports, Naming::Dll)
}

/// lld-link's import library, whose exports name MSVC symbols, or under
/// `-lldmingw` (`mingw`) MinGW ones.
pub fn lld_link_import_library(
    machine: u16,
    dll_name: &str,
    exports: &[ExportSymbol],
    mingw: bool,
) -> Result<Vec<u8>> {
    write_import_library(machine, dll_name, exports, Naming::Msvc { mingw })
}

fn write_import_library(
    machine: u16,
    dll_name: &str,
    exports: &[ExportSymbol],
    naming: Naming,
) -> Result<Vec<u8>> {
    let (members, index_symbols) = import_members(machine, dll_name, exports, naming)?;
    bald_pe_implib_archive::write(dll_name, &members, &index_symbols)
}

type Members = (Vec<Vec<u8>>, Vec<(Vec<u8>, usize)>);

/// The import library's members and its index: (symbol, member).
fn import_members(
    machine: u16,
    dll_name: &str,
    exports: &[ExportSymbol],
    naming: Naming,
) -> Result<Members> {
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
        .map(|symbol| match naming {
            // pe_process_import_defs: `U("")` prefixes all but a fastcall
            // `@name@N`, and the hint/name entry carries the export name.
            Naming::Dll if machine == IMAGE_FILE_MACHINE_I386 && !symbol.name.starts_with('@') => {
                (format!("_{}", symbol.name), IMPORT_NAME_NOPREFIX)
            }
            Naming::Dll => (symbol.name.clone(), IMPORT_NAME_NAME),
            Naming::Msvc { mingw } => lld_link_import_symbol(machine, symbol, mingw),
            Naming::Gnu => import_symbol(machine, symbol, &exported),
        })
        .collect();
    // The descriptor members first, as lld-link /implib and llvm-dlltool
    // order them, then each import's short member and its symbol pair.
    let mut members = Vec::with_capacity(public.len() + 3);
    let mut index_symbols = Vec::with_capacity(public.len() * 2 + 3);
    for (member, symbol) in descriptor::members(machine, dll_name)? {
        index_symbols.push((symbol, members.len()));
        members.push(member);
    }
    let i386 = machine == IMAGE_FILE_MACHINE_I386;
    // The ordinal-or-hint field: lld-link 23 writes only an ordinal the
    // export named (its import library comes before ordinals are
    // assigned), GNU ld every export's ordinal.
    let hint = |symbol: &ExportSymbol| {
        if matches!(naming, Naming::Msvc { .. }) && !symbol.explicit_ordinal {
            0
        } else {
            symbol.ordinal
        }
    };
    // lld-link's CONSTANT makes an IMPORT_OBJECT_CONST member (even with
    // DATA), which GNU ld's import libraries have no form for.
    let import_type = |symbol: &ExportSymbol| {
        if matches!(naming, Naming::Msvc { .. }) && symbol.is_constant {
            IMPORT_TYPE_CONST
        } else if symbol.is_data {
            IMPORT_TYPE_DATA
        } else {
            IMPORT_TYPE_CODE
        }
    };
    // What each regular member imports, and the symbol it is named for,
    // when an import name may need an alias of one.
    let aliasing = public.iter().any(|symbol| symbol.import_name().is_some());
    let mut regular: HashMap<&str, &str> = HashMap::new();
    // lld-link's import names no name type gives, after the regular ones.
    let mut renamed = Vec::new();
    for (symbol, (name, name_type)) in public.iter().zip(&names) {
        let (name_type, export_name) = match (symbol.export_as(), symbol.import_name()) {
            _ if symbol.noname => (IMPORT_NAME_ORDINAL, None),
            // lld-link names EXPORTAS's export by its string; GNU-style
            // links name it by a name type where one gives it, as GNU ld
            // 2.42 reads no IMPORT_NAME_EXPORTAS member.
            (Some(export_as), _) if matches!(naming, Naming::Msvc { .. }) => {
                (IMPORT_NAME_EXPORTAS, Some(export_as))
            }
            (Some(export_as), _) if renames::applied(*name_type, name) == export_as => {
                (*name_type, None)
            }
            (Some(export_as), _) => match renames::expressed(name, i386, export_as) {
                Some(name_type) => (name_type, None),
                None => (IMPORT_NAME_EXPORTAS, Some(export_as)),
            },
            (None, Some(import)) => match renames::expressed(name, i386, import) {
                Some(name_type) => (name_type, None),
                None => {
                    renamed.push((*symbol, name.as_str(), import));
                    continue;
                }
            },
            (None, None) => (*name_type, None),
        };
        if aliasing {
            regular.insert(renames::applied(name_type, name), name);
        }
        push_short_import(
            &mut members,
            &mut index_symbols,
            (machine, dll_name, symbol, hint(symbol), import_type(symbol)),
            (name, name_type, export_name),
        )?;
    }
    for (symbol, name, import) in renamed {
        // An alias of the member that imports `import`, or one that
        // imports it by its string.
        let Some(&target) = regular.get(import) else {
            push_short_import(
                &mut members,
                &mut index_symbols,
                (machine, dll_name, symbol, hint(symbol), import_type(symbol)),
                (name, IMPORT_NAME_EXPORTAS, Some(import)),
            )?;
            continue;
        };
        let slots = [
            (target.to_owned(), name.to_owned()),
            (format!("__imp_{target}"), format!("__imp_{name}")),
        ];
        for (target, alias) in &slots[usize::from(symbol.is_data)..] {
            index_symbols.push((alias.clone().into_bytes(), members.len()));
            members.push(renames::weak_alias(machine, target, alias));
        }
    }
    Ok((members, index_symbols))
}

/// Add the short import member for `symbol`, named for `name`, and its
/// index entries. A DATA import offers only its `__imp_` slot: there is
/// no thunk to bind the bare name to (lld-link and llvm-dlltool alike).
/// A CONST one's bare name is the slot too.
fn push_short_import(
    members: &mut Vec<Vec<u8>>,
    index_symbols: &mut Vec<(Vec<u8>, usize)>,
    (machine, dll_name, symbol, hint, import_type): (u16, &str, &ExportSymbol, u16, u16),
    (name, name_type, export_name): (&str, u16, Option<&str>),
) -> Result<()> {
    if import_type != IMPORT_TYPE_DATA {
        index_symbols.push((name.as_bytes().to_vec(), members.len()));
    }
    index_symbols.push((format!("__imp_{name}").into_bytes(), members.len()));
    members.push(short_import(
        (machine, dll_name, symbol, hint, import_type),
        (name, name_type, export_name),
    )?);
    Ok(())
}

/// A short import member named for `name`, importing what `name_type`
/// makes of it, or with IMPORT_NAME_EXPORTAS `export_name`.
fn short_import(
    (machine, dll_name, symbol, hint, import_type): (u16, &str, &ExportSymbol, u16, u16),
    (name, name_type, export_name): (&str, u16, Option<&str>),
) -> Result<Vec<u8>> {
    for text in [name, export_name.unwrap_or_default()] {
        if text.as_bytes().contains(&0) {
            bail!(
                "PE import-library symbol `{}` contains a NUL byte",
                text.escape_debug()
            );
        }
    }
    let data_size = name
        .len()
        .checked_add(1)
        .and_then(|size| size.checked_add(dll_name.len()))
        .and_then(|size| size.checked_add(1))
        .and_then(|size| size.checked_add(export_name.map_or(0, |name| name.len() + 1)))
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
    out.extend_from_slice(&hint.to_le_bytes());
    let name_type = if symbol.noname {
        IMPORT_NAME_ORDINAL
    } else {
        name_type
    };
    out.extend_from_slice(&(import_type | (name_type << 2)).to_le_bytes());
    for text in [Some(name), Some(dll_name), export_name]
        .into_iter()
        .flatten()
    {
        out.extend_from_slice(text.as_bytes());
        out.push(0);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symbol(name: &str) -> ExportSymbol {
        ExportSymbol {
            symbol: None,
            name: name.to_owned(),
            ordinal: 1,
            explicit_ordinal: false,
            is_data: false,
            noname: false,
            private: false,
            is_constant: false,
            forwarder: None,
            renames: None,
        }
    }

    #[test]
    fn gnu_definition_files_name_renamed_exports_internal_symbols() {
        let export = |name: &str, local: &str| ExportSymbol {
            symbol: Some(local.to_owned()),
            ..symbol(name)
        };
        let exports = [
            export("Add", "_Add@8"),
            export("Fmul", "@Fmul@8"),
            export("plain", "_plain"),
        ];
        assert_eq!(
            String::from_utf8(definition_file(None, &exports, Some(true))).unwrap(),
            "EXPORTS\n  Add = Add@8 @1\n  Fmul = @Fmul@8 @1\n  plain @1\n"
        );
        assert_eq!(
            String::from_utf8(definition_file(None, &exports[2..], None)).unwrap(),
            "EXPORTS\n  plain @1\n"
        );
        let x64 = [export("alias1", "f2"), export("f1", "f1")];
        assert_eq!(
            String::from_utf8(definition_file(None, &x64, Some(false))).unwrap(),
            "EXPORTS\n  alias1 = f2 @1\n  f1 @1\n"
        );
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
    fn long_dll_names_go_through_the_long_name_table() {
        let mut data = symbol("value");
        data.is_data = true;
        let name = "averylonglibraryname1.dll";
        let archive =
            import_library(IMAGE_FILE_MACHINE_AMD64, name, &[symbol("run"), data]).unwrap();
        let parsed = bald_coff_archive::Archive::parse(&archive).unwrap();
        assert_eq!(parsed.members.len(), 8);
        // Linker members `/` twice, `//` holding the name, members `/0`.
        let header = |at: usize| &archive[at..at + 16];
        let mut at = 8;
        let mut names = Vec::new();
        while at < archive.len() {
            names.push(String::from_utf8_lossy(header(at)).trim_end().to_owned());
            let size: usize = std::str::from_utf8(&archive[at + 48..at + 58])
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            at += 60 + size + (size & 1);
        }
        assert_eq!(names[..4], ["/", "/", "//", "/0"]);
        assert!(names[3..].iter().all(|name| name == "/0"));
        assert!(
            archive
                .windows(name.len() + 1)
                .any(|b| b == format!("{name}\0").as_bytes())
        );
        // DATA imports offer only `__imp_value`.
        let index: Vec<&[u8]> = parsed.index.iter().map(|(symbol, _)| *symbol).collect();
        assert!(index.contains(&b"run".as_slice()));
        assert!(index.contains(&b"__imp_value".as_slice()));
        assert!(!index.contains(&b"value".as_slice()));
    }

    #[test]
    fn lld_link_members_import_the_listed_name() {
        let import = |name: &str, target: &str, unprefixed: bool| {
            let mut export = symbol(name);
            export.symbol = Some(target.to_owned());
            if unprefixed {
                export.renames = Some(Box::new(bald_pe_write_types::ExportRenames {
                    unprefixed,
                    ..Default::default()
                }));
            }
            let (symbol, name_type) =
                lld_link_import_symbol(IMAGE_FILE_MACHINE_I386, &export, false);
            assert_eq!(renames::applied(name_type, &symbol), name, "{symbol}");
            (symbol, name_type)
        };
        // lld-link 23 offers `_baz`, `_b20@4` NOPREFIX and `__b22`.
        let undecorate = |symbol: &str| (symbol.to_owned(), IMPORT_NAME_UNDECORATE);
        assert_eq!(import("baz", "_std@4", false), undecorate("_baz@4"));
        assert_eq!(import("baz", "@fast@8", false), undecorate("@baz@8"));
        assert_eq!(
            import("baz", "?cpp@@YAXXZ", false),
            undecorate("?baz@@YAXXZ")
        );
        let named = ("_b20@4".to_owned(), IMPORT_NAME_NAME);
        assert_eq!(import("_b20@4", "_foo", false), named);
        let prefixed = ("__b22".to_owned(), IMPORT_NAME_NOPREFIX);
        assert_eq!(import("_b22", "vec@@8", false), prefixed);
        // Where lld-link's binds, Bald's is the same.
        assert_eq!(
            import("d1", "_std@4", true),
            ("d1".to_owned(), IMPORT_NAME_NAME)
        );
        let cdecl = ("_b7".to_owned(), IMPORT_NAME_NOPREFIX);
        assert_eq!(import("b7", "_foo", false), cdecl);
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
