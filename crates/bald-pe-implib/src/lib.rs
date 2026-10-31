//! MinGW-compatible DLL side outputs: module-definition and import-library
//! files. The import archive uses COFF's compact "short import" members, which
//! carry the DLL and symbol names directly and are understood by lld-link,
//! GNU-compatible tools, and bald's own archive reader.

use anyhow::{Context, Result, bail};
use bald_coff_archive::{
    IMPORT_NAME_EXPORTAS, IMPORT_NAME_NAME, IMPORT_NAME_NOPREFIX, IMPORT_NAME_ORDINAL,
    IMPORT_TYPE_CODE, IMPORT_TYPE_DATA,
};
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
};
use bald_error::implementation::integer_context as int_context;
use bald_pe_write_types::ExportSymbol;
use bstr::{BStr, BString, ByteSlice, ByteVec};

/// IMPORT_OBJECT_CONST, which bald_coff_archive reads but does not name.
const IMPORT_TYPE_CONST: u16 = 2;
use std::collections::{HashMap, HashSet};
use std::io::Write;
mod compat;
mod descriptor;
use bald_pe_implib_names::renames;
use bald_pe_implib_names::{import_symbol, lld_link_import_symbol};

/// A `.def` file for `exports`, naming the DLL `dll_name`; an executable's
/// (`None`) lists only its exports, as GNU ld and lld write it. With
/// `internal` (GNU ld's; `Some(i386)`), an export of another symbol than
/// its name (`--kill-at`, `--add-stdcall-alias`, a `.def` rename) names it,
/// `name = internal`, by its C name, so tools reading the file import the
/// symbol it really is.
pub fn definition_file(
    dll_name: Option<&[u8]>,
    exports: &[ExportSymbol],
    internal: Option<bool>,
) -> Vec<u8> {
    let size = definition_capacity(dll_name, exports, internal);
    let mut out = Vec::with_capacity(size);
    if let Some(name) = dll_name {
        out.push_str("LIBRARY ");
        out.push_str(name);
        out.push(b'\n');
    }
    out.push_str("EXPORTS\n");
    for symbol in exports {
        out.push_str("  ");
        out.push_str(&symbol.name);
        if let Some(forwarder) = &symbol.forwarder {
            out.push(b'=');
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
        out.push(b'\n');
    }
    debug_assert_eq!(out.len(), size);
    out
}

/// Select the driver-specific module-definition header.
pub fn driver_definition_file(
    name: Option<BString>,
    output: Option<&[u8]>,
    exports: &[ExportSymbol],
    internal: Option<bool>,
    base: u64,
) -> Vec<u8> {
    if internal.is_none() {
        definition_file(output, exports, None)
    } else {
        gnu_definition_file(name.as_ref().map(|n| n.as_slice()), exports, internal, base)
    }
}

/// GNU writes a module name only when an input definition supplied one.
pub fn gnu_definition_file(
    name: Option<&[u8]>,
    exports: &[ExportSymbol],
    internal: Option<bool>,
    base: u64,
) -> Vec<u8> {
    if internal.is_none() {
        return definition_file(name, exports, None);
    }
    let header = name.map(|name| {
        let mut line = b"\"".to_vec();
        line.extend_from_slice(name);
        line.extend_from_slice(format!("\" BASE=0x{base:x}").as_bytes());
        line
    });
    definition_file(header.as_deref(), exports, internal)
}

fn internal_name(symbol: &ExportSymbol, internal: Option<bool>) -> Option<&[u8]> {
    let i386 = internal?;
    let local = symbol.symbol.as_deref()?;
    Some(if i386 {
        local.strip_prefix(b"_").unwrap_or(local)
    } else {
        local
    })
}

// Count bytes without formatting or allocating each line. The size pass also
// keeps small files with long names on one allocation under the CLI allocator.
fn definition_capacity(
    dll: Option<&[u8]>,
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
    let mut out = b"EXPORTS\n".to_vec();
    for symbol in exports {
        out.extend_from_slice(b"    ");
        out.extend_from_slice(symbol.export_as().unwrap_or(symbol.name.as_bstr()));
        writeln!(
            out,
            " @{}{}",
            symbol.ordinal,
            if symbol.is_data { " DATA" } else { "" }
        )
        .unwrap();
    }
    out
}

/// Whose rules name an import library's symbols.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Naming {
    /// GNU ld's `--out-implib` for the DLL it links.
    Gnu,
    GnuUnderscore,
    /// lld-link's `/implib`, whose exports name MSVC symbols (MinGW ones
    /// under `-lldmingw`).
    Msvc {
        mingw: bool,
    },
    /// GNU ld linking against a DLL directly (`pe_implied_import_dll`):
    /// each export name is the symbol, with i386's leading underscore
    /// unless it starts with `@`.
    Dll,
}

pub fn import_library(machine: u16, dll_name: &[u8], exports: &[ExportSymbol]) -> Result<Vec<u8>> {
    gnu_import_library(machine, dll_name, exports, GnuExtras::default())
}

/// An object an import library carries whole: its member name, bytes and
/// defined external names.
pub type ImplibModule<'a> = (String, &'a [u8], Vec<Vec<u8>>);

/// What GNU ld's import-library options add.
#[derive(Clone, Copy, Default)]
pub struct GnuExtras<'a> {
    pub compat: bool,
    pub leading_underscore: bool,
    /// `--exclude-modules-for-implib`: these objects (name, bytes, defined
    /// external names) whole, as members named for themselves.
    pub objects: &'a [ImplibModule<'a>],
}

/// GNU ld's import library, with what `extras` adds.
pub fn gnu_import_library(
    machine: u16,
    dll_name: &[u8],
    exports: &[ExportSymbol],
    extras: GnuExtras<'_>,
) -> Result<Vec<u8>> {
    let (mut members, mut index_symbols) = if extras.compat {
        compat::members(machine, dll_name, exports, extras.leading_underscore)?
    } else {
        import_members(
            machine,
            dll_name,
            exports,
            if extras.leading_underscore {
                Naming::GnuUnderscore
            } else {
                Naming::Gnu
            },
        )?
    };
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
    dll_name: &[u8],
    exports: &[ExportSymbol],
) -> Result<Vec<u8>> {
    write_import_library(machine, dll_name, exports, Naming::Dll)
}

/// lld-link's import library, whose exports name MSVC symbols, or under
/// `-lldmingw` (`mingw`) MinGW ones.
pub fn lld_link_import_library(
    machine: u16,
    dll_name: &[u8],
    exports: &[ExportSymbol],
    mingw: bool,
) -> Result<Vec<u8>> {
    write_import_library(machine, dll_name, exports, Naming::Msvc { mingw })
}

fn write_import_library(
    machine: u16,
    dll_name: &[u8],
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
    dll_name: &[u8],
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
    let exported: HashSet<&[u8]> = public.iter().map(|symbol| symbol.name.as_slice()).collect();
    let names: Vec<(BString, u16)> = public
        .iter()
        .map(|symbol| match naming {
            // pe_process_import_defs: `U("")` prefixes all but a fastcall
            // `@name@N`, and the hint/name entry carries the export name.
            Naming::Dll if machine == IMAGE_FILE_MACHINE_I386 && !symbol.name.starts_with(b"@") => {
                (
                    BString::from(bstr::concat([b"_".as_slice(), symbol.name.as_slice()])),
                    IMPORT_NAME_NOPREFIX,
                )
            }
            Naming::Dll => (symbol.name.clone(), IMPORT_NAME_NAME),
            Naming::Msvc { mingw } => lld_link_import_symbol(machine, symbol, mingw),
            Naming::Gnu => import_symbol(machine, symbol, &exported),
            Naming::GnuUnderscore => import_symbol(IMAGE_FILE_MACHINE_I386, symbol, &exported),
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
    let mut regular: HashMap<&[u8], &[u8]> = HashMap::new();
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
                    renamed.push((*symbol, name.as_slice(), import));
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
        let Some(&target) = regular.get(import.as_bytes()) else {
            push_short_import(
                &mut members,
                &mut index_symbols,
                (machine, dll_name, symbol, hint(symbol), import_type(symbol)),
                (name, IMPORT_NAME_EXPORTAS, Some(import)),
            )?;
            continue;
        };
        let slots = [
            (BString::from(target), BString::from(name)),
            (
                BString::from(bstr::concat([b"__imp_".as_slice(), target])),
                BString::from(bstr::concat([b"__imp_".as_slice(), name])),
            ),
        ];
        for (target, alias) in &slots[usize::from(symbol.is_data)..] {
            index_symbols.push((alias.as_slice().to_vec(), members.len()));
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
    (machine, dll_name, symbol, hint, import_type): (u16, &[u8], &ExportSymbol, u16, u16),
    (name, name_type, export_name): (&[u8], u16, Option<&BStr>),
) -> Result<()> {
    if import_type != IMPORT_TYPE_DATA {
        index_symbols.push((name.as_bytes().to_vec(), members.len()));
    }
    index_symbols.push((bstr::concat([b"__imp_".as_slice(), name]), members.len()));
    members.push(short_import(
        (machine, dll_name, symbol, hint, import_type),
        (name, name_type, export_name),
    )?);
    Ok(())
}

/// A short import member named for `name`, importing what `name_type`
/// makes of it, or with IMPORT_NAME_EXPORTAS `export_name`.
fn short_import(
    (machine, dll_name, symbol, hint, import_type): (u16, &[u8], &ExportSymbol, u16, u16),
    (name, name_type, export_name): (&[u8], u16, Option<&BStr>),
) -> Result<Vec<u8>> {
    for text in [name, export_name.unwrap_or_default()] {
        if text.as_bytes().contains(&0) {
            bail!(
                "PE import-library symbol `{}` contains a NUL byte",
                text.as_bstr().escape_bytes()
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
    let data_size_u32 = u32::try_from(data_size)
        .map_err(|e| int_context(e, "PE short-import name storage exceeds u32"))?;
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
    for text in [
        Some(name),
        Some(dll_name),
        export_name.map(|s| s.as_bytes()),
    ]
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
    use bald_coff_archive::IMPORT_NAME_UNDECORATE;

    fn symbol(name: &str) -> ExportSymbol {
        ExportSymbol {
            symbol: None,
            name: name.to_owned().into(),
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
            symbol: Some(local.to_owned().into()),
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
            import_library(IMAGE_FILE_MACHINE_AMD64, b"example.dll", &[symbol("run")]).unwrap();
        assert!(archive.starts_with(b"!<arch>\n"));
        assert!(archive.windows(4).any(|bytes| bytes == b"run\0"));
        assert!(archive.windows(10).any(|bytes| bytes == b"__imp_run\0"));
    }

    #[test]
    fn long_dll_names_go_through_the_long_name_table() {
        let mut data = symbol("value");
        data.is_data = true;
        let name = "averylonglibraryname1.dll";
        let archive = import_library(
            IMAGE_FILE_MACHINE_AMD64,
            name.as_bytes(),
            &[symbol("run"), data],
        )
        .unwrap();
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
            export.symbol = Some(target.to_owned().into());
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
        let undecorate = |symbol: &str| (BString::from(symbol), IMPORT_NAME_UNDECORATE);
        assert_eq!(import("baz", "_std@4", false), undecorate("_baz@4"));
        assert_eq!(import("baz", "@fast@8", false), undecorate("@baz@8"));
        assert_eq!(
            import("baz", "?cpp@@YAXXZ", false),
            undecorate("?baz@@YAXXZ")
        );
        let named = (BString::from("_b20@4"), IMPORT_NAME_NAME);
        assert_eq!(import("_b20@4", "_foo", false), named);
        let prefixed = (BString::from("__b22"), IMPORT_NAME_NOPREFIX);
        assert_eq!(import("_b22", "vec@@8", false), prefixed);
        // Where lld-link's binds, Bald's is the same.
        assert_eq!(
            import("d1", "_std@4", true),
            (BString::from("d1"), IMPORT_NAME_NAME)
        );
        let cdecl = (BString::from("_b7"), IMPORT_NAME_NOPREFIX);
        assert_eq!(import("b7", "_foo", false), cdecl);
    }

    #[test]
    fn rejects_unsupported_machine() {
        let error = import_library(0, b"example.dll", &[]).unwrap_err();
        assert!(error.to_string().contains("unsupported"));
    }

    #[test]
    fn rejects_embedded_nul_names() {
        let error = import_library(IMAGE_FILE_MACHINE_AMD64, b"bad\0.dll", &[]).unwrap_err();
        assert!(error.to_string().contains("DLL name contains a NUL"));

        let error = import_library(
            IMAGE_FILE_MACHINE_AMD64,
            b"example.dll",
            &[symbol("bad\0name")],
        )
        .unwrap_err();
        assert!(error.to_string().contains("contains a NUL byte"));
    }
}
