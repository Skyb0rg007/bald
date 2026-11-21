//! LLD's built-in filter for the symbols a MinGW DLL exports
//! automatically: never the runtime libraries', startup objects' or import
//! machinery's.

pub mod filter;

// Immutable built-in policies use one byte blob and integer spans.
include!(concat!(env!("OUT_DIR"), "/exclusions.rs"));
fn text((at, len): (u16, u8)) -> &'static str {
    &TEXT[usize::from(at)..usize::from(at) + usize::from(len)]
}
fn entries((at, len): (usize, usize)) -> &'static [(u16, u8)] {
    &NAMES[at..at + len]
}
fn contains(range: (usize, usize), name: &str) -> bool {
    entries(range).binary_search_by(|&span| text(span).cmp(name)).is_ok()
}
fn names(range: (usize, usize)) -> impl Iterator<Item = &'static str> {
    entries(range).iter().copied().map(text)
}

/// Match built-in exclusions against the target's raw COFF symbol names.
/// i386 cdecl startup names are distinct from its excluded stdcall names.
pub(crate) fn default_allows(object: &str, symbol: &[u8], i386: bool) -> bool {
    default_allows_for(object, symbol, i386, false)
}

fn default_allows_for(object: &str, symbol: &[u8], i386: bool, eager: bool) -> bool {
    let Ok(symbol) = std::str::from_utf8(symbol) else {
        return true;
    };
    let excluded = if i386 { EXCLUDED_I386_SYMBOLS } else { EXCLUDED_SYMBOLS };
    if contains(excluded, symbol)
        || symbol.starts_with(if i386 { "__head_" } else { "_head_" })
        || names(EXCLUDED_PREFIXES).any(|p| symbol.starts_with(p))
        || names(EXCLUDED_SUFFIXES).any(|s| symbol.ends_with(s))
    {
        return false;
    }
    fn file_name(path: &str) -> &str {
        path.rsplit(['/', '\\']).next().unwrap_or(path)
    }
    match object.strip_suffix(')').and_then(|o| o.rsplit_once('(')) {
        Some((archive, _)) => {
            let archive = file_name(archive);
            let library = archive.rsplit_once('.').map_or(archive, |(stem, _)| stem);
            eager || !contains(EXCLUDED_LIBRARIES, library)
        }
        None => !contains(EXCLUDED_OBJECTS, file_name(object)),
    }
}

#[cfg(test)]
mod reference;

/// BFD's PE auto-export rules differ from LLD's runtime exclusions.
fn gnu_allows(object: &str, symbol: &[u8], i386: bool) -> bool {
    let name = if i386 { symbol.strip_prefix(b"_").unwrap_or(symbol) } else { symbol };
    if name.starts_with(b".")
        || (i386 && name == b"cygwin_attach_dll")
        || (!i386 && name == b"DllEntryPoint")
        || (!i386 && matches!(name, b"DllMain" | b"DllMainCRTStartup"))
        || name == b"DllEntryPoint@0"
        || [
            b"DllMain@12".as_slice(),
            b"DllMainCRTStartup@12",
            b"cygwin_crt0",
            b"cygwin_premain0",
            b"cygwin_premain1",
            b"cygwin_premain2",
            b"cygwin_premain3",
            b"_NULL_IMPORT_DESCRIPTOR",
        ]
        .contains(&name)
        || [b"__rtti_".as_slice(), b"__builtin_", b"__nm_"].iter().any(|prefix| name.starts_with(prefix))
        || [b"_head_".as_slice(), b"_IMPORT_DESCRIPTOR_"].iter().any(|prefix| name.starts_with(prefix))
        || name.ends_with(b"_iname")
    {
        return false;
    }
    fn base(path: &str) -> &str {
        path.rsplit(['/', '\\']).next().unwrap_or(path)
    }
    if let Some((archive, _)) = object.strip_suffix(')').and_then(|o| o.rsplit_once('(')) {
        let archive = base(archive);
        let library = archive.strip_suffix(".a").or_else(|| archive.strip_suffix(".lib")).unwrap_or(archive);
        let library = library.strip_suffix(".dll").unwrap_or(library);
        ![
            "libgcc",
            "libgcc_s",
            "libstdc++",
            "libmingw32",
            "libmingwex",
            "libg2c",
            "libsupc++",
            "libobjc",
            "libgcj",
            "libmsvcrt",
            "libmsvcrt-os",
            "libucrt",
            "libucrtbase",
            "libcygwin",
        ]
        .contains(&library)
    } else {
        ![
            "crt0.o",
            "crt1.o",
            "crt2.o",
            "dllcrt1.o",
            "dllcrt2.o",
            "gcrt0.o",
            "gcrt1.o",
            "gcrt2.o",
            "crtbegin.o",
            "crtend.o",
        ]
        .contains(&base(object))
    }
}
#[cfg(test)]
mod packed_tests {
    use super::{default_allows, default_allows_for, reference};
    #[test]
    fn immutable_exclusion_packing_preserves_every_rule_and_boundary() {
        let mut symbols = vec![b"user".to_vec(), vec![b'x', 0xff]];
        for name in reference::EXCLUDED_SYMBOLS
            .iter()
            .chain(reference::EXCLUDED_I386_SYMBOLS)
            .chain(reference::EXCLUDED_PREFIXES)
            .chain(reference::EXCLUDED_SUFFIXES)
        {
            for value in [name.to_string(), format!("_{name}"), format!("{name}x"), format!("x{name}")] {
                symbols.push(value.into_bytes());
            }
        }
        let mut objects = vec!["user.o".to_owned(), "user.a(member.o)".to_owned()];
        for name in reference::EXCLUDED_OBJECTS {
            objects.extend([name.to_string(), format!("dir/{name}"), format!("dir\\{name}"), name.to_uppercase()]);
        }
        for name in reference::EXCLUDED_LIBRARIES {
            for suffix in ["a", "lib", "so"] {
                objects.extend([
                    format!("{name}.{suffix}(member.o)"),
                    format!("dir/{name}.{suffix}(member.o)"),
                    format!("{name}.{suffix}(member.o"),
                    format!("{name}x.{suffix}(member.o)"),
                ]);
            }
        }
        for object in objects {
            for symbol in &symbols {
                for i386 in [false, true] {
                    assert_eq!(default_allows(&object, symbol, i386), reference::default_allows(&object, symbol, i386),);
                    for eager in [false, true] {
                        assert_eq!(
                            default_allows_for(&object, symbol, i386, eager),
                            reference::default_allows_for(&object, symbol, i386, eager),
                            "{object} {symbol:?} i386={i386} eager={eager}"
                        );
                    }
                }
            }
        }
    }
}
