//! LLD's built-in filter for the symbols a MinGW DLL exports
//! automatically: never the runtime libraries', startup objects' or import
//! machinery's.

/// The runtime libraries whose symbols GNU ld (and lld's MinGW driver) never
/// export automatically, by archive name without its extension.
pub(super) const EXCLUDED_LIBRARIES: &[&str] = &[
    "libgcc",
    "libgcc_s",
    "libstdc++",
    "libmingw32",
    "libmingwex",
    "libg2c",
    "libsupc++",
    "libobjc",
    "libgcj",
    "libclang_rt.builtins",
    "libclang_rt.builtins-aarch64",
    "libclang_rt.builtins-arm",
    "libclang_rt.builtins-i386",
    "libclang_rt.builtins-x86_64",
    "libclang_rt.profile",
    "libclang_rt.profile-aarch64",
    "libclang_rt.profile-arm",
    "libclang_rt.profile-i386",
    "libclang_rt.profile-x86_64",
    "libc++",
    "libc++abi",
    "libpthread",
    "libwinpthread",
    "libcygwin",
    "libmsys-2.0",
    "libflang_rt.runtime",
    "libunwind",
    "libmsvcrt",
    "libmsvcrt-os",
    "libucrt",
    "libucrtbase",
    "libucrtapp",
];
/// Startup objects, by file name.
pub(super) const EXCLUDED_OBJECTS: &[&str] = &[
    "crt0.o",
    "crt1.o",
    "crt1u.o",
    "crt2.o",
    "crt2u.o",
    "dllcrt1.o",
    "dllcrt2.o",
    "gcrt0.o",
    "gcrt1.o",
    "gcrt2.o",
    "crtbegin.o",
    "crtend.o",
];
/// Import machinery, C++ runtime artifacts, artificial (`.refptr.`) and
/// profiling symbols.
pub(super) const EXCLUDED_PREFIXES: &[&str] = &[
    "__imp_",
    "__IMPORT_DESCRIPTOR_",
    "__nm_",
    "__rtti_",
    "__builtin_",
    ".",
    "__profc_",
    "__profd_",
    "__profvp_",
];
pub(super) const EXCLUDED_SUFFIXES: &[&str] = &["_iname", "_NULL_THUNK_DATA"];
pub(super) const EXCLUDED_SYMBOLS: &[&str] = &[
    "__NULL_IMPORT_DESCRIPTOR",
    "_pei386_runtime_relocator",
    "do_pseudo_reloc",
    "impure_ptr",
    "_impure_ptr",
    "_fmode",
    "environ",
    "__dso_handle",
    "DllMain",
    "DllEntryPoint",
    "DllMainCRTStartup",
];
pub(super) const EXCLUDED_I386_SYMBOLS: &[&str] = &[
    "__NULL_IMPORT_DESCRIPTOR",
    "_impure_ptr",
    // i386's spellings (lld's i386 list): C names take a leading
    // underscore there, and the entry points their stdcall decoration.
    "__pei386_runtime_relocator",
    "_do_pseudo_reloc",
    "__impure_ptr",
    "__fmode",
    "_environ",
    "___dso_handle",
    "_DllMain@12",
    "_DllEntryPoint@12",
    "_DllMainCRTStartup@12",
];

/// Match built-in exclusions against the target's raw COFF symbol names.
/// i386 cdecl startup names are distinct from its excluded stdcall names.
pub fn default_allows(object: &str, symbol: &[u8], i386: bool) -> bool {
    default_allows_for(object, symbol, i386, false)
}

pub(super) fn default_allows_for(object: &str, symbol: &[u8], i386: bool, eager: bool) -> bool {
    let Ok(symbol) = std::str::from_utf8(symbol) else {
        return true;
    };
    let excluded = if i386 {
        EXCLUDED_I386_SYMBOLS
    } else {
        EXCLUDED_SYMBOLS
    };
    if excluded.contains(&symbol)
        || symbol.starts_with(if i386 { "__head_" } else { "_head_" })
        || EXCLUDED_PREFIXES.iter().any(|p| symbol.starts_with(p))
        || EXCLUDED_SUFFIXES.iter().any(|s| symbol.ends_with(s))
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
            eager || !EXCLUDED_LIBRARIES.contains(&library)
        }
        None => !EXCLUDED_OBJECTS.contains(&file_name(object)),
    }
}
