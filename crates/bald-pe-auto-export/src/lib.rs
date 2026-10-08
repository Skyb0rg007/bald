//! GNU ld's built-in filter for the symbols a MinGW DLL exports
//! automatically: never the runtime libraries', startup objects' or import
//! machinery's.

/// The runtime libraries whose symbols GNU ld (and lld's MinGW driver) never
/// export automatically, by archive name without its extension.
const EXCLUDED_LIBRARIES: &[&str] = &[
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
    "libclang_rt.builtins-x86_64",
    "libclang_rt.profile",
    "libclang_rt.profile-aarch64",
    "libclang_rt.profile-x86_64",
    "libc++",
    "libc++abi",
    "libunwind",
    "libmsvcrt",
    "libmsvcrt-os",
    "libucrt",
    "libucrtbase",
];
/// Startup objects, by file name.
const EXCLUDED_OBJECTS: &[&str] = &[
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
const EXCLUDED_PREFIXES: &[&str] = &[
    "__imp_",
    "__IMPORT_DESCRIPTOR_",
    "__nm_",
    "__rtti_",
    "__builtin_",
    ".",
    "__profc_",
    "__profd_",
    "__profvp_",
    "_head_",
];
const EXCLUDED_SUFFIXES: &[&str] = &["_iname", "_NULL_THUNK_DATA"];
const EXCLUDED_SYMBOLS: &[&str] = &[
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

/// GNU ld's built-in automatic-export exclusions (pe-dll.c's autofilter
/// lists, which lld's MinGW driver shares), for a 64-bit image.
pub fn default_allows(object: &str, symbol: &[u8]) -> bool {
    let Ok(symbol) = std::str::from_utf8(symbol) else {
        return true;
    };
    if EXCLUDED_SYMBOLS.contains(&symbol)
        || EXCLUDED_PREFIXES.iter().any(|p| symbol.starts_with(p))
        || EXCLUDED_SUFFIXES.iter().any(|s| symbol.ends_with(s))
    {
        return false;
    }
    let file_name = |path: &str| path.rsplit(['/', '\\']).next().unwrap_or(path).to_string();
    match object.strip_suffix(')').and_then(|o| o.rsplit_once('(')) {
        Some((archive, _)) => {
            let archive = file_name(archive);
            let library = archive
                .rsplit_once('.')
                .map_or(archive.as_str(), |(stem, _)| stem);
            !EXCLUDED_LIBRARIES.contains(&library)
        }
        None => !EXCLUDED_OBJECTS.contains(&file_name(object).as_str()),
    }
}
