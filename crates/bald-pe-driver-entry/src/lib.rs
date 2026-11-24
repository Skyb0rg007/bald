//! PE entry-point spelling and subsystem inference.
pub mod import_only;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use bald_pe_write_plan::{SUBSYSTEM_CONSOLE, SUBSYSTEM_GUI};
use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};
/// lld-link's findMangle() of an undefined entry, among the symbols defined
/// eagerly or by a library's index: on i386 the first stdcall, fastcall,
/// vectorcall or C++ function of its name, elsewhere the C++ one.
pub fn mangled_entry(entry: &str, i386: bool, cache: &bald_pe_extract_types::ExtractionCache<'_>) -> Option<String> {
    let eager = cache.object_slots.iter().flat_map(|&slot| {
        let object = &cache.objects[&(slot, u64::MAX)];
        object
            .symbols
            .iter()
            .filter(|symbol| {
                (symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0)
                    || symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL
            })
            .map(|symbol| object.symbol_name(symbol))
    });
    // The archive index answers at once; the command line's objects, read in
    // parallel, otherwise (each extraction round asks again).
    let defined_eagerly = || {
        cache.object_slots.par_iter().any(|&slot| {
            let object = &cache.objects[&(slot, u64::MAX)];
            object.symbols.iter().any(|symbol| {
                ((symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0)
                    || symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL)
                    && object.symbol_name(symbol) == entry.as_bytes()
            })
        })
    };
    if cache.names.lookup(entry.as_bytes()).is_some_and(|id| cache.definers.get(id).is_some_and(Option::is_some))
        || defined_eagerly()
    {
        return None;
    }
    let indexed =
        cache.names.iter().filter(|&(id, _)| cache.definers.get(id).is_some_and(Option::is_some)).map(|(_, name)| name);
    let names: Vec<&[u8]> = eager.chain(indexed).collect();
    bald_pe_write_types::find_mangle(entry, i386, false, names).map(|name| String::from_utf8_lossy(name).into_owned())
}
/// lld-link's subsystem for an image without /SUBSYSTEM: a DLL is a GUI
/// image; otherwise `main` or `wmain` makes a console one, `WinMain` or
/// `wWinMain` a GUI one, and anything else cannot be inferred.
pub fn infer_subsystem(dll: bool, [main, wmain, win_main, w_win_main]: [bool; 4]) -> Option<u16> {
    if dll || (!main && !wmain && (win_main || w_win_main)) {
        Some(SUBSYSTEM_GUI)
    } else if main || wmain {
        Some(SUBSYSTEM_CONSOLE)
    } else {
        None
    }
}
/// Ambiguities reported once, after CRT entry and subsystem inference settle.
pub fn inference_warnings(mains: [bool; 4], subsystem: Option<u16>, default_entry: bool) -> Vec<String> {
    let [main, wmain, win_main, w_win_main] = mains;
    let mut warnings = Vec::new();
    if subsystem.is_none() && (main || wmain) && (win_main || w_win_main) {
        warnings.push(format!(
            "found {} and {}; defaulting to /subsystem:console",
            if main { "main" } else { "wmain" },
            if win_main { "WinMain" } else { "wWinMain" }
        ));
    }
    if default_entry {
        let pair = match subsystem.or_else(|| infer_subsystem(false, mains)) {
            Some(SUBSYSTEM_CONSOLE) if main && wmain => Some(("wmain", "main")),
            Some(SUBSYSTEM_GUI) if win_main && w_win_main => Some(("wWinMain", "WinMain")),
            _ => None,
        };
        if let Some((wide, narrow)) = pair {
            warnings.push(format!("found both {wide} and {narrow}; using latter"));
        }
    }
    warnings
}
/// The entry of a 32-bit x86 link, which decorates C names with `_`. A
/// default entry (`defaulted`) is the CRT's: GNU ld's `_` plus its name, with
/// `@12` for a DLL's stdcall entry; lld-link's MSVC CRT names its DLL entry
/// `__DllMainCRTStartup@12` (MinGW's under -lldmingw). A named entry is
/// GNU ld's verbatim and lld-link's decorated.
pub fn i386_entry(entry: &str, defaulted: bool, dll: bool, msvc: bool, lld_link: bool, ld_lld: bool) -> String {
    let entry = if ld_lld && !defaulted { entry.strip_prefix('_').unwrap_or(entry) } else { entry };
    match (defaulted, dll, lld_link || ld_lld) {
        (true, true, _) if msvc => "__DllMainCRTStartup@12".to_owned(),
        (true, true, _) => "_DllMainCRTStartup@12".to_owned(),
        (false, _, false) => entry.to_owned(),
        _ if entry.starts_with('?') => entry.to_owned(),
        _ => format!("_{entry}"),
    }
}

pub fn main_definitions(
    eager: &mut Option<[bool; 4]>,
    cache: &bald_pe_extract_types::ExtractionCache<'_>,
    i386: bool,
) -> [bool; 4] {
    const PLAIN: [&[u8]; 4] = [b"main", b"wmain", b"WinMain", b"wWinMain"];
    // i386's cdecl and stdcall spellings.
    const I386: [&[u8]; 4] = [b"_main", b"_wmain", b"_WinMain@16", b"_wWinMain@16"];
    let names = if i386 { I386 } else { PLAIN };
    let matches = |symbol: &[u8], index: usize| {
        let base = if i386 && index >= 2 { &names[index][..names[index].len() - 3] } else { names[index] };
        let stem = base.strip_prefix(b"_").unwrap_or(base);
        let lead = symbol.strip_prefix(b"?").or_else(|| symbol.strip_prefix(b"@")).unwrap_or(symbol);
        symbol == base
            || symbol == names[index]
            || (symbol.starts_with(base) || lead.starts_with(stem))
                && bald_pe_write_types::find_mangle_bytes(base, i386, false, [symbol]).is_some()
    };
    let mark = |symbol: &[u8], found: &mut [bool; 4]| {
        let lead = symbol.strip_prefix(b"?").or_else(|| symbol.strip_prefix(b"@")).unwrap_or(symbol);
        let lead = if i386 { lead.strip_prefix(b"_").unwrap_or(lead) } else { lead };
        let index = match lead {
            [b'm', ..] => 0,
            [b'w', b'm', ..] => 1,
            [b'W', ..] => 2,
            [b'w', b'W', ..] => 3,
            _ => return,
        };
        if !found[index] {
            found[index] = matches(symbol, index);
        }
    };
    let or = |a: [bool; 4], b: [bool; 4]| std::array::from_fn(|i| a[i] | b[i]);
    // Proving the absent entries absent reads every symbol: in parallel, as
    // a serial scan cost Godot's 4.2M symbols ~40 ms.
    let eager = eager.get_or_insert_with(|| {
        (cache.object_slots.par_iter())
            .map(|&slot| {
                let object = &cache.objects[&(slot, u64::MAX)];
                let mut found = [false; 4];
                for symbol in &object.symbols {
                    if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0
                        || symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL
                    {
                        mark(object.symbol_name(symbol), &mut found);
                    }
                }
                found
            })
            .reduce(|| [false; 4], or)
    });
    let mut found = *eager;
    for (index, found) in found.iter_mut().enumerate() {
        *found |=
            cache.names.lookup(names[index]).is_some_and(|id| cache.definers.get(id).is_some_and(Option::is_some));
    }
    if found != [true; 4] {
        let known = found;
        let defined = (cache.names.par_iter())
            .filter(|&(id, _)| cache.definers.get(id).is_some_and(Option::is_some))
            .fold(
                || known,
                |mut found, (_, name)| {
                    mark(name, &mut found);
                    found
                },
            )
            .reduce(|| known, or);
        found = or(found, defined);
    }
    found
}
