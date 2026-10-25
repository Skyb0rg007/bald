use crate::object::Object;
use bald_wasm_binary::binary::{name, section, uint, uint_len};
use std::borrow::Cow;
use std::collections::BTreeMap;

pub fn append(
    output: &mut Vec<u8>,
    objects: &[Object],
    active: &[bool],
    features: BTreeMap<String, u8>,
    opts: &crate::Options,
) {
    let Some(session) = opts.replan.as_deref() else {
        return append_fresh(output, objects, active, features, opts);
    };
    let mut key = bald_relink_reuse::Key::default();
    key.bytes(b"wasm-metadata-v2");
    key.word(u64::from(opts.keep_metadata("producers")));
    key.word(u64::from(opts.keep_metadata("target_features")));
    // Hash nested tables through one reusable buffer: the outer key still
    // retains just one digest per table, without formatting temporary strings.
    let mut table = bald_relink_reuse::Key::default();
    table.word(features.len() as u64);
    for (name, prefix) in &features {
        table.compact_bytes(name.as_bytes());
        table.word(u64::from(*prefix));
    }
    key.bytes(&table.finish_reset());
    for (object, active) in objects.iter().zip(active) {
        if *active {
            table.word(object.producers.len() as u64);
            for (field, tool, version) in &object.producers {
                for text in [field, tool, version] {
                    table.compact_bytes(text.as_bytes());
                }
            }
            key.bytes(&table.finish_reset());
        }
    }
    let bytes = session
        .generate("metadata", key.finish(), || {
            let mut bytes = Vec::new();
            append_fresh(&mut bytes, objects, active, features, opts);
            Ok::<_, std::convert::Infallible>(bytes)
        })
        .unwrap();
    output.extend_from_slice(&bytes);
}

fn append_fresh(
    output: &mut Vec<u8>,
    objects: &[Object],
    active: &[bool],
    features: BTreeMap<String, u8>,
    opts: &crate::Options,
) {
    let mut p = vec![];
    if opts.keep_metadata("producers") {
        // Inputs outlive serialization, including repeated field/tool keys.
        let mut producers = BTreeMap::<&str, BTreeMap<&str, &str>>::new();
        for (object, _) in objects
            .iter()
            .zip(active)
            .filter(|(object, active)| **active && !object.producers.is_empty())
        {
            for (field, tool, version) in &object.producers {
                producers
                    .entry(field)
                    .or_default()
                    .entry(tool)
                    .or_insert(version);
            }
        }
        if !producers.is_empty() {
            p.clear();
            name(&mut p, "producers");
            uint(&mut p, producers.len() as u32);
            for (field, tools) in producers {
                name(&mut p, field);
                uint(&mut p, tools.len() as u32);
                for (tool, version) in tools {
                    name(&mut p, tool);
                    name(&mut p, version);
                }
            }
            section(output, 0, &p);
        }
    }
    if !features.is_empty() && opts.keep_metadata("target_features") {
        p.clear();
        name(&mut p, "target_features");
        uint(&mut p, features.len() as u32);
        for (feature, prefix) in features {
            p.push(prefix);
            name(&mut p, &feature);
        }
        section(output, 0, &p);
    }
}

/// The symbol of a `main` that takes `argc` and `argv`.
pub const MAIN_ARGC_ARGV: &str = "__main_argc_argv";

/// Whether `symbol` may be a mangled name: like llvm::demangle, wasm-ld
/// tries Itanium (`_Z`, also behind extra underscores), Rust v0 (`_R`) and
/// Microsoft (`?`) names only. A short C name such as `f` or `St` is also a
/// valid type encoding and would otherwise be shown as `float` or `std`.
fn mangled(symbol: &str) -> bool {
    matches!(symbol.as_bytes().first(), Some(b'_' | b'?'))
        && (symbol.starts_with("_Z")
            || symbol.starts_with("_R")
            || symbol.starts_with('?')
            || symbol.starts_with("__Z")
            || symbol.starts_with("__R")
            || symbol.starts_with("___Z"))
}

/// The demangled `symbol` as llvm::demangle spells it: Itanium or Rust v0,
/// then the same behind one stripped underscore, then Microsoft.
fn demangle(symbol: &str) -> Option<String> {
    fn non_microsoft(symbol: &str) -> Option<String> {
        if symbol.starts_with("_Z") {
            bald_itanium_demangle::demangle_llvm(symbol.as_bytes())
        } else if symbol.starts_with("__Z") {
            // LLVM's Itanium parser takes `__Z` as it takes `_Z`.
            bald_itanium_demangle::demangle_llvm(&symbol.as_bytes()[1..])
        } else if symbol.starts_with("_R") {
            rustc_demangle::try_demangle(symbol)
                .ok()
                .map(|name| format!("{name:#}"))
        } else {
            None
        }
    }
    if symbol.starts_with('?') {
        return bald_msvc_demangle::demangle(symbol.as_bytes())
            .and_then(|name| String::from_utf8(name).ok());
    }
    non_microsoft(symbol).or_else(|| non_microsoft(symbol.strip_prefix('_')?))
}

/// The name wasm-ld shows for `symbol`. It calls the `main` that takes
/// arguments by its source name, with or without demangling.
pub fn display_name(symbol: &str, demangle: bool) -> Cow<'_, str> {
    if symbol == MAIN_ARGC_ARGV {
        return Cow::Borrowed("main");
    }
    let (prefix, mangled_name) = if demangle {
        stub_prefix(symbol)
    } else {
        ("", symbol)
    };
    if demangle
        && mangled(mangled_name)
        && let Some(name) = self::demangle(mangled_name)
    {
        // Ordinary names already own the demangler's result. Only trap stubs
        // need a prefix; avoid allocating and copying every other C++ name.
        return Cow::Owned(if prefix.is_empty() {
            name
        } else {
            format!("{prefix}{name}")
        });
    }
    Cow::Borrowed(symbol)
}

/// wasm-ld names its trap stubs after the symbol they stand for, which it
/// demangles behind the stub's prefix.
fn stub_prefix(symbol: &str) -> (&str, &str) {
    for prefix in ["undefined_weak:", "signature_mismatch:"] {
        if symbol.starts_with(prefix) {
            return symbol.split_at(prefix.len());
        }
    }
    ("", symbol)
}

fn append_display_name(output: &mut Vec<u8>, symbol: &str, demangle: bool) {
    name(output, &display_name(symbol, demangle));
}

// A literal subsection has a known encoded size. Count it before writing so
// its entries can go straight into the section body without a growing scratch
// buffer and a second copy. Oversized maps use the buffered encoder instead.
fn literal_name_map<S: AsRef<str>>(
    body: &mut Vec<u8>,
    kind: u8,
    names: &[Option<S>],
) -> Option<()> {
    let mut count = 0u32;
    let mut size = 0usize;
    for (index, symbol) in names.iter().enumerate() {
        let Some(symbol) = symbol else { continue };
        let len: u32 = symbol.as_ref().len().try_into().ok()?;
        let index: u32 = index.try_into().ok()?;
        count = count.checked_add(1)?;
        size = size
            .checked_add(uint_len(index) + uint_len(len))?
            .checked_add(len as usize)?;
    }
    if count == 0 {
        return Some(());
    }
    size = size.checked_add(uint_len(count))?;
    let encoded: u32 = size.try_into().ok()?;
    let reserve = size.checked_add(1 + uint_len(encoded))?;
    body.reserve(reserve);
    body.push(kind);
    uint(body, encoded);
    uint(body, count);
    for (index, symbol) in names.iter().enumerate() {
        if let Some(symbol) = symbol {
            uint(body, index as u32);
            name(body, symbol.as_ref());
        }
    }
    Some(())
}

pub fn names<S: AsRef<str> + Sync>(
    output: &mut Vec<u8>,
    opts: &crate::Options,
    maps: &[(u8, Vec<Option<S>>)],
    literal: &hashbrown::HashSet<(u8, u32)>,
    pool: Option<&rayon::ThreadPool>,
) {
    let Some(session) = opts.replan.as_deref() else {
        return names_fresh(output, opts, maps, literal, pool);
    };
    let mut key = bald_relink_reuse::Key::default();
    key.bytes(b"wasm-names-v3");
    key.word(u64::from(opts.keep_metadata("name")));
    key.word(u64::from(opts.demangle));
    key.bytes(module_name(opts).as_bytes());
    key.word(maps.len() as u64);
    for (kind, names) in maps {
        key.word(*kind as u64);
        key.word(names.len() as u64);
        for (index, name) in names.iter().enumerate() {
            key.word(u64::from(name.is_some()));
            if let Some(name) = name {
                key.bytes(name.as_ref().as_bytes());
            }
            key.word(u64::from(literal.contains(&(*kind, index as u32))));
        }
    }
    let bytes = session
        .generate("name-metadata", key.finish(), || {
            let mut bytes = Vec::new();
            names_fresh(&mut bytes, opts, maps, literal, pool);
            Ok::<_, std::convert::Infallible>(bytes)
        })
        .unwrap();
    output.extend_from_slice(&bytes);
}

fn module_name(opts: &crate::Options) -> &str {
    opts.soname.as_deref().unwrap_or_else(|| {
        opts.output
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
    })
}

fn names_fresh<S: AsRef<str> + Sync>(
    output: &mut Vec<u8>,
    opts: &crate::Options,
    maps: &[(u8, Vec<Option<S>>)],
    literal: &hashbrown::HashSet<(u8, u32)>,
    pool: Option<&rayon::ThreadPool>,
) {
    if !opts.keep_metadata("name") {
        return;
    }
    // Encode into the final output, then compact the reserved length fields.
    // This moves the same bytes as the old scratch-buffer copies without
    // keeping a subsection, section and output allocation alive together.
    output.push(0);
    let section_start = begin_sized(output);
    name(output, "name");
    output.push(0);
    let module = module_name(opts);
    uint(
        output,
        (uint_len(module.len() as u32) + module.len()) as u32,
    );
    name(output, module);
    for (kind, names) in maps {
        if (!opts.demangle || !matches!(kind, 1 | 7))
            && literal_name_map(output, *kind, names).is_some()
        {
            continue;
        }
        let count = names.iter().flatten().count();
        if count == 0 {
            continue;
        }
        // Indices are bounded by the already-laid-out output, not raw input
        // names. Holes stay unnamed and enumeration supplies canonical order.
        let named = || {
            names
                .iter()
                .enumerate()
                .filter_map(|(index, symbol)| symbol.as_ref().map(|symbol| (index as u32, symbol)))
        };
        output.push(*kind);
        let subsection_start = begin_sized(output);
        uint(output, count as u32);
        // Reuse an already-created input pool only for substantial C++ name
        // work. This is a scheduling hint, not a restriction on what the serial
        // demangler accepts. Small/non-C++ maps retain their allocation-free walk.
        let mut mangled_bytes = 0usize;
        let parallel = opts.demangle
            && matches!(kind, 1 | 7)
            && pool.is_some_and(|pool| pool.current_num_threads() > 1)
            && named().any(|(index, symbol)| {
                let symbol = symbol.as_ref();
                if mangled(symbol) && !literal.contains(&(*kind, index)) {
                    mangled_bytes = mangled_bytes.saturating_add(symbol.len());
                }
                mangled_bytes >= 64 * 1024
            });
        if parallel {
            use rayon::prelude::*;
            // Indexed collection keeps the exact serial index and alias order.
            let input: Vec<_> = named().collect();
            let rendered: Vec<_> = pool.unwrap().install(|| {
                input
                    .par_chunks(64)
                    .map(|chunk| {
                        let mut encoded = Vec::new();
                        for &(index, symbol) in chunk {
                            uint(&mut encoded, index);
                            append_display_name(
                                &mut encoded,
                                symbol.as_ref(),
                                !literal.contains(&(*kind, index)),
                            );
                        }
                        encoded
                    })
                    .collect()
            });
            // Write the subsection once: workers already encoded its entries.
            output.reserve(rendered.iter().map(Vec::len).sum());
            for encoded in rendered {
                output.extend(encoded);
            }
            finish_sized(output, subsection_start);
            continue;
        }
        for (index, symbol) in named() {
            uint(output, index);
            append_display_name(
                output,
                symbol.as_ref(),
                opts.demangle && matches!(kind, 1 | 7) && !literal.contains(&(*kind, index)),
            );
        }
        finish_sized(output, subsection_start);
    }
    finish_sized(output, section_start);
}

fn begin_sized(output: &mut Vec<u8>) -> usize {
    let start = output.len();
    output.extend_from_slice(&[0; 5]);
    start
}

fn finish_sized(output: &mut Vec<u8>, start: usize) {
    let end = output.len();
    let (bytes, width) = bald_wasm_binary::binary::uint_bytes((end - start - 5) as u32);
    output[start..start + width].copy_from_slice(&bytes[..width]);
    output.copy_within(start + 5..end, start + width);
    output.truncate(end - (5 - width));
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_wasm_binary::binary::blob;
    #[test]
    fn literal_maps_match_buffered_maps_across_leb_widths_and_holes() {
        for count in [0, 1, 128, 16_385] {
            let values: Vec<_> = (0..count)
                .map(|index| {
                    if index % 7 == 1 {
                        None
                    } else if index + 1 == count {
                        Some("λ".repeat(8192))
                    } else if index % 7 == 2 {
                        Some(String::new())
                    } else {
                        Some(format!("name.\0.{index}.☃"))
                    }
                })
                .collect();
            let maps = [(1, values)];
            let literal: hashbrown::HashSet<_> = (0..count).map(|i| (1, i as u32)).collect();
            let mut opts = crate::Options {
                demangle: true,
                ..Default::default()
            };
            let mut expected = Vec::new();
            // Explicit literals force the buffered path to keep every
            // spelling, even with demangling enabled for this subsection.
            names(&mut expected, &opts, &maps, &literal, None);
            opts.demangle = false;
            let mut actual = Vec::new();
            names(&mut actual, &opts, &maps, &literal, None);
            assert_eq!(actual, expected, "count={count}");
        }
    }

    #[test]
    fn only_mangled_names_are_demangled() {
        for symbol in ["i", "f", "Pc", "St", "Z1fv"] {
            assert_eq!(display_name(symbol, true), symbol);
        }
        assert_eq!(display_name("_Z1fv", true), "f()");
        // llvm::demangle also reads Rust v0, Microsoft and `__Z` names.
        for (symbol, name) in [
            ("_RNvNtCs5eVMdFnYaF2_3dep4util6helper", "dep::util::helper"),
            ("?foo@@YAHH@Z", "int __cdecl foo(int)"),
            ("__Z3bazi", "baz(int)"),
        ] {
            assert_eq!(display_name(symbol, true), name);
            assert_eq!(display_name(symbol, false), symbol);
        }
        for symbol in ["_Rnot_valid", "?", "_", "R3foo"] {
            assert_eq!(display_name(symbol, true), symbol);
        }
        assert_eq!(display_name(MAIN_ARGC_ARGV, false), "main");
        for prefix in ["undefined_weak:", "signature_mismatch:"] {
            let symbol = format!("{prefix}_ZN3BoxIS_IiEE1fEv");
            assert_eq!(
                display_name(&symbol, true),
                format!("{prefix}Box<Box<int>>::f()")
            );
            assert_eq!(display_name(&symbol, false), symbol);
            let invalid = format!("{prefix}_Znot_valid");
            assert_eq!(display_name(&invalid, true), invalid);
        }
    }

    #[test]
    fn encoded_names_match_display_names() {
        let symbols = [
            "plain",
            "",
            "f",
            "St",
            "☃",
            "_Z1fv",
            "_Znot_valid",
            "_ZN5space3fooEibc",
            "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc",
        ];
        let mut actual = Vec::new();
        let mut expected = Vec::new();
        for demangle in [true, false, true] {
            for symbol in symbols {
                append_display_name(&mut actual, symbol, demangle);
                name(&mut expected, &display_name(symbol, demangle));
                assert_eq!(actual, expected);
            }
        }
    }
    #[test]
    fn parallel_names_match_serial_bytes_and_literal_overrides() {
        let symbol = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc";
        let map: Vec<_> = (0..4096).map(|_| Some(symbol.to_owned())).collect();
        let maps = [(1, map.clone()), (7, map.clone()), (9, map)];
        let literal = [(1, 0), (1, 17), (7, 29)].into_iter().collect();
        let mut opts = crate::Options::default();
        for demangle in [true, false] {
            opts.demangle = demangle;
            let mut serial = Vec::new();
            names(&mut serial, &opts, &maps, &literal, None);
            for threads in [1, 2, 4] {
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .build()
                    .unwrap();
                let mut parallel = Vec::new();
                names(&mut parallel, &opts, &maps, &literal, Some(&pool));
                assert_eq!(serial, parallel);
            }
        }
    }

    #[test]
    fn indexed_names_keep_holes_empty_names_and_literal_overrides() {
        let opts = crate::Options::default();
        let maps = [
            (1, vec![None, Some("_Z1fv"), None, Some(""), Some("_Z1fv")]),
            (5, vec![None; 7]),
            (7, vec![Some("global"), None]),
        ];
        let literal = [(1, 4)].into_iter().collect();
        let mut actual = Vec::new();
        names(&mut actual, &opts, &maps, &literal, None);

        // Independent ordered-map oracle, including an unnamed subsection.
        let mut body = Vec::new();
        name(&mut body, "name");
        let mut entries = Vec::new();
        name(
            &mut entries,
            opts.output.file_name().unwrap().to_str().unwrap(),
        );
        body.push(0);
        blob(&mut body, &entries);
        for (kind, slots) in maps {
            let ordered: BTreeMap<_, _> = slots
                .into_iter()
                .enumerate()
                .filter_map(|(index, symbol)| symbol.map(|symbol| (index as u32, symbol)))
                .collect();
            if ordered.is_empty() {
                continue;
            }
            entries.clear();
            uint(&mut entries, ordered.len() as u32);
            for (index, symbol) in ordered {
                uint(&mut entries, index);
                name(
                    &mut entries,
                    &display_name(
                        symbol,
                        opts.demangle && matches!(kind, 1 | 7) && !literal.contains(&(kind, index)),
                    ),
                );
            }
            body.push(kind);
            blob(&mut body, &entries);
        }
        let mut expected = Vec::new();
        section(&mut expected, 0, &body);
        assert_eq!(actual, expected);
    }
}
