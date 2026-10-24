//! Native function names can be collected independently by input object.

use crate::debug_names::DebugNames;
use crate::object::Object;
use crate::object::Symbol;
use bald_ragged_table::RaggedTable;
use bald_wasm_binary::Ref;
use std::borrow::Cow;

struct NameSource<'view, 'a> {
    symbols: &'view [Symbol<'a>],
    imports: usize,
    debug: &'view DebugNames<'a>,
}

impl<'view, 'a> NameSource<'view, 'a> {
    fn new(object: &'view Object<'a>) -> Self {
        Self {
            symbols: &object.symbols,
            imports: object.imports.len(),
            debug: &object.debug_names,
        }
    }
}

// Inlining lets callers optimize the shared accumulator across object groups.
#[inline(always)]
fn collect_object<'a>(
    names: &mut [Option<Cow<'a, str>>],
    base: u32,
    source: NameSource<'_, 'a>,
    ids: &[Option<u32>],
    functions: &[Ref],
    demangle: bool,
    literal: &mut Vec<u32>,
) {
    let NameSource {
        symbols,
        imports,
        debug,
    } = source;
    for symbol in symbols.iter().filter(|symbol| symbol.kind == 0) {
        if let Some(index) = (symbol.index as usize)
            .checked_sub(imports)
            .and_then(|ci| ids.get(ci))
            .copied()
            .flatten()
        {
            names[(index - base) as usize].get_or_insert_with(|| symbol.name.into());
        }
    }
    if matches!(debug, DebugNames::Sparse(map) if map.is_empty()) {
        // No overrides to look up, but retain the live-index validation.
        for &(_, ci) in functions {
            ids[ci].expect("missing function index");
        }
        return;
    }
    for &(_, ci) in functions {
        let index = ids[ci].expect("missing function index");
        if let Some(debug) = debug.get(&(1, (ci + imports) as u32)) {
            names[(index - base) as usize] = Some((*debug).into());
            if demangle {
                literal.push(index);
            }
        }
    }
}

/// Name the functions of each object in turn. The first alias supplies the
/// fallback name; explicit debug names override it. Returns the indices of
/// debug names that must not be demangled.
pub fn collect_serial<'a>(
    names: &mut [Option<Cow<'a, str>>],
    objects: &[Object<'a>],
    ids: &RaggedTable<Option<u32>>,
    functions: &[Ref],
    demangle: bool,
) -> Vec<u32> {
    if functions.is_empty() {
        return Vec::new();
    }
    let mut literal = Vec::new();
    for group in functions.chunk_by(|a, b| a.0 == b.0) {
        let oi = group[0].0;
        collect_object(
            names,
            0,
            NameSource::new(&objects[oi]),
            &ids[oi],
            group,
            demangle,
            &mut literal,
        );
    }
    literal
}

/// Parallel form of [`collect_serial`] for `names[imported..]`.
pub fn collect<'a>(
    names: &mut [Option<Cow<'a, str>>],
    imported: usize,
    objects: &[Object<'a>],
    ids: &RaggedTable<Option<u32>>,
    functions: &[Ref],
    demangle: bool,
    pool: &rayon::ThreadPool,
) -> Vec<u32> {
    use rayon::prelude::*;
    // Sorted live positions give each object a disjoint, contiguous output
    // range even when dead chunks leave gaps in its original function indices.
    let mut remaining = &mut names[imported..imported + functions.len()];
    let mut jobs = Vec::new();
    let mut base = imported as u32;
    for group in functions.chunk_by(|a, b| a.0 == b.0) {
        let (output, rest) = remaining.split_at_mut(group.len());
        remaining = rest;
        jobs.push((output, base, group));
        base += group.len() as u32;
    }
    pool.install(|| {
        jobs.into_par_iter()
            .flat_map_iter(|(output, base, group)| {
                let oi = group[0].0;
                let mut literal = Vec::new();
                collect_object(
                    output,
                    base,
                    NameSource::new(&objects[oi]),
                    &ids[oi],
                    group,
                    demangle,
                    &mut literal,
                );
                literal
            })
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_serial_collection_leaves_existing_names_intact() {
        let mut names = vec![Some(Cow::Borrowed("synthetic"))];
        let ids = RaggedTable::filled(std::iter::empty::<usize>(), None);
        assert!(collect_serial(&mut names, &[], &ids, &[], true).is_empty());
        assert_eq!(names[0].as_deref(), Some("synthetic"));
    }

    #[test]
    #[should_panic(expected = "missing function index")]
    fn absent_debug_names_still_validate_live_function_ids() {
        let objects = [Object::default()];
        let ids = RaggedTable::filled([1], None);
        collect_serial(&mut [None], &objects, &ids, &[(0, 0)], true);
    }

    #[test]
    fn object_ranges_preserve_aliases_dead_chunks_and_literal_overrides() {
        let symbol = |kind, index, name| Symbol {
            kind,
            index,
            name,
            flags: 0,
            offset: 0,
            size: 0,
            alignment: 0,
        };
        let symbols = [
            symbol(0, 0, "import"),
            symbol(0, 1, "first"),
            symbol(0, 1, "alias"),
            symbol(0, 2, "dead"),
            symbol(1, 3, "data"),
            symbol(0, 3, "fallback"),
            symbol(0, 99, "absent"),
        ];
        let ids = [Some(4), None, Some(5)];
        let mut debug = DebugNames::default();
        debug.insert((1, 3), "literal");
        for demangle in [false, true] {
            let mut names = vec![None; 2];
            let mut literal = Vec::new();
            collect_object(
                &mut names,
                4,
                NameSource {
                    symbols: &symbols,
                    imports: 1,
                    debug: &debug,
                },
                &ids,
                &[(7, 0), (7, 2)],
                demangle,
                &mut literal,
            );
            assert_eq!(names, vec![Some("first".into()), Some("literal".into())]);
            assert_eq!(literal, if demangle { vec![5] } else { vec![] });
        }
    }
    #[test]
    fn parallel_ranges_leave_imports_and_synthetic_names_intact() {
        use bald_wasm_binary::binary::{name, section};
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        let mut linking = vec![];
        name(&mut linking, "linking");
        linking.push(2);
        section(&mut bytes, 0, &linking);
        let mut objects: Vec<_> = (0..4)
            .map(|i| crate::parse::parse(format!("{i}.o"), &bytes).unwrap())
            .collect();
        let mut ids = RaggedTable::filled([3, 0, 2, 0], None);
        ids[0][0] = Some(1);
        ids[0][2] = Some(2);
        ids[2][1] = Some(3);
        let functions = [(0, 0), (0, 2), (2, 1)];
        for (oi, ci, text) in [(0, 0, "a"), (0, 2, "b"), (2, 1, "c")] {
            objects[oi].symbols.push(Symbol {
                kind: 0,
                flags: 0,
                index: ci,
                offset: 0,
                size: 0,
                alignment: 0,
                name: text,
            });
        }
        objects[2].debug_names.insert((1, 1), "debug");
        for threads in [1, 2, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let mut names = vec![
                Some("import".into()),
                None,
                None,
                None,
                Some("synthetic".into()),
            ];
            let literal = collect(&mut names, 1, &objects, &ids, &functions, true, &pool);
            assert_eq!(
                names,
                ["import", "a", "b", "debug", "synthetic"].map(|s| Some(s.into()))
            );
            assert_eq!(literal, [3]);
            names[1..4].fill(None);
            let serial = collect_serial(&mut names, &objects, &ids, &functions, true);
            assert_eq!(serial, literal);
            assert_eq!(
                names,
                ["import", "a", "b", "debug", "synthetic"].map(|s| Some(s.into()))
            );
        }
    }
}
