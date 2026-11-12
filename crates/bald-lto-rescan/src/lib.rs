//! Weak references from already extracted native members on GNU's plugin rescan.
pub mod common;
pub mod generated;
pub mod groups;
pub mod reload;
use bald_input_types::{LazySym, RawInput};
use rustc_hash::{FxHashMap, FxHashSet};

/// A weak undefined that acquired a later shared definition is a defined name
/// during the rescan. An earlier archive may supply that definition, just as
/// for a strong reference. Plain command-line weak references remain optional.
pub fn weak_member_references<'link>(
    inputs: &[RawInput<'link>],
    native_weak: Option<&FxHashMap<&'link [u8], (&str, u32)>>,
) -> Vec<&'link [u8]> {
    let Some(native_weak) = native_weak else { return Vec::new() };
    // Reuse the mandatory pre-codegen native scan. Ordinary LTO links with
    // no extracted weak referrer need no additional input or symbol walk.
    let positions: FxHashMap<_, _> = inputs
        .iter()
        .enumerate()
        .filter_map(|(index, input)| {
            if let RawInput::Object(object) = input { Some(((object.name, object.origin.rank()), index)) } else { None }
        })
        .collect();
    let mut weak = FxHashMap::default();
    for (index, input) in inputs.iter().enumerate() {
        if let RawInput::Dso(dso) = input {
            for (&name, &(file, rank)) in native_weak {
                if let Some(&at) = positions.get(&(file, rank))
                    && at < index
                    && dso.definition(name).is_some()
                {
                    weak.insert(name, (rank, at));
                }
            }
        }
    }
    if weak.is_empty() {
        return Vec::new();
    }
    let mut wanted = FxHashSet::default();
    for (index, input) in inputs.iter().enumerate() {
        if let RawInput::Member(member) = input
            && member.read_until.load(std::sync::atomic::Ordering::Relaxed) == u32::MAX
        {
            for symbol in member.syms {
                if let LazySym::StrongDef(name) | LazySym::Def(name) | LazySym::Common(name) = symbol
                    && weak.get(name).is_some_and(|&(rank, at)| member.rank <= rank && index < at)
                {
                    wanted.insert(*name);
                }
            }
        }
    }
    wanted.into_iter().collect()
}

/// Keep command-root and native-reference flags separate from IR retention.
pub fn omit_root_ir_references<'link>(
    keys: &bald_input_name::NameHashKeys,
    raw: &[RawInput<'link>],
    roots: bald_resolve_extract_types::Roots<'_>,
    libraries: &[usize],
    live: &[bool],
    scan: &mut Option<bald_resolve_extract_demand::DemandScan>,
) {
    if !roots.forced.is_empty()
        || !roots.definitions.is_empty()
        || roots.expressions.is_some_and(|plan| !plan.externs.is_empty())
    {
        let mut names: FxHashSet<_> = roots
            .forced
            .iter()
            .map(|name| name.as_bytes())
            .chain(roots.expressions.into_iter().flat_map(|plan| &plan.externs).map(|read| read.name.as_bytes()))
            .collect();
        if !roots.definitions.is_empty() {
            let first = raw
                .iter()
                .zip(live)
                .position(|(unit, selected)| *selected && matches!(unit, RawInput::Lto(_)))
                .unwrap_or(raw.len());
            let mut defined: FxHashSet<_> = roots
                .definitions
                .iter()
                .filter(|(_, at, provide)| !provide && *at <= first)
                .map(|(name, _, _)| name.as_slice())
                .collect();
            for (unit, &selected) in raw.iter().zip(live) {
                if let RawInput::Lto(unit) = unit
                    && selected
                {
                    for symbol in unit.syms.into_iter().flatten() {
                        if let LazySym::Common(name) = symbol {
                            defined.remove(name);
                        }
                    }
                }
            }
            names.extend(defined);
        }
        for (index, unit) in raw.iter().enumerate() {
            if !live[index] {
                continue;
            }
            match unit {
                RawInput::Object(object) => {
                    for symbol in &object.symbols[object.first_global..] {
                        if !symbol.is_undef() {
                            names.remove(object.sym_name(symbol));
                        }
                    }
                }
                RawInput::Member(member) => {
                    for symbol in member.syms {
                        if let LazySym::StrongDef(name) | LazySym::Def(name) | LazySym::Common(name) = symbol {
                            names.remove(name);
                        }
                    }
                }
                RawInput::Lto(_) | RawInput::Dso(_) => {}
            }
        }
        if !names.is_empty() {
            bald_resolve_extract_demand::first_read_libraries(keys, raw, libraries, live, scan);
            if let Some(scan) = scan {
                for name in names {
                    scan.omit_ir_reference(keys, name);
                }
            }
        }
    }
}
