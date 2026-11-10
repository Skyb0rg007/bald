//! LLD's diagnostics for symbol-ordering names with no surviving input section.
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_placement::Placement;
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::{FxHashMap, FxHashSet};
fn warn(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef],
    resolution: &Resolution,
    (lld, dsos): (bool, &[bald_dynamic::SharedObject]),
    name: &[u8],
) {
    let text = String::from_utf8_lossy(name);
    if !lld {
        diagnostics.warn(format_args!("symbol ordering file: no section defines `{text}`"));
        return;
    }
    match resolution.lookup(name).map(|global| global.def) {
        Some(Definition::Section(origin)) => {
            let file = files[origin.file.index()];
            if file.sym_real_section(origin.sym.index()).is_some() {
                diagnostics.warn(format_args!("{}: unable to order discarded symbol: {text}", file.name));
            } else {
                diagnostics.warn(format_args!("unable to order absolute symbol: {text}"));
            }
        }
        Some(Definition::Absolute { .. } | Definition::LinkerDefined) => {
            diagnostics.warn(format_args!("unable to order absolute symbol: {text}"))
        }
        Some(Definition::Dynamic { source, .. }) if source.dso().is_some() => {
            let provider = source.dso().and_then(|id| dsos.get(id.index()));
            diagnostics.warn(format_args!(
                "{}: unable to order shared symbol: {text}",
                provider.map_or("<shared>", |dso| dso.name.as_str())
            ));
        }
        Some(
            Definition::Dynamic { .. }
            | Definition::Common { .. }
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::DiscardedCommon { .. },
        ) => diagnostics.warn(format_args!("unable to order undefined symbol: {text}")),
        None => diagnostics.warn(format_args!("symbol ordering file: no such symbol: {text}")),
    }
}

pub fn collect(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef],
    resolution: &Resolution,
    (lld, dsos, placements): (bool, &[bald_dynamic::SharedObject], &[&mut [Placement]]),
    symbol_order: &[Vec<u8>],
    folded: &FxHashMap<InputSectionId, InputSectionId>,
    warn_missing: bool,
) -> Vec<InputSectionId> {
    let mut rank: FxHashMap<&[u8], usize> = FxHashMap::default();
    for (at, name) in symbol_order.iter().enumerate().rev() {
        if rank.insert(name, at).is_some() && lld {
            diagnostics.warn(format_args!("duplicate ordered symbol: {}", String::from_utf8_lossy(name)));
        }
    }
    let mut ranked: Vec<(usize, InputSectionId)> = Vec::with_capacity(symbol_order.len());
    let mut found = vec![false; symbol_order.len()];
    for (at, name) in symbol_order.iter().enumerate() {
        if lld && resolution.lookup(name).is_some_and(|g| matches!(g.def, Definition::Common { .. })) {
            found[at] = true;
        }
        if let Some(g) = resolution.lookup(name)
            && let Definition::Section(r) = g.def
            && let Some(shndx) = files[r.file.index()].sym_real_section(r.sym.index())
        {
            let input = InputSectionId::new(r.file, shndx);
            let input = folded.get(&input).copied().unwrap_or(input);
            if !lld
                || placements[input.file().index()][input.section().index()].out_sec != bald_layout_placement::DROPPED
            {
                ranked.push((at, input));
                found[at] = true;
            }
        }
    }
    for (fi, obj) in files.iter().enumerate() {
        for (si, sym) in obj.symbols[..obj.first_global].iter().enumerate().skip(1) {
            if sym.st_name != 0
                && let Some(&at) = rank.get(obj.sym_name(sym))
                && let Some(shndx) = obj.sym_real_section(si)
            {
                let input = InputSectionId::from_usize_unchecked(fi, shndx.index());
                let input = folded.get(&input).copied().unwrap_or(input);
                if !lld
                    || placements[input.file().index()][input.section().index()].out_sec
                        != bald_layout_placement::DROPPED
                {
                    ranked.push((at, input));
                    found[at] = true;
                }
            }
        }
    }
    ranked.sort_by_key(|&(at, _)| at);
    let mut seen = FxHashSet::default();
    let wanted = (ranked.into_iter()).filter_map(|(_, section)| seen.insert(section).then_some(section)).collect();
    if warn_missing {
        for (name, _) in symbol_order.iter().zip(&found).filter(|(_, found)| !**found) {
            warn(diagnostics, files, resolution, (lld, dsos), name);
        }
    }
    wanted
}
