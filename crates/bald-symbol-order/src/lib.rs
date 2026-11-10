//! LLD's diagnostics for symbol-ordering names with no surviving input section.
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_placement::Placement;
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::{FxHashMap, FxHashSet};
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
        for (name, &found) in symbol_order.iter().zip(&found).filter(|(_, found)| !**found) {
            bald_symbol_order_warnings::warn(diagnostics, (files, dsos, placements), resolution, (name, found, lld));
        }
    }
    wanted
}
