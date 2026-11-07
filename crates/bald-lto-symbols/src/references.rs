//! Original claimed IR mentions retained only for positional GNU PROVIDEs.
use bald_lto_abi::{LDPK_UNDEF, LDPK_WEAKUNDEF};
use bald_lto_resolution::ClaimedFile;
use bald_resolve_extract_types::expressions::Plan;
use rustc_hash::FxHashSet;

pub fn script_symbols(
    claimed: &[ClaimedFile<'_>],
    plan: Option<&Plan>,
    positions: Option<&[usize]>,
) -> Vec<(Vec<u8>, usize, bool)> {
    let Some(plan) = plan.filter(|plan| !plan.lld && !plan.provides.is_empty()) else {
        return Vec::new();
    };
    let names: FxHashSet<_> = plan.provides.iter().filter(|p| !p.unconditional).map(|p| p.name.as_bytes()).collect();
    if names.is_empty() {
        return Vec::new();
    }
    claimed
        .iter()
        .flat_map(|file| {
            file.symbols.iter().filter(|symbol| names.contains(symbol.name.as_slice())).map(|symbol| {
                (
                    symbol.name.clone(),
                    positions
                        .and_then(|positions| positions.get(file.position.index))
                        .copied()
                        .unwrap_or(file.position.index),
                    matches!(symbol.kind, LDPK_UNDEF | LDPK_WEAKUNDEF),
                )
            })
        })
        .collect()
}

/// The shared library's symbol references, excluding dependency records.
pub fn dso_references<'a>(dso: &bald_dynamic::SharedObject<'a>) -> impl Iterator<Item = &'a [u8]> {
    (dso.refs.iter())
        .filter(|reference| reference.kind != bald_dynamic::DsoRefKind::Needed)
        .map(|reference| reference.name)
}

/// Invert the existing compaction table only when a script will consume it.
pub fn script_positions(plan: Option<&Plan>, positions: &[Option<usize>]) -> Option<Vec<usize>> {
    plan.filter(|plan| !plan.lld && plan.provides.iter().any(|p| !p.unconditional))
        .map(|_| positions.iter().enumerate().filter_map(|(original, compacted)| compacted.map(|_| original)).collect())
}
