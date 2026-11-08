//! Original claimed IR mentions retained only for positional GNU PROVIDEs.
use bald_lto_abi::{LDPK_UNDEF, LDPK_WEAKUNDEF};
use bald_lto_resolution::ClaimedFile;
use bald_resolve_extract_types::expressions::Plan;
use rustc_hash::FxHashSet;

pub fn script_symbols(
    claimed: &[ClaimedFile<'_>],
    plan: Option<&Plan>,
    (positions, redefined): (Option<&[usize]>, &FxHashSet<&[u8]>),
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
            file.symbols
                .iter()
                .filter(|symbol| {
                    names.contains(symbol.name.as_slice())
                        && (matches!(symbol.kind, LDPK_UNDEF | LDPK_WEAKUNDEF)
                            || !redefined.contains(symbol.name.as_slice()))
                })
                .map(|symbol| {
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

/// Seed ordinary script references and preserve accepted opening-time GNU
/// defaults across a plugin's later claimed definition of the same name.
pub fn seed_script<'a>(
    native: &mut bald_lto_resolution::NativeSymbols<'a>,
    (script, lld): (Option<&'a bald_script_sections::Sections>, bool),
    (constants, aliases): (&'a [(String, u64)], &'a [(String, String)]),
    (plan, provided): (Option<&'a Plan>, Option<&[(Vec<u8>, usize)]>),
) {
    if let Some(script) = script {
        for name in script.symbol_refs() {
            native.references.insert(name);
        }
    }
    if let Some(plan) = plan {
        for read in &plan.externs {
            native.references.insert(read.name.as_bytes());
        }
    }
    for (name, _) in constants {
        native.redefined.insert(name.as_bytes());
    }
    for (name, _) in aliases {
        native.redefined.insert(name.as_bytes());
    }
    if let Some(script) = script {
        for assignment in script.effective_assignments() {
            if !assignment.provide && (lld || !assignment.expr.reads_value(assignment.name.as_bytes())) {
                native.redefined.insert(assignment.name.as_bytes());
            }
        }
    }
    if let (Some(plan), Some(provided)) = (plan, provided) {
        for value in &plan.provides {
            if provided.iter().any(|(name, at)| name.as_slice() == value.name.as_bytes() && *at == value.position) {
                native.redefined.insert(value.name.as_bytes());
            }
        }
    }
}

/// Reuse settled native definitions for the operands of accepted original
/// openings, rather than reopening a passed archive during the plugin rescan.
pub fn provided_reads<'a>(plan: Option<&'a Plan>, provided: Option<&[(Vec<u8>, usize)]>) -> Vec<&'a [u8]> {
    let mut reads = Vec::new();
    if let (Some(plan), Some(provided)) = (plan, provided) {
        for value in &plan.provides {
            if provided.iter().any(|(name, at)| name.as_slice() == value.name.as_bytes() && *at == value.position) {
                for read in &value.reads {
                    reads.push(read.name.as_bytes());
                }
            }
        }
    }
    reads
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
