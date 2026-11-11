//! A native value read can observe the offset of a merged input's neighbor.
use bald_script_sections::Sections;
use rustc_hash::FxHashSet;

pub(super) fn observed(script: Option<&Sections>) -> bool {
    let Some(script) = script.filter(|script| !script.lld && (script.default_precedes || script.insert().is_some()))
    else {
        return false;
    };
    let reads = script.value_refs();
    if reads.is_empty() {
        return false;
    }
    let assigned: FxHashSet<_> = script.symbol_assignments().map(|a| a.name.as_bytes()).collect();
    reads.into_iter().any(|name| !assigned.contains(name))
}
