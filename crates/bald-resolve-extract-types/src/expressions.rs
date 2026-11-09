//! Frontend-aware linker expression reads, before archive selection.
use bald_script_name::Name;

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Read {
    pub name: Name,
    pub guard: Option<Box<bald_script_expr::Expr>>,
    /// Expanded input boundary. LLD ignores the position; GNU never scans a
    /// passed archive solely for a linker-expression reference.
    pub position: usize,
    /// The first input of an enclosing GNU group, or the ordinary boundary.
    pub scan_position: usize,
}
#[derive(Clone, Hash)]
pub struct Provide {
    pub position: usize,
    pub name: Name,
    pub reads: Vec<Read>,
    /// Ordinary GNU assignments also establish values used by later defaults.
    pub unconditional: bool,
}
#[derive(Clone, Default, Hash)]
pub struct Plan {
    pub lld: bool,
    /// Positional diagnostics need actual archive-opening frontiers.
    pub observe_loads: bool,
    pub late_names: Vec<Name>,
    pub reads: Vec<Read>,
    pub externs: Vec<Read>,
    pub openings: Vec<bald_input_script::opening::Position>,
    pub provides: Vec<Provide>,
}

/// Leave the common unwrapped expression path borrowed.
pub fn split_reads(plan: Option<&Plan>) -> (std::borrow::Cow<'_, [Read]>, Vec<Name>) {
    let Some(plan) = plan else {
        return (std::borrow::Cow::Borrowed(&[]), Vec::new());
    };
    if plan.late_names.is_empty() {
        return (std::borrow::Cow::Borrowed(&plan.reads), Vec::new());
    }
    let late: rustc_hash::FxHashSet<_> = plan.late_names.iter().collect();
    let (ordinary, deferred): (Vec<_>, Vec<_>) = plan.reads.iter().cloned().partition(|r| !late.contains(&r.name));
    (std::borrow::Cow::Owned(ordinary), deferred.into_iter().map(|r| r.name).collect())
}
