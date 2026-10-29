//! Frontend-aware linker expression reads, before archive selection.
use bald_script_name::Name;

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Read {
    pub name: Name,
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
}
#[derive(Clone, Default, Hash)]
pub struct Plan {
    pub lld: bool,
    pub reads: Vec<Read>,
    pub externs: Vec<Read>,
    pub openings: Vec<bald_input_script::opening::Position>,
    pub provides: Vec<Provide>,
}
