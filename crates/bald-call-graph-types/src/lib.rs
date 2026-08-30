//! Shared call-graph records that do not depend on argument parsing or layout.

/// One named edge read from `--call-graph-ordering-file`.
#[repr(C)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamedCallGraphEdge {
    pub caller: String,
    pub callee: String,
    pub weight: u64,
}

impl NamedCallGraphEdge {
    pub fn new(caller: String, callee: String, weight: u64) -> Self {
        Self {
            caller,
            callee,
            weight,
        }
    }
}

const _: [(); std::mem::size_of::<(String, String, u64)>()] =
    [(); std::mem::size_of::<NamedCallGraphEdge>()];
