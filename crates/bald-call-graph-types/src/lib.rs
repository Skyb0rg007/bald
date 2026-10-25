//! Shared call-graph records that do not depend on argument parsing or layout.

/// An exact symbol identity; no Unicode validation, whitespace or glob normalization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SymbolName(Vec<u8>);

impl SymbolName {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl From<Vec<u8>> for SymbolName {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}
impl From<String> for SymbolName {
    fn from(name: String) -> Self {
        Self(name.into_bytes())
    }
}
impl From<&str> for SymbolName {
    fn from(name: &str) -> Self {
        Self(name.as_bytes().to_vec())
    }
}

/// One named edge read from `--call-graph-ordering-file`.
#[repr(C)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamedCallGraphEdge {
    pub caller: SymbolName,
    pub callee: SymbolName,
    pub weight: u64,
}

impl NamedCallGraphEdge {
    pub fn new(caller: impl Into<SymbolName>, callee: impl Into<SymbolName>, weight: u64) -> Self {
        Self {
            caller: caller.into(),
            callee: callee.into(),
            weight,
        }
    }
}

const _: [(); std::mem::size_of::<(String, String, u64)>()] =
    [(); std::mem::size_of::<NamedCallGraphEdge>()];

/// `--call-graph-profile-sort=`: how to order sections by the call graph.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CallGraphProfileSort {
    /// Leave the profile unused.
    None,
    /// lld's default, Call-Chain Clustering (C³), which it names `hfsort`.
    #[default]
    Hfsort,
    /// lld's Cache-Directed Sort.
    Cdsort,
}

impl CallGraphProfileSort {
    pub fn enabled(self) -> bool {
        self != Self::None
    }
}
