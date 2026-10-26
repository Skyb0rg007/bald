/// Previous-pass placement of a script's RELRO prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RelroAdjustment {
    /// LLD's measured prefix length and alignment.
    Span(u64, u64),
    /// GNU's unadjusted base and the chosen replay start.
    Start(u64, u64),
}
