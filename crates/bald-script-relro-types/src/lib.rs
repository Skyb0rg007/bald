/// Previous-pass placement of a script's RELRO prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RelroAdjustment {
    /// GNU's unadjusted base and the chosen replay start.
    Start(u64, u64),
    /// No section occupies the prefix: use GNU's non-RELRO evaluation.
    Empty,
}

/// `-z norelro` and `-z now`, as a linker script's layout reads them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZRelro {
    /// `-z norelro`: GNU ld's DATA_SEGMENT commands make no RELRO region,
    /// and lld ranks no orphan as RELRO.
    pub norelro: bool,
    /// `-z now`: lld ranks an orphan `.got.plt` as RELRO.
    pub now: bool,
}

impl ZRelro {
    /// The flags for `-z relro` (`relro`) or `-z norelro`, and `-z now`.
    pub fn new(relro: bool, now: bool) -> Self {
        Self {
            norelro: !relro,
            now,
        }
    }
}
