//! The phases whose plan reuse a session counts and reports. Phases order
//! by name, as reports list them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlanPhase {
    AddressRegions,
    AddressRuns,
    ArchiveClosure,
    ArchiveOrder,
    Compression,
    DebugCuRanges,
    DebugCuSymbols,
    DebugIndex,
    Definitions,
    ExportMetadata,
    Gc,
    Icf,
    IcfCandidates,
    Layout,
    MachoIcfComponents,
    PeGcNodes,
    PeIcfComponents,
    ScriptExpressions,
}
impl PlanPhase {
    pub const fn name(self) -> &'static str {
        match self {
            Self::AddressRegions => "address-regions",
            Self::AddressRuns => "address-runs",
            Self::ArchiveClosure => "archive-closure",
            Self::ArchiveOrder => "archive-order",
            Self::Compression => "compression",
            Self::DebugCuRanges => "debug-cu-ranges",
            Self::DebugCuSymbols => "debug-cu-symbols",
            Self::DebugIndex => "debug-index",
            Self::Definitions => "definitions",
            Self::ExportMetadata => "export-metadata",
            Self::Gc => "gc",
            Self::Icf => "icf",
            Self::IcfCandidates => "icf-candidates",
            Self::Layout => "layout",
            Self::MachoIcfComponents => "macho-icf-components",
            Self::PeGcNodes => "pe-gc-nodes",
            Self::PeIcfComponents => "pe-icf-components",
            Self::ScriptExpressions => "script-expressions",
        }
    }
}
impl PartialOrd for PlanPhase {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for PlanPhase {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.name().cmp(other.name())
    }
}
impl std::fmt::Display for PlanPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
