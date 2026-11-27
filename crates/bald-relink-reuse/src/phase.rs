//! The phases whose plan reuse a session counts and reports. Phases order
//! by name, as reports list them: the variants are declared in that order,
//! so comparing them compares integers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
impl std::fmt::Display for PlanPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
