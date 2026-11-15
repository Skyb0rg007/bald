//! The complete member list of `bald_script_env::Env`.
//!
//! `Env` has no defaulted members, so an adapter that implements it must
//! decide each one; [`BaseEnv`](bald_script_env::BaseEnv) carries the
//! defaults for environments that answer queries themselves. Dependency
//! traces also decide every member through these enums: matches over them
//! have no wildcard, a conformance test keeps them equal to the trait, and
//! [`observe`] is the one reader that replays a recorded query.
use bald_script_env::{Env, SectionRef};
use serde_json::Value;

#[cfg(feature = "probe")]
pub mod probe;

/// What a query takes besides the environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arg {
    None,
    Name,
    Section,
    NameSection,
}

/// Read-only members. Ids are persisted in reuse records and never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Query {
    Dot = 0,
    Symbol = 1,
    SymbolSection = 2,
    SaneExpr = 3,
    Defined = 4,
    Section = 5,
    SectionIdentity = 6,
    SectionRef = 7,
    SectionExists = 8,
    SectionLma = 9,
    Region = 10,
    DataSegmentPageSize = 11,
    RelroAdjustment = 12,
    Defers = 13,
    HeadersSize = 14,
    MaxPageSize = 15,
    CommonPageSize = 16,
    SegmentStart = 17,
    SectionAlign = 18,
    RelroEnabled = 19,
    Lld = 20,
    DotSection = 21,
    RegionOrigin = 22,
    RegionLength = 23,
    SymbolFromDot = 24,
    SymbolProvenance = 25,
    DotProvenance = 26,
    SectionHasAt = 27,
    SectionVmaProcessed = 28,
    AssignmentName = 29,
    SectionRefProcessed = 30,
    SectionLmaEffectful = 31,
}

impl Query {
    pub const ALL: [Self; 32] = [
        Self::Dot,
        Self::Symbol,
        Self::SymbolSection,
        Self::SaneExpr,
        Self::Defined,
        Self::Section,
        Self::SectionIdentity,
        Self::SectionRef,
        Self::SectionExists,
        Self::SectionLma,
        Self::Region,
        Self::DataSegmentPageSize,
        Self::RelroAdjustment,
        Self::Defers,
        Self::HeadersSize,
        Self::MaxPageSize,
        Self::CommonPageSize,
        Self::SegmentStart,
        Self::SectionAlign,
        Self::RelroEnabled,
        Self::Lld,
        Self::DotSection,
        Self::RegionOrigin,
        Self::RegionLength,
        Self::SymbolFromDot,
        Self::SymbolProvenance,
        Self::DotProvenance,
        Self::SectionHasAt,
        Self::SectionVmaProcessed,
        Self::AssignmentName,
        Self::SectionRefProcessed,
        Self::SectionLmaEffectful,
    ];

    pub const fn id(self) -> u8 {
        self as u8
    }

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|query| query.id() == id)
    }

    /// The trait member this query calls.
    pub const fn member(self) -> &'static str {
        match self {
            Self::Dot => "dot",
            Self::Symbol => "symbol",
            Self::SymbolSection => "symbol_section",
            Self::SaneExpr => "sane_expr",
            Self::Defined => "defined",
            Self::Section => "section",
            Self::SectionIdentity => "section_identity",
            Self::SectionRef => "section_ref",
            Self::SectionRefProcessed => "section_ref_processed",
            Self::SectionLmaEffectful => "section_lma_effectful",
            Self::SectionExists => "section_exists",
            Self::SectionLma => "section_lma",
            Self::SectionHasAt => "section_has_at",
            Self::SectionVmaProcessed => "section_vma_processed",
            Self::AssignmentName => "assignment_name",
            Self::Region => "region",
            Self::DataSegmentPageSize => "data_segment_page_size",
            Self::RelroAdjustment => "relro_adjustment",
            Self::Defers => "defers",
            Self::HeadersSize => "headers_size",
            Self::MaxPageSize => "max_page_size",
            Self::CommonPageSize => "common_page_size",
            Self::SegmentStart => "segment_start",
            Self::SectionAlign => "section_align",
            Self::RelroEnabled => "relro_enabled",
            Self::Lld => "lld",
            Self::DotSection => "dot_section",
            Self::RegionOrigin => "region_origin",
            Self::RegionLength => "region_length",
            Self::SymbolFromDot => "symbol_from_dot",
            Self::SymbolProvenance => "symbol_provenance",
            Self::DotProvenance => "dot_provenance",
        }
    }

    pub const fn arg(self) -> Arg {
        match self {
            Self::Dot
            | Self::AssignmentName
            | Self::SaneExpr
            | Self::DataSegmentPageSize
            | Self::RelroAdjustment
            | Self::HeadersSize
            | Self::MaxPageSize
            | Self::CommonPageSize
            | Self::RelroEnabled
            | Self::Lld
            | Self::DotSection
            | Self::DotProvenance => Arg::None,
            Self::SectionRef | Self::SectionRefProcessed => Arg::Section,
            Self::SectionLma => Arg::NameSection,
            Self::Symbol
            | Self::SymbolSection
            | Self::Defined
            | Self::Section
            | Self::SectionIdentity
            | Self::SectionExists
            | Self::SectionLmaEffectful
            | Self::SectionHasAt
            | Self::SectionVmaProcessed
            | Self::Region
            | Self::Defers
            | Self::SegmentStart
            | Self::SectionAlign
            | Self::RegionOrigin
            | Self::RegionLength
            | Self::SymbolFromDot
            | Self::SymbolProvenance => Arg::Name,
        }
    }
}

/// Members with effects or transaction scope rather than a read value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Hook {
    EffectCheckpoint,
    NoteRelroEnd,
    NoteDataSegment,
    NoteAssert,
    NoteHeadersRead,
}

impl Hook {
    pub const ALL: [Self; 5] =
        [Self::EffectCheckpoint, Self::NoteRelroEnd, Self::NoteDataSegment, Self::NoteAssert, Self::NoteHeadersRead];

    pub const fn member(self) -> &'static str {
        match self {
            Self::EffectCheckpoint => "effect_checkpoint",
            Self::NoteRelroEnd => "note_relro_end",
            Self::NoteDataSegment => "note_data_segment",
            Self::NoteAssert => "note_assert",
            Self::NoteHeadersRead => "note_headers_read",
        }
    }
}

/// Call `query` on `env` and encode its answer; `None` when an argument the
/// query needs is missing or the answer cannot be encoded.
pub fn observe(env: &dyn Env, query: Query, name: Option<&[u8]>, section: Option<&SectionRef>) -> Option<Value> {
    let value = match query {
        Query::Dot => serde_json::to_value(env.dot()),
        Query::Symbol => serde_json::to_value(env.symbol(name?)),
        Query::SymbolSection => serde_json::to_value(env.symbol_section(name?)),
        Query::SaneExpr => serde_json::to_value(env.sane_expr()),
        Query::Defined => serde_json::to_value(env.defined(name?)),
        Query::Section => serde_json::to_value(env.section(name?)),
        Query::SectionIdentity => serde_json::to_value(env.section_identity(name?)),
        Query::SectionRef => serde_json::to_value(env.section_ref(section?)),
        Query::SectionRefProcessed => serde_json::to_value(env.section_ref_processed(section?)),
        Query::SectionLmaEffectful => serde_json::to_value(env.section_lma_effectful(name?)),
        Query::SectionExists => serde_json::to_value(env.section_exists(name?)),
        Query::SectionLma => serde_json::to_value(env.section_lma(name?, section)),
        Query::SectionHasAt => serde_json::to_value(env.section_has_at(name?)),
        Query::SectionVmaProcessed => serde_json::to_value(env.section_vma_processed(name?)),
        Query::Region => serde_json::to_value(env.region(name?)),
        Query::DataSegmentPageSize => serde_json::to_value(env.data_segment_page_size()),
        Query::RelroAdjustment => serde_json::to_value(env.relro_adjustment()),
        Query::Defers => serde_json::to_value(env.defers(name?)),
        Query::HeadersSize => serde_json::to_value(env.headers_size()),
        Query::MaxPageSize => serde_json::to_value(env.max_page_size()),
        Query::CommonPageSize => serde_json::to_value(env.common_page_size()),
        Query::SegmentStart => serde_json::to_value(env.segment_start(std::str::from_utf8(name?).ok()?)),
        Query::SectionAlign => serde_json::to_value(env.section_align(name?)),
        Query::RelroEnabled => serde_json::to_value(env.relro_enabled()),
        Query::Lld => serde_json::to_value(env.lld()),
        Query::DotSection => serde_json::to_value(env.dot_section()),
        Query::RegionOrigin => serde_json::to_value(env.region_origin(name?)),
        Query::RegionLength => serde_json::to_value(env.region_length(name?)),
        Query::SymbolFromDot => serde_json::to_value(env.symbol_from_dot(name?)),
        Query::SymbolProvenance => serde_json::to_value(env.symbol_provenance(name?)),
        Query::DotProvenance => serde_json::to_value(env.dot_provenance()),
        Query::AssignmentName => serde_json::to_value(env.assignment_name()),
    };
    value.ok()
}
