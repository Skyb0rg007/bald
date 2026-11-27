#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    State,
    Proof,
    Capability,
    Capacity,
    Performance,
}
impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::State => "state",
            Self::Proof => "proof",
            Self::Capability => "capability",
            Self::Capacity => "capacity",
            Self::Performance => "performance policy",
        })
    }
}
/// What a decline is about, when a caller decides what to try next from it
/// rather than only reporting it. Most declines need no more than their
/// [`Kind`] and are [`Cause::Other`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum Cause {
    #[default]
    Other,
    /// Archive selection inputs changed since the recorded link.
    ArchiveSelectionChanged,
    /// A rebuilt archive may now select different members.
    ArchiveMayReselect,
    /// A new import changes the build ID a full link hashes.
    NewImportChangesBuildId,
    /// The cache's input manifest cannot be proved for this link.
    InputManifest,
    /// The tail reserve of the named output section is full; the next full
    /// link should reserve more.
    ReserveFull(Vec<u8>),
}
impl Cause {
    /// Whether a patch could succeed after the frontend selects archive
    /// members again.
    pub fn selection_may_change(&self) -> bool {
        matches!(self, Self::ArchiveSelectionChanged | Self::ArchiveMayReselect | Self::NewImportChangesBuildId)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Decline {
    pub kind: Kind,
    pub cause: Cause,
    pub detail: String,
}
impl Decline {
    pub fn new(kind: Kind, detail: impl Into<String>) -> Self {
        Self { kind, cause: Cause::Other, detail: detail.into() }
    }
    pub fn proof(detail: impl Into<String>) -> Self {
        Self::new(Kind::Proof, detail)
    }
    /// A proof decline whose cause a caller acts on.
    pub fn because(cause: Cause, detail: impl Into<String>) -> Self {
        Self { kind: Kind::Proof, cause, detail: detail.into() }
    }
}
impl Decline {
    /// A capacity decline: the reserve of output section `section` is full.
    pub fn reserve_full(section: &[u8], detail: impl Into<String>) -> Self {
        Self { kind: Kind::Capacity, cause: Cause::ReserveFull(section.to_vec()), detail: detail.into() }
    }
}
impl From<String> for Decline {
    fn from(detail: String) -> Self {
        Self::proof(detail)
    }
}
impl From<&str> for Decline {
    fn from(detail: &str) -> Self {
        Self::proof(detail)
    }
}
impl std::fmt::Display for Decline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}
impl std::error::Error for Decline {}
