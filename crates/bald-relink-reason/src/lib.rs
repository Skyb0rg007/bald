//! Typed reasons a linking strategy declines before the next strategy runs.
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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Decline {
    pub kind: Kind,
    pub detail: String,
}
impl Decline {
    pub fn new(kind: Kind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
    pub fn proof(detail: impl Into<String>) -> Self {
        Self::new(Kind::Proof, detail)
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
