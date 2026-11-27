//! The relink path a link took, as tests read it from `--stats`.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// The output already stood for the inputs.
    Null,
    /// The output was patched in place.
    Patch,
    /// Changed objects were laid out again within the output.
    Replace,
    /// The link ran in full.
    Full,
}

impl Verdict {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Patch => "patch",
            Self::Replace => "replace",
            Self::Full => "full",
        }
    }
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
