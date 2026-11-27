//! Why an ELF replacing patch was not made.
/// Why a patch was not made.
pub enum Refused {
    /// The link must run in full.
    Reason(String),
    /// GNU properties that a check against every input may still admit.
    GnuProperties,
    /// Data with these names must move, and the objects that name them
    /// are not all laid out again.
    Moves(Vec<Vec<u8>>),
    /// A changed object's thread-local data has another shape: the
    /// template is laid out afresh with every object that has or reads
    /// thread-local data, which are not all among the changed ones.
    Template,
    /// The caller asks for other imports: the patch is planned again.
    Retry,
}
impl From<String> for Refused {
    fn from(reason: String) -> Self {
        Refused::Reason(reason)
    }
}
impl From<bald_elf_replace_image::MetadataRefusal> for Refused {
    fn from(refusal: bald_elf_replace_image::MetadataRefusal) -> Self {
        use bald_elf_replace_image::MetadataRefusal as Metadata;
        match refusal {
            Metadata::GnuProperties => Refused::GnuProperties,
            Metadata::Other(reason) => Refused::Reason(reason),
        }
    }
}
impl From<&str> for Refused {
    fn from(reason: &str) -> Self {
        Refused::Reason(reason.into())
    }
}
