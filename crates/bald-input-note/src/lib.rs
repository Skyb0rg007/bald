//! Original input generations, with explicit immutable-read provenance.
#![forbid(unsafe_code)]

pub enum Bytes<'a> {
    /// No independent copy is promised; the source may still be file mapped.
    Unproven(&'a [u8]),
    /// A private copy, held immutable through linking and cache persistence.
    Stable(&'a [u8]),
}
impl<'a> Bytes<'a> {
    /// `stable` certifies that source-file writes cannot alter these bytes.
    pub fn new(data: &'a [u8], stable: bool) -> Self {
        if stable {
            Self::Stable(data)
        } else {
            Self::Unproven(data)
        }
    }
    pub fn parts(self) -> (&'a [u8], bool) {
        match self {
            Self::Unproven(data) => (data, false),
            Self::Stable(data) => (data, true),
        }
    }
}

/// Original input reads, deduplicated on persistence.
#[derive(Clone)]
pub struct Note<'link> {
    pub path: String,
    pub size: u64,
    pub time: bald_input_name::NoteTime,
    /// Potentially racy source times require a digest and a zero persisted stamp.
    pub racy: bool,
    pub data: &'link [u8],
    /// Private immutable bytes retain their generation even if the path changes.
    pub stable: bool,
    /// Original/transcoded digest, or a foreground proof for unproven racy reads.
    /// Stable bytes can defer their digest until persistence.
    pub content_hash: bald_input_copy_hash::Digest<'link>,
}
