//! Original input generations, with explicit immutable-read provenance.
#![forbid(unsafe_code)]

pub enum Bytes<'a> {
    /// No independent copy is promised; the source may still be file mapped.
    Unproven(&'a [u8]),
    /// A private copy, held immutable through linking and cache persistence.
    Stable(&'a [u8]),
    /// Complete private raw bytes, checked against this original-file digest.
    Verified(&'a [u8], u64),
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
    pub fn verified_hash(&self) -> Option<u64> {
        if let Self::Verified(_, hash) = self {
            Some(*hash)
        } else {
            None
        }
    }
    pub fn parts(self) -> (&'a [u8], bool) {
        match self {
            Self::Unproven(data) => (data, false),
            Self::Stable(data) | Self::Verified(data, _) => (data, true),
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

/// Order reads by path, then contents. The same file is often recorded more
/// than once; its identical slices compare equal without scanning the bytes.
pub fn path_then_data(a: &Note<'_>, b: &Note<'_>) -> std::cmp::Ordering {
    a.path.cmp(&b.path).then_with(|| {
        if std::ptr::eq(a.data, b.data) {
            std::cmp::Ordering::Equal
        } else {
            a.data.cmp(b.data)
        }
    })
}
