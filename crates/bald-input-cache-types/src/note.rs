/// Original input reads, hashed during teardown and deduplicated on persistence.
#[derive(Clone)]
pub struct Note<'link> {
    pub path: String,
    pub size: u64,
    pub time: bald_input_name::NoteTime,
    /// Changed just before the link read it: record a zero stamp.
    pub racy: bool,
    pub data: &'link [u8],
    /// Original hash for transcoded objects and a foreground digest for racy reads.
    pub content_hash: bald_input_copy_hash::Digest<'link>,
}
