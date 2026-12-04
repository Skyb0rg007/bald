//! Names as scripts spell them: owned bytes, or a span of a large script
//! that stays mapped, so its hundreds of thousands of names are not copied.
use std::sync::Arc;

/// A script's bytes, kept alive by whatever owns them. Each tokenizing
/// thread makes its own, so taking a span counts on that thread's handle
/// instead of one shared count.
pub struct Segment {
    base: *const u8,
    len: usize,
    _keep: Arc<dyn Send + Sync>,
}

// SAFETY: `base..base + len` is immutable for as long as `_keep` lives,
// which every `Segment` holds.
unsafe impl Send for Segment {}
unsafe impl Sync for Segment {}

impl Segment {
    /// # Safety
    ///
    /// `bytes` must stay valid and unchanged while `keep` is alive.
    pub unsafe fn new(keep: Arc<dyn Send + Sync>, bytes: &[u8]) -> Arc<Self> {
        Arc::new(Segment { base: bytes.as_ptr(), len: bytes.len(), _keep: keep })
    }
    fn bytes(&self) -> &[u8] {
        // SAFETY: see `new`.
        unsafe { std::slice::from_raw_parts(self.base, self.len) }
    }
}

#[derive(Clone)]
enum Repr {
    Owned(Box<[u8]>),
    Shared { segment: Arc<Segment>, start: u32, len: u32 },
}

/// A name's bytes, owned or shared with its script.
#[derive(Clone)]
pub struct Text(Repr);

impl Text {
    /// `segment[start..start + len]`, or a copy if it is out of a span's reach.
    pub fn shared(segment: &Arc<Segment>, start: usize, len: usize) -> Self {
        let bytes = &segment.bytes()[start..start + len];
        match (u32::try_from(start), u32::try_from(len)) {
            (Ok(start), Ok(len)) => Text(Repr::Shared { segment: segment.clone(), start, len }),
            _ => Text::from(bytes),
        }
    }
    pub fn as_slice(&self) -> &[u8] {
        self
    }
    pub fn into_vec(self) -> Vec<u8> {
        match self.0 {
            Repr::Owned(bytes) => bytes.into_vec(),
            Repr::Shared { .. } => self.to_vec(),
        }
    }
}

impl Default for Text {
    fn default() -> Self {
        Text(Repr::Owned(Box::default()))
    }
}

impl std::ops::Deref for Text {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        match &self.0 {
            Repr::Owned(bytes) => bytes,
            Repr::Shared { segment, start, len } => &segment.bytes()[*start as usize..][..*len as usize],
        }
    }
}

impl From<&[u8]> for Text {
    fn from(bytes: &[u8]) -> Self {
        Text(Repr::Owned(bytes.into()))
    }
}
impl<const N: usize> From<&[u8; N]> for Text {
    fn from(bytes: &[u8; N]) -> Self {
        Text::from(bytes.as_slice())
    }
}
impl From<&str> for Text {
    fn from(text: &str) -> Self {
        Text::from(text.as_bytes())
    }
}
impl From<Vec<u8>> for Text {
    fn from(bytes: Vec<u8>) -> Self {
        Text(Repr::Owned(bytes.into_boxed_slice()))
    }
}
impl From<String> for Text {
    fn from(text: String) -> Self {
        Text::from(text.into_bytes())
    }
}

impl PartialEq for Text {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}
impl Eq for Text {}
impl PartialEq<[u8]> for Text {
    fn eq(&self, other: &[u8]) -> bool {
        **self == *other
    }
}
impl PartialEq<str> for Text {
    fn eq(&self, other: &str) -> bool {
        **self == *other.as_bytes()
    }
}
impl PartialEq<&str> for Text {
    fn eq(&self, other: &&str) -> bool {
        **self == *other.as_bytes()
    }
}

impl std::fmt::Debug for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(bstr::BStr::new(&**self), f)
    }
}

/// An exact pattern's name: [`Text`] known to be UTF-8.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Name(Text);

impl Name {
    /// # Safety
    ///
    /// `text` must be valid UTF-8.
    pub unsafe fn from_utf8_unchecked(text: Text) -> Self {
        Name(text)
    }
    pub fn as_str(&self) -> &str {
        self
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.0.into_vec()
    }
}

impl std::ops::Deref for Name {
    type Target = str;
    #[inline]
    fn deref(&self) -> &str {
        // SAFETY: constructed only from UTF-8.
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}

impl From<String> for Name {
    fn from(text: String) -> Self {
        Name(text.into())
    }
}
impl From<&str> for Name {
    fn from(text: &str) -> Self {
        Name(text.into())
    }
}
impl PartialEq<str> for Name {
    fn eq(&self, other: &str) -> bool {
        **self == *other
    }
}
impl PartialEq<&str> for Name {
    fn eq(&self, other: &&str) -> bool {
        **self == **other
    }
}
impl std::fmt::Debug for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&**self, f)
    }
}
impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&**self, f)
    }
}
