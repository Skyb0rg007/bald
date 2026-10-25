//! Byte-preserving symbol policy, including names outside UTF-8.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BytePattern(Vec<u8>);
impl BytePattern {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn bytes(&self) -> impl Iterator<Item = u8> + '_ {
        self.0.iter().copied()
    }
}
impl From<&str> for BytePattern {
    fn from(value: &str) -> Self {
        Self(value.as_bytes().to_vec())
    }
}
impl From<String> for BytePattern {
    fn from(value: String) -> Self {
        Self(value.into_bytes())
    }
}
impl std::fmt::Display for BytePattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        String::from_utf8_lossy(&self.0).fmt(f)
    }
}
impl AsRef<[u8]> for BytePattern {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// LLVM StringRef list padding: ASCII whitespace, including vertical tab.
pub fn trim_list_space(mut bytes: &[u8]) -> &[u8] {
    let space = |byte: &u8| byte.is_ascii_whitespace() || *byte == 0x0b;
    while bytes.first().is_some_and(space) {
        bytes = &bytes[1..];
    }
    while bytes.last().is_some_and(space) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}
