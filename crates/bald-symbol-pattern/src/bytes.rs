//! Byte-preserving symbol policy, including names outside UTF-8.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BytePattern {
    bytes: Box<[u8]>,
    wildcard: bool,
}
impl BytePattern {
    pub fn new(bytes: Vec<u8>) -> Self {
        let wildcard = bald_llvm_glob::has_wildcards(&bytes);
        Self {
            bytes: bytes.into_boxed_slice(),
            wildcard,
        }
    }
    /// Compile and validate LLVM symbol-list syntax once at ingestion. Exact
    /// identities keep their bytes, including literal backslashes.
    pub fn parse(bytes: Vec<u8>) -> Result<Self, &'static str> {
        Ok(Self::new(
            bald_llvm_glob::normalize(&bytes)?.unwrap_or(bytes),
        ))
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes.into_vec()
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Match an ingested LLVM policy without rescanning its wildcard syntax.
    #[inline(always)]
    pub fn matches(&self, name: &[u8]) -> bool {
        if self.wildcard {
            crate::matches_wildcard_bytes(&self.bytes, name)
        } else {
            self.bytes.as_ref() == name
        }
    }
    pub fn bytes(&self) -> impl Iterator<Item = u8> + '_ {
        self.bytes.iter().copied()
    }
}
impl From<&str> for BytePattern {
    fn from(value: &str) -> Self {
        Self::new(value.as_bytes().to_vec())
    }
}
impl From<String> for BytePattern {
    fn from(value: String) -> Self {
        Self::new(value.into_bytes())
    }
}
impl std::fmt::Display for BytePattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        String::from_utf8_lossy(&self.bytes).fmt(f)
    }
}
impl AsRef<[u8]> for BytePattern {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// A borrowed index for one phase's repeated symbol-list lookups. Small lists
/// keep their allocation-free linear path; large exact lists need one hash probe.
pub struct PatternSet<'a> {
    small: Option<&'a [BytePattern]>,
    exact: rustc_hash::FxHashSet<&'a [u8]>,
    globs: Vec<&'a BytePattern>,
}
impl<'a> PatternSet<'a> {
    pub fn new(patterns: &'a [BytePattern]) -> Self {
        if patterns.len() <= 8 {
            return Self {
                small: Some(patterns),
                exact: Default::default(),
                globs: Vec::new(),
            };
        }
        let mut exact = rustc_hash::FxHashSet::default();
        let mut globs = Vec::new();
        for pattern in patterns {
            if pattern.wildcard {
                globs.push(pattern);
            } else {
                exact.insert(pattern.as_bytes());
            }
        }
        Self {
            small: None,
            exact,
            globs,
        }
    }
    #[inline]
    pub fn matches(&self, name: &[u8]) -> bool {
        if let Some(patterns) = self.small {
            return patterns.iter().any(|pattern| pattern.matches(name));
        }
        self.exact.contains(name) || self.globs.iter().any(|pattern| pattern.matches(name))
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
