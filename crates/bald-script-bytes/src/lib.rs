//! The contents of a linker script or version script read from a file.
/// A script file's contents: a large one stays in the page cache, mapped,
/// rather than first touching as many fresh heap pages for a copy.
#[derive(Debug, Clone)]
pub enum ScriptText {
    Owned(Vec<u8>),
    Mapped(std::sync::Arc<memmap2::Mmap>),
}
impl ScriptText {
    /// Read `path`, mapping it when it is at least 1 MiB.
    pub fn read(path: &std::path::Path) -> std::io::Result<Self> {
        let file = std::fs::File::open(path)?;
        if file.metadata()?.len() >= 1 << 20 {
            // SAFETY: the map is read-only, as every input file is; a script
            // rewritten during the link is no different from a rewritten input.
            return Ok(ScriptText::Mapped(std::sync::Arc::new(unsafe { memmap2::Mmap::map(&file)? })));
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut &file, &mut bytes)?;
        Ok(ScriptText::Owned(bytes))
    }
}
impl ScriptText {
    /// What keeps a mapped script's bytes in place, for names that borrow
    /// them; an owned copy offers none.
    pub fn keep(&self) -> Option<std::sync::Arc<dyn Send + Sync>> {
        match self {
            ScriptText::Mapped(map) => Some(map.clone()),
            ScriptText::Owned(_) => None,
        }
    }
}
impl From<Vec<u8>> for ScriptText {
    fn from(bytes: Vec<u8>) -> Self {
        ScriptText::Owned(bytes)
    }
}
impl std::ops::Deref for ScriptText {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            ScriptText::Owned(bytes) => bytes,
            ScriptText::Mapped(map) => map,
        }
    }
}
