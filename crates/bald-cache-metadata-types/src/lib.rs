use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputMetadataKind {
    BuildId,
    SymbolTable,
    DynamicSymbolTable,
}

impl fmt::Display for OutputMetadataKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BuildId => "build-ID",
            Self::SymbolTable => "symbol table",
            Self::DynamicSymbolTable => "dynamic-symbol table",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheInvariantError {
    DuplicateOutputMetadata(OutputMetadataKind),
    UnknownRecord { index: usize, registered: usize },
    RecordingAlreadyFinished,
}

impl fmt::Display for CacheInvariantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DuplicateOutputMetadata(kind) => {
                write!(f, "cache {kind} metadata was published twice")
            }
            Self::UnknownRecord { index, registered } => write!(
                f,
                "cache record ID {index} was never registered ({registered} records exist)"
            ),
            Self::RecordingAlreadyFinished => f.write_str("cache recording was already finished"),
        }
    }
}

impl std::error::Error for CacheInvariantError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuildIdKind {
    Hash,
    Hex,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BuildIdRecord {
    descriptor_offset: u64,
    descriptor_len: u32,
    kind: BuildIdKind,
}

impl BuildIdRecord {
    pub fn new(descriptor_offset: u64, descriptor_len: u32, kind: BuildIdKind) -> Self {
        Self {
            descriptor_offset,
            descriptor_len,
            kind,
        }
    }

    pub fn descriptor_offset(self) -> u64 {
        self.descriptor_offset
    }

    pub fn descriptor_len(self) -> u32 {
        self.descriptor_len
    }

    pub fn wire_kind(self) -> u8 {
        match self.kind {
            BuildIdKind::Hash => 1,
            BuildIdKind::Hex => 2,
        }
    }
}
