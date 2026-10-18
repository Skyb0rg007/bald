use std::fmt;

/// The hashes of a link's arguments its relink cache is keyed by.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArgumentIdentity {
    args_hash: u64,
    rename_args_hash: u64,
    churn_args_hash: u64,
}

impl ArgumentIdentity {
    pub fn new(args_hash: u64, rename_args_hash: u64, churn_args_hash: u64) -> Self {
        Self {
            args_hash,
            rename_args_hash,
            churn_args_hash,
        }
    }

    pub fn args_hash(self) -> u64 {
        self.args_hash
    }

    pub fn rename_args_hash(self) -> u64 {
        self.rename_args_hash
    }

    /// The arguments without rustc's codegen-unit objects (PE only): a PE
    /// patch keeps its own record of it, to add and remove those objects.
    pub fn churn_args_hash(self) -> u64 {
        self.churn_args_hash
    }
}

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
    DuplicateCodeRoot,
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
            Self::DuplicateCodeRoot => f.write_str("cache code root was published twice"),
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
