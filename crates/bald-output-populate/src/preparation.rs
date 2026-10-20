//! Own either an already retained mapping or its background preparation.

pub enum Preparation {
    Mapped(std::fs::File, memmap2::MmapMut),
    Worker(std::thread::JoinHandle<(std::fs::File, memmap2::MmapMut)>),
}

impl Preparation {
    pub fn join(self) -> std::thread::Result<(std::fs::File, memmap2::MmapMut)> {
        match self {
            Self::Mapped(file, map) => Ok((file, map)),
            Self::Worker(handle) => handle.join(),
        }
    }
}
