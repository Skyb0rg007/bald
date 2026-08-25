//! Shared relocation-application job descriptions.

#[derive(Clone, Copy)]
pub struct Job {
    pub file: u32,
    pub shndx: u32,
    /// Absolute file offset in the output.
    pub out_off: u64,
    pub size: u64,
    /// Virtual address of this input section's placement.
    pub addr: u64,
}
