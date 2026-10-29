//! Compact records shared by cache recording, serialization, and patching.
pub mod layout;
pub mod note_hash;
pub mod patch_header;

use bald_input_types::{DynamicSymbolId, SectionId, SymbolId, SymbolTableId};

/// Per-file mapping from an input symbol to an output symbol-table entry.
///
/// The output ID is generic because `.symtab` and `.dynsym` have distinct
/// index spaces. Both instantiations are two words.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymbolSlot<OutputId> {
    pub input: SymbolId,
    pub output: OutputId,
}

impl<OutputId> SymbolSlot<OutputId> {
    #[inline]
    pub const fn new(input: SymbolId, output: OutputId) -> Self {
        Self { input, output }
    }
}

const _: [(); 8] = [(); std::mem::size_of::<SymbolSlot<SymbolTableId>>()];
const _: [(); 8] = [(); std::mem::size_of::<SymbolSlot<DynamicSymbolId>>()];

/// Where one input FDE was emitted in the output image.
///
/// Named fields prevent the section-relative input offset from being swapped
/// with the absolute output-file offset while retaining the former
/// `(u32, u64)` record layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdeOutputSlot {
    pub input_offset: u32,
    pub output_offset: u64,
}

impl FdeOutputSlot {
    #[inline]
    pub const fn new(input_offset: u32, output_offset: u64) -> Self {
        Self {
            input_offset,
            output_offset,
        }
    }
}

const _: [(); 16] = [(); std::mem::size_of::<FdeOutputSlot>()];

/// One copied input section's placement in the output file.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionCopyRecord {
    pub section: SectionId,
    pub output_offset: u64,
    pub size: u64,
}

impl SectionCopyRecord {
    /// A placed section with layout space but no bytes to copy.
    pub fn unwritten(section: usize) -> Self {
        Self::new(SectionId::from_usize_unchecked(section), u64::MAX, 0)
    }

    #[inline]
    pub const fn new(section: SectionId, output_offset: u64, size: u64) -> Self {
        Self {
            section,
            output_offset,
            size,
        }
    }
}

const _: [(); 24] = [(); std::mem::size_of::<SectionCopyRecord>()];

/// One byte range relaxation deleted from a copied input section: the patch
/// path maps the input onto the output through these.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionDeletion {
    pub section: SectionId,
    pub start: u32,
    pub len: u32,
}

impl SectionDeletion {
    #[inline]
    pub const fn new(section: SectionId, start: u32, len: u32) -> Self {
        Self {
            section,
            start,
            len,
        }
    }
}

const _: [(); 12] = [(); std::mem::size_of::<SectionDeletion>()];
