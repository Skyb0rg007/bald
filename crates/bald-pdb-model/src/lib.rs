use anyhow::{Context, Result};
pub mod injected;
#[derive(Clone)]
pub struct PublicSymbol<'a> {
    pub name: &'a [u8],
    pub section: u16,
    pub offset: u32,
    pub function: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Contribution {
    /// Zero-based DBI module index (unlike the one-based S_PROCREF module).
    pub module: u16,
    pub section: u16,
    pub offset: u32,
    pub size: u32,
    pub characteristics: u32,
    /// lld-link's CRC of an input section's bytes ([`data_crc`]); 0 for
    /// the linker's own chunks.
    pub data_crc: u32,
}

/// lld-link's `DataCrc` of an input section of the object `file` whose
/// header gives `pointer_to_raw_data` and `size_of_raw_data`: LLVM's
/// `JamCRC` from 0 (zlib's CRC-32, starting from 0 and with no final
/// inversion) of the section's raw bytes, before relocation. An LLVM built
/// with zlib, as release builds are, computes 0xFFFFFFFF for a section
/// with no raw data pointer (uninitialized data): zlib's `crc32` answers 0
/// for a null buffer.
pub fn data_crc(file: &[u8], pointer_to_raw_data: u32, size_of_raw_data: u32) -> u32 {
    if pointer_to_raw_data == 0 {
        return u32::MAX;
    }
    let start = pointer_to_raw_data as usize;
    let raw = start
        .checked_add(size_of_raw_data as usize)
        .and_then(|end| file.get(start..end))
        .unwrap_or_default();
    let mut hasher = crc32fast::Hasher::new_with_initial(u32::MAX);
    hasher.update(raw);
    !hasher.finalize()
}

/// PDB hashBufV8: reflected CRC-32 with zero initial state and no final xor.
#[inline]
pub fn record_crc(bytes: &[u8]) -> u32 {
    // Keep short records below the dispatcher setup cost.
    if bytes.len() > 20 {
        return injected::source_crc(bytes);
    }
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut i = 0;
        while i < 256 {
            let mut value = i as u32;
            let mut bit = 0;
            while bit < 8 {
                value = (value >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(value & 1));
                bit += 1;
            }
            table[i] = value;
            i += 1;
        }
        table
    };
    bytes.iter().fold(0, |crc, &byte| {
        (crc >> 8) ^ TABLE[((crc ^ u32::from(byte)) & 255) as usize]
    })
}

/// lld-link's `S_COFFGROUP`: the span its input sections of one name and
/// characteristics cover in an output section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoffGroup {
    pub name: Vec<u8>,
    pub section: u16,
    pub offset: u32,
    pub size: u32,
    pub characteristics: u32,
}

/// An import thunk's `S_THUNK32`, in its DLL's `Import:` module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportThunk {
    pub name: String,
    pub section: u16,
    pub offset: u32,
    pub size: u16,
}

/// lld-link's two modules for the import thunks of one DLL: `<dll>`, with
/// no stream, and `Import:<dll>`, whose stream holds the thunks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportModule {
    pub dll: String,
    /// The import library's absolute path, both modules' object name.
    pub library: String,
    pub thunks: Vec<ImportThunk>,
    /// The thunks' output section characteristics.
    pub characteristics: u32,
}

pub struct Module<'a> {
    pub name: String,
    /// The DBI module and object file names, when not `name` for both: an
    /// archive member's module is the member, its object the archive.
    pub dbi_name: Option<(String, String)>,
    pub symbols: Vec<PublicSymbol<'a>>,
    /// Complete embedded `.debug$T` section, including the C13 signature.
    pub types: &'a [u8],
    /// Relocated DEBUG_S_SYMBOLS payloads, in input section order.
    pub codeview_symbols: Vec<Vec<u8>>,
    /// `(subsection, byte offset, string)` references into the shared /names.
    pub symbol_names: Vec<(usize, usize, String)>,
    /// Byte offsets in C13 at which an inlinee item ID must be remapped.
    pub inlinee_indices: Vec<usize>,
    /// x86 FPO frame data (DEBUG_S_FRAMEDATA records), each with its RVA
    /// final and its frame program, which /names takes, beside it.
    pub frame_data: Vec<([u8; 32], String)>,
    /// x86 FPO_DATA records (`.debug$F`), relocated.
    pub old_fpo: Vec<u8>,
    /// Relocated C13 lines, checksums, and inlinee lines, including their
    /// eight-byte subsection headers and four-byte padding.
    pub c13: Vec<u8>,
    /// Direct input ranges retained by the collector, before any type/name remapping.
    pub c13_patches: Vec<C13Patch>,
    /// `(offset in c13, source path)` patches. Object-file checksum records
    /// name their local string table; PDB records name the global `/names`
    /// table, so the four-byte ID at each offset is rewritten by the writer.
    pub checksum_names: Vec<(usize, String)>,
    pub sources: Vec<String>,
}

impl Module<'_> {
    /// Keep the module, its public symbols and contributions, but none of
    /// its symbols, lines, frame data or source files. Its `types` stay, as
    /// the type merge's input.
    pub fn drop_debug_info(&mut self) {
        self.codeview_symbols.clear();
        self.symbol_names.clear();
        self.inlinee_indices.clear();
        self.frame_data.clear();
        self.old_fpo.clear();
        self.c13.clear();
        self.c13_patches.clear();
        self.checksum_names.clear();
        self.sources.clear();
    }
}

#[derive(Clone)]
pub struct C13Patch {
    pub section: usize,
    pub input: usize,
    pub c13: usize,
    pub len: usize,
}

/// Immutable type input, in the same order as the eventual PDB modules.
#[derive(Clone, Copy)]
pub struct TypeSource<'a> {
    pub name: &'a str,
    pub types: &'a [u8],
}

pub struct ModuleStream {
    pub bytes: Vec<u8>,
    pub symbols_size: u32,
    pub c13_size: u32,
    /// File-scope S_UDT/S_CONSTANT records, carried by the global symbol
    /// stream and referenced from the module's global-reference list.
    pub globals: Vec<u8>,
}

/// Allocate an exactly sized, zero-initialized output, run its population
/// callback synchronously, and release/commit any mapping before returning.
pub type OutputWriter<'a> =
    dyn FnMut(usize, &mut dyn FnMut(&mut [u8]) -> Result<()>) -> Result<()> + 'a;

pub fn info_stream(guid: [u8; 16], named: &[(String, u32)]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    push32(&mut out, 20_000_404);
    push32(&mut out, 0);
    push32(&mut out, 1);
    out.extend_from_slice(&guid);
    out.extend_from_slice(&injected::named_map(named)?);
    push32(&mut out, 20140508); // IPI stream present
    Ok(out)
}

pub fn begin_symbol_record(out: &mut Vec<u8>, kind: u16) -> usize {
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    push16(out, kind);
    start
}

pub fn finish_symbol_record(out: &mut Vec<u8>, start: usize) -> Result<()> {
    while !(out.len() - start).is_multiple_of(4) {
        out.push(0);
    }
    let len =
        u16::try_from(out.len() - start - 2).context("CodeView symbol record is too large")?;
    out[start..start + 2].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

pub fn hash_string_v1(mut bytes: &[u8]) -> u32 {
    let mut hash = 0u32;
    while bytes.len() >= 4 {
        hash ^= u32::from_le_bytes(bytes[..4].try_into().unwrap());
        bytes = &bytes[4..];
    }
    if bytes.len() >= 2 {
        hash ^= u16::from_le_bytes(bytes[..2].try_into().unwrap()) as u32;
        bytes = &bytes[2..];
    }
    if let Some(&byte) = bytes.first() {
        hash ^= byte as u32;
    }
    hash |= 0x2020_2020;
    hash ^= hash >> 11;
    hash ^ (hash >> 16)
}

pub fn pad4(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

pub fn push16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn push32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn put16(out: &mut [u8], at: usize, value: u16) {
    out[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

pub fn put32(out: &mut [u8], at: usize, value: u32) {
    out[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::data_crc;

    #[test]
    fn data_crc_is_llvms_jamcrc_from_zero() {
        let file = b"..123456789";
        assert_eq!(data_crc(file, 2, 9), 0x2dfd_2d88);
        // No bytes at a raw data pointer, and no pointer at all.
        assert_eq!(data_crc(file, 2, 0), 0);
        assert_eq!(data_crc(file, 0, 4), u32::MAX);
    }
}
