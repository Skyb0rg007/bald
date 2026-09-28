//! Bounds-checked reads shared by the Mach-O input parsers.

use anyhow::{Context, Result, bail};

use bald_macho::{MH_MAGIC_64, MachHeader64};

/// Read a fixed-size Pod struct at `off`, bounds-checked. A malformed object
/// can point any load-command field anywhere, so every structured read from the
/// file goes through here rather than a raw `data[off..off+N]` slice (which
/// would panic on out-of-range input instead of erroring).
pub fn read_at<T: bytemuck::Pod>(data: &[u8], off: usize, what: &str) -> Result<T> {
    bald_binary_read::pod(data, off)
        .with_context(|| format!("{what}: read past end of Mach-O object"))
}

/// Validate that `count` records of `size` bytes starting at `off` fit in the
/// file, returning the exclusive end offset. Guards both out-of-range reads and
/// the `Vec::with_capacity` that would otherwise abort on a huge count.
pub fn array_bounds(
    data: &[u8],
    off: usize,
    count: usize,
    size: usize,
    what: &str,
) -> Result<usize> {
    bald_binary_read::array_end(data, off, count, size)
        .with_context(|| format!("{what}: array out of range in Mach-O object"))
}

pub fn validate_string_table(name: &str, table: &[u8], what: &str) -> Result<()> {
    // n_strx == 0 means the empty name, so byte zero need not be NUL (Homebrew
    // libz3 puts padding there). The final NUL is required so every in-range
    // nonzero index has a bounded terminator.
    if table.last() != Some(&0) {
        bail!("{name}: {what} must end with a NUL byte");
    }
    Ok(())
}

/// Detect whether a byte slice begins with a 64-bit Mach-O magic.
pub fn is_macho(data: &[u8]) -> bool {
    bald_binary_read::read_u32_le(data, 0) == Some(MH_MAGIC_64)
}

/// The Mach-O filetype of a byte slice (0 if not a 64-bit Mach-O).
pub fn filetype(data: &[u8]) -> u32 {
    if !is_macho(data) || data.len() < 32 {
        return 0;
    }
    // Unaligned: a universal file's slice may start at any offset.

    let hdr: MachHeader64 = bytemuck::pod_read_unaligned(&data[..32]);
    hdr.filetype
}
