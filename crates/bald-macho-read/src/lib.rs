//! Parsing of Mach-O 64-bit relocatable object files (arm64 / x86-64).
//!
//! We read the whole object into memory and index its segments' sections,
//! symbol table (nlist_64 + string table) and per-section relocation arrays.
//! Mach-O objects carry a single anonymous `LC_SEGMENT_64` holding every
//! section; we flatten that into one section list.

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
    // Mach-O defines n_strx == 0 to mean the empty name; it does not require
    // byte zero of the table itself to be NUL. In particular, current
    // Homebrew libz3 dylibs put padding there and are accepted by both
    // Apple's and LLVM's Mach-O readers. The final NUL is still required so
    // every in-range nonzero index has a bounded terminator.
    if table.last() != Some(&0) {
        bail!("{name}: {what} must end with a NUL byte");
    }
    Ok(())
}

/// Detect whether a byte slice begins with a 64-bit Mach-O magic.
pub fn is_macho(data: &[u8]) -> bool {
    bald_binary_read::read_u32_le(data, 0) == Some(MH_MAGIC_64)
}

// --- universal ("fat") files ------------------------------------------------
//
// Apple ships SDK libraries as universal files: a header indexing one slice
// per architecture, each slice a complete Mach-O image OR a complete ar
// archive at a byte offset. `libclang_rt.osx.a` is five slices (i386,
// x86_64, x86_64h, arm64, arm64e) of ar archive, and a macOS C++ link pulls
// it in through the driver — so without this a driver-run link fails on a
// file the real linker takes.
//
// The index is BIG-endian whatever the slices are, which is the one thing
// that makes it easy to misread on a little-endian host.

/// The Mach-O filetype of a byte slice (0 if not a 64-bit Mach-O).
pub fn filetype(data: &[u8]) -> u32 {
    if !is_macho(data) || data.len() < 32 {
        return 0;
    }
    // pod_read_unaligned, not from_bytes: a slice of a universal file
    // starts wherever that file's index says, so `data` is no longer
    // guaranteed to be the head of a page-aligned mapping — and
    // from_bytes PANICS on a slice not aligned to the header's 4 bytes.
    let hdr: MachHeader64 = bytemuck::pod_read_unaligned(&data[..32]);
    hdr.filetype
}
