//! Bounds-checked reads shared by the Mach-O input parsers.

use anyhow::{Context, Result, bail};

use bald_macho_types::{LoadCommand, MH_MAGIC_64, MachHeader64};

/// A zippered object can name both macOS and Mac Catalyst. Check every
/// version command rather than treating the last one as its only platform.
pub fn supports_platform(data: &[u8], expected: u32) -> Result<bool> {
    let header: MachHeader64 = read_at(data, 0, "Mach-O header")?;
    let simulator = header.cputype == bald_macho_types::CPU_TYPE_X86_64;
    let family = |platform| match platform {
        7 => 2,
        8 => 3,
        9 => 4,
        other => other,
    };
    for (_, command, bytes) in command_iter(data, &header)? {
        let found = match command.cmd {
            bald_macho_types::LC_BUILD_VERSION => read_at::<u32>(bytes, 8, "platform")?,
            0x24 => 1,
            0x25 => 2,
            0x2f => 3,
            0x30 => 4,
            _ => continue,
        };
        if found == expected || (simulator && family(found) == family(expected)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Validate the complete declared command table before reading any command
/// payload. The returned prefix includes the header and ends at sizeofcmds.
pub fn load_commands<'a>(data: &'a [u8], header: &MachHeader64) -> Result<&'a [u8]> {
    let end = array_bounds(data, 32, header.sizeofcmds as usize, 1, "load commands")?;
    let commands = &data[..end];
    let mut offset = 32;
    for _ in 0..header.ncmds {
        let command: LoadCommand = read_at(commands, offset, "load command")?;
        let size = command.cmdsize as usize;
        if size < 8 || !size.is_multiple_of(8) {
            bail!("bad 64-bit Mach-O load command size {size}");
        }
        offset = array_bounds(commands, offset, size, 1, "load command")?;
    }
    if offset != end {
        bail!("Mach-O load command count does not cover sizeofcmds");
    }
    Ok(commands)
}

/// Iterate a fully validated command table, retaining each command's file offset.
pub fn command_iter<'a>(
    data: &'a [u8],
    header: &MachHeader64,
) -> Result<impl Iterator<Item = (usize, LoadCommand, &'a [u8])> + use<'a>> {
    let commands = load_commands(data, header)?;
    let mut offset = 32;
    Ok(std::iter::from_fn(move || {
        if offset == commands.len() {
            return None;
        }
        // load_commands validated the complete table, including this header.
        let command: LoadCommand = bytemuck::pod_read_unaligned(&commands[offset..offset + 8]);
        let start = offset;
        offset += command.cmdsize as usize;
        Some((start, command, &commands[start..offset]))
    }))
}

/// The offset of the 16 `LC_UUID` bytes in `image`. Walks the commands
/// rather than trusting a computed position: the command set varies with
/// output kind, chained-vs-classic fixups and dylib count, and a stale
/// offset would silently stamp the UUID over something else.
pub fn uuid_field(image: &[u8]) -> Option<usize> {
    let header: MachHeader64 = read_at(image, 0, "Mach-O header").ok()?;
    let (at, _, command) = command_iter(image, &header)
        .ok()?
        .find(|(_, command, _)| command.cmd == bald_macho_types::LC_UUID)?;
    (command.len() >= 24).then_some(at + 8)
}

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
