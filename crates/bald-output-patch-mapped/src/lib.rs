/// Apply a patch's writes through a writable map, resizing the file to
/// `len`. Right after a full link, the system cache holds a GiB or more of
/// its dirty pages, and Windows throttles ordinary writes until they flush
/// (over half a second for a Debug clang link); mapped writes are not.
pub fn write_mapped(
    file: &std::fs::File,
    writes: &[(usize, Vec<u8>)],
    len: Option<u64>,
) -> std::io::Result<()> {
    let old = file.metadata()?.len();
    let new = len.unwrap_or(old);
    if new > old {
        file.set_len(new)?;
    }
    let end = writes
        .iter()
        .map(|(at, bytes)| at + bytes.len())
        .max()
        .unwrap_or(0);
    if end as u64 > new {
        return Err(std::io::Error::other(
            "a patch write is past the file's end",
        ));
    }
    if end > 0 {
        // SAFETY: the commit holds the file open and has checked its
        // identity; this process is its only writer for the commit.
        let mut map = unsafe { memmap2::MmapOptions::new().len(end).map_mut(file) }?;
        for (at, bytes) in writes {
            map[*at..*at + bytes.len()].copy_from_slice(bytes);
        }
    }
    if new < old {
        file.set_len(new)?;
    }
    Ok(())
}
