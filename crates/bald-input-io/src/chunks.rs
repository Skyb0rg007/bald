use std::fs::File;
use std::path::Path;
/// The piece of a big Windows input one worker reads.
#[cfg(windows)]
pub const READ_CHUNK: usize = 16 << 20;

/// Read a big input in parallel pieces, each through its own handle:
/// Windows serializes I/O on one synchronous handle, and one thread copies
/// a few hundred MiB from the file cache far slower than the link's workers
/// together. A large buffer comes zeroed from the OS for free.
#[cfg(windows)]
pub fn read_in_chunks(root: Option<&Path>, path: &Path, len: usize) -> std::io::Result<Vec<u8>> {
    use rayon::prelude::*;
    use std::os::windows::fs::FileExt;
    let resolved = bald_chroot::resolve(root, path);
    let mut bytes = vec![0u8; len];
    bytes.par_chunks_mut(READ_CHUNK).enumerate().try_for_each(
        |(index, chunk)| -> std::io::Result<()> {
            let file = File::open(&resolved)?;
            let start = (index * READ_CHUNK) as u64;
            let mut done = 0;
            while done < chunk.len() {
                match file.seek_read(&mut chunk[done..], start + done as u64)? {
                    0 => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
                    n => done += n,
                }
            }
            Ok(())
        },
    )?;
    // A file that grew while it was read is not the input it was.
    if File::open(&resolved)?.metadata()?.len() != len as u64 {
        return Err(std::io::Error::other("input changed size while being read"));
    }
    Ok(bytes)
}
