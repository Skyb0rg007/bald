//! Independent input file-read primitives.
pub mod locks;
use std::fs::File;
#[cfg(windows)]
pub mod chunks;
/// Read from the start of `file` via pread until `buf` is full or EOF,
/// returning the byte count. Tolerates short reads.
pub fn read_full(file: &File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut done = 0usize;
    while done < buf.len() {
        #[cfg(unix)]
        let n = {
            use std::os::unix::fs::FileExt;
            file.read_at(&mut buf[done..], done as u64)?
        };
        #[cfg(windows)]
        let n = {
            use std::os::windows::fs::FileExt;
            file.seek_read(&mut buf[done..], done as u64)?
        };
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

/// Read an unseekable input from its current (unconsumed) position to EOF.
#[cold]
pub fn read_stream(mut file: &File) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}
