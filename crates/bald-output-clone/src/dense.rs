//! Direct writes for a fully replaced batch, without copying its page buffers.
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd as _;

type Piece<'a> = (u64, usize, usize, &'a [u8]);

/// Only disjoint pieces in increasing offset order qualify. Overlaps and
/// holes retain the ordinary last-write-wins overlay path.
pub(crate) fn write(file: &File, base: u64, pieces: &[Piece<'_>], zero: &[u8]) -> io::Result<bool> {
    let mut end = 0;
    for &(_, _, start, bytes) in pieces {
        if start != end {
            return Ok(false);
        }
        end += bytes.len();
    }
    if end != zero.len() {
        return Ok(false);
    }
    if pieces.iter().all(|piece| piece.3 == &zero[..piece.3.len()]) {
        return Ok(true);
    }
    // Darwin accepts up to 1024 vectors. A normal batch has 256 code pages.
    let mut vectors: Vec<libc::iovec> = pieces
        .iter()
        .map(|piece| libc::iovec {
            iov_base: piece.3.as_ptr().cast_mut().cast(),
            iov_len: piece.3.len(),
        })
        .collect();
    let mut first = 0;
    let mut at = i64::try_from(base).map_err(io::Error::other)?;
    while first < vectors.len() {
        let count = (vectors.len() - first).min(1024);
        // SAFETY: all vectors point into live, immutable patch bytes. The
        // kernel reads at most their lengths; no mutable Rust view is made.
        let written = unsafe {
            libc::pwritev(
                file.as_raw_fd(),
                vectors[first..].as_ptr(),
                count as i32,
                at,
            )
        };
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        let written = written as usize;
        at = at.checked_add(written as i64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "patch offset exceeds off_t")
        })?;
        let mut remaining = written;
        while first < vectors.len() && remaining >= vectors[first].iov_len {
            remaining -= vectors[first].iov_len;
            first += 1;
        }
        if remaining != 0 {
            // SAFETY: a short write consumed only this prefix of the live
            // vector; the remaining view stays within its original bounds.
            vectors[first].iov_base = unsafe { vectors[first].iov_base.byte_add(remaining) };
            vectors[first].iov_len -= remaining;
        }
    }
    Ok(true)
}
