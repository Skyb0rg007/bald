use std::io::Write;
/// Sequential output that represents long zero runs as sparse file ranges.
/// Construction truncates the exclusively borrowed file, so skipped bytes can
/// never expose old contents. Flush before reading or publishing the file.
pub struct SparseFileWriter<'a> {
    file: &'a mut std::fs::File,
    position: u64,
    trailing_hole: bool,
}

impl<'a> SparseFileWriter<'a> {
    pub fn new(file: &'a mut std::fs::File) -> std::io::Result<Self> {
        use std::io::Seek;
        file.set_len(0)?;
        file.rewind()?;
        Ok(Self {
            file,
            position: 0,
            trailing_hole: false,
        })
    }

    fn bytes(&mut self, mut bytes: &[u8]) -> std::io::Result<()> {
        while !bytes.is_empty() {
            match self.file.write(bytes) {
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.position += n as u64;
                    self.trailing_hole = false;
                    bytes = &bytes[n..];
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

impl Write for SparseFileWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        use std::io::{Seek, SeekFrom};
        self.position
            .checked_add(bytes.len() as u64)
            .ok_or(std::io::ErrorKind::InvalidInput)?;
        // Small headers stay on the ordinary write path. Batch adjacent
        // nonzero chunks into one write, so dense payloads do not acquire a
        // syscall per chunk. Consecutive holes likewise need only one seek.
        const CHUNK: usize = 64 * 1024;
        static ZERO: [u8; CHUNK] = [0; CHUNK];
        let mut written = 0;
        let mut hole = None;
        for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
            let start = index * CHUNK;
            if chunk.len() == CHUNK && chunk == ZERO {
                if hole.is_none() {
                    self.bytes(&bytes[written..start])?;
                    hole = Some(start);
                }
            } else if let Some(begin) = hole.take() {
                let end = self.position + (start - begin) as u64;
                self.file.seek(SeekFrom::Start(end))?;
                self.position = end;
                self.trailing_hole = true;
                written = start;
            }
        }
        if let Some(begin) = hole {
            let end = self.position + (bytes.len() - begin) as u64;
            self.file.seek(SeekFrom::Start(end))?;
            self.position = end;
            self.trailing_hole = true;
        } else {
            self.bytes(&bytes[written..])?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.trailing_hole {
            self.file.set_len(self.position)?;
            self.trailing_hole = false;
        }
        self.file.flush()
    }
}

/// Copy equal-length byte slices; small copies use an inline unaligned-word
/// loop instead of a memcpy call (whose fixed dispatch cost dominates below
/// a couple hundred bytes — measured on the many-object workload, where the
/// output is assembled from tens of thousands of sub-100-byte pieces).
///
/// Non-temporal stores were tried here and cannot pay, for that same reason.
/// The motivation is real: an ordinary store fetches the destination line
/// first, so a copy moves ~3N bytes where 2N would do, and `content.copy`
/// scales only 3.06x from 1 to 16 workers (12.80 -> 4.19 ms on the mold
/// self-link, ~35 GB/s) — it is bandwidth-bound. But streaming stores need
/// long contiguous runs to beat the alignment prologue and the fence, and
/// the output has none: instrumented on that link, copies of 8 KB or more
/// account for 3,788,687 bytes of a 49,332,264-byte output — 7.7%. Gating
/// them to relocation-free sections (so `apply_relocations` never refetches
/// what was streamed past) cuts that to 249,720 bytes, 0.5%. Both variants
/// measured byte-identical and inside the control band on the write timer.
///
/// Hashing the build-id digest early, while the written bytes are still
/// resident, is blocked for a related reason: the digest's 764,479 LL read
/// misses are ~100% capacity, but a chunk can only be hashed once every
/// writer of its bytes is done, and on that link 0 of 30 one-megabyte chunks
/// are written by copy jobs alone — GOT, merge fragments and blobs are
/// interleaved throughout. (A debug Rust link reaches 22 of 43.)
#[inline]
pub fn copy_bytes(dst: &mut [u8], src: &[u8]) {
    let n = dst.len();
    debug_assert_eq!(n, src.len());
    if n >= 256 {
        dst.copy_from_slice(src);
        return;
    }
    // SAFETY: equal lengths (asserted above in debug; both slices are `n`
    // bytes by the callers' construction), disjoint (output mmap vs input
    // arena/mmap), and unaligned reads/writes are explicit.
    unsafe {
        let d = dst.as_mut_ptr();
        let s = src.as_ptr();
        let mut i = 0usize;
        while i + 8 <= n {
            (d.add(i).cast::<u64>()).write_unaligned(s.add(i).cast::<u64>().read_unaligned());
            i += 8;
        }
        if i < n {
            if n >= 8 {
                // Overlapping tail word covers the remainder.
                d.add(n - 8)
                    .cast::<u64>()
                    .write_unaligned(s.add(n - 8).cast::<u64>().read_unaligned());
            } else {
                while i < n {
                    *d.add(i) = *s.add(i);
                    i += 1;
                }
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn sparse_writer_preserves_mixed_runs_and_trailing_holes() {
        use super::SparseFileWriter;
        use std::io::{Read, Seek, Write};
        const CHUNK: usize = 64 * 1024;
        for mask in 0..32 {
            let mut expected = vec![0; 5 * CHUNK];
            for (i, chunk) in expected.chunks_mut(CHUNK).enumerate() {
                if mask & (1 << i) != 0 {
                    chunk.fill(i as u8 + 1);
                }
            }
            let mut file = tempfile::tempfile().unwrap();
            file.write_all(&vec![0xff; expected.len() + CHUNK]).unwrap();
            {
                let mut writer = SparseFileWriter::new(&mut file).unwrap();
                writer.write_all(b"prefix").unwrap();
                writer.write_all(&expected).unwrap();
                writer.flush().unwrap();
                writer.write_all(b"tail").unwrap();
                writer.write_all(&vec![0; CHUNK]).unwrap();
                writer.flush().unwrap();
            }
            let mut bytes = Vec::new();
            file.rewind().unwrap();
            file.read_to_end(&mut bytes).unwrap();
            let mut complete = b"prefix".to_vec();
            complete.extend(expected);
            complete.extend(b"tail");
            complete.resize(complete.len() + CHUNK, 0);
            assert_eq!(bytes, complete, "zero/nonzero pattern {mask}");
        }
    }

    #[test]
    fn sparse_writer_handles_empty_and_partial_chunks() {
        use super::SparseFileWriter;
        use std::io::{Read, Seek, Write};
        for size in [0, 1, 65535, 65536, 65537, 131073] {
            let mut file = tempfile::tempfile().unwrap();
            let expected = vec![0; size];
            {
                let mut writer = SparseFileWriter::new(&mut file).unwrap();
                writer.write_all(&expected).unwrap();
                writer.flush().unwrap();
            }
            let mut bytes = Vec::new();
            file.rewind().unwrap();
            file.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, expected);
        }
    }
}
