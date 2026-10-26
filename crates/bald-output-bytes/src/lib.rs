use std::io::Write;
#[cfg(test)]
mod stream_tests;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod streaming;

/// Copy large, disjoint contributions without allocating destination cache lines.
pub fn copy_streaming(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len());
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if src.len() >= 4 << 20 && std::is_x86_feature_detected!("avx512f") {
        // SAFETY: feature support and equal lengths were checked. The borrows
        // are disjoint; the implementation bounds every read and aligned store.
        unsafe { streaming::copy(dst, src) };
        return;
    }
    dst.copy_from_slice(src);
}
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

/// Copy equal-length byte slices. Copies below 256 bytes use unaligned words
/// to avoid memcpy dispatch overhead for small output contributions.
///
/// Panics if the slices have different lengths.
#[inline]
pub fn copy_bytes(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len());
    // SAFETY: equal lengths were checked above; the borrows ensure disjointness.
    unsafe { copy_bytes_unchecked(dst, src) };
}

/// Copy bytes whose lengths have already been proved equal.
///
/// # Safety
///
/// `dst.len()` must equal `src.len()`.
///
/// ```compile_fail
/// bald_output_bytes::copy_bytes_unchecked(&mut [0; 8], &[1; 8]);
/// ```
#[inline]
pub unsafe fn copy_bytes_unchecked(dst: &mut [u8], src: &[u8]) {
    let n = dst.len();
    debug_assert_eq!(n, src.len());
    if n >= 256 {
        dst.copy_from_slice(src);
        return;
    }
    // SAFETY: the caller guarantees equal lengths; slice borrows guarantee
    // disjointness. Every word and tail access stays within n bytes.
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

#[cfg(test)]
mod copy_tests {
    use super::copy_bytes;

    #[test]
    fn copies_all_small_lengths_and_unaligned_slices() {
        let source: Vec<u8> = (0..520).map(|i| i as u8).collect();
        for len in 0..=512 {
            let mut output = vec![0xa5; len + 2];
            copy_bytes(&mut output[1..=len], &source[3..3 + len]);
            assert_eq!(&output[1..=len], &source[3..3 + len]);
            assert_eq!(output[0], 0xa5);
            assert_eq!(output[len + 1], 0xa5);
            output.fill(0xa5);
            // SAFETY: both slices are constructed with length `len`.
            unsafe {
                super::copy_bytes_unchecked(&mut output[1..=len], &source[3..3 + len]);
            }
            assert_eq!(&output[1..=len], &source[3..3 + len]);
            assert_eq!(output[0], 0xa5);
            assert_eq!(output[len + 1], 0xa5);
        }
    }

    #[test]
    fn rejects_mismatched_lengths_before_accessing_memory() {
        for (dst, src) in [(1, 0), (8, 7), (255, 254), (256, 255), (0, 1)] {
            let mut output = vec![0xa5; dst];
            let source = vec![0; src];
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    copy_bytes(&mut output, &source);
                }))
                .is_err()
            );
            assert!(output.iter().all(|&byte| byte == 0xa5));
        }
    }
}
