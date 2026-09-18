use std::sync::Mutex;

use bald_output_patch::{DIGEST_CHUNK, DigestPartial, digest_chunk_partial};

pub fn hash_and_discard_chunks(
    out_base: usize,
    first_chunk: usize,
    end_chunk: usize,
    partials: &[Mutex<Option<DigestPartial>>],
) {
    if end_chunk <= first_chunk {
        return;
    }
    let byte_start = first_chunk * DIGEST_CHUNK;
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (out_base + byte_start) as *const u8,
            (end_chunk - first_chunk) * DIGEST_CHUNK,
        )
    };
    for (index, chunk) in bytes.chunks(DIGEST_CHUNK).enumerate() {
        *partials[first_chunk + index]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(digest_chunk_partial(first_chunk + index, chunk));
    }
    discard(byte_start, bytes.len(), out_base);
}

pub fn hash_missing_chunks(
    out_base: usize,
    first_chunk: usize,
    end_chunk: usize,
    partials: &[Mutex<Option<DigestPartial>>],
) {
    for (chunk, partial_lock) in partials
        .iter()
        .enumerate()
        .take(end_chunk)
        .skip(first_chunk)
    {
        let mut partial = partial_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if partial.is_some() {
            continue;
        }
        let byte_start = chunk * DIGEST_CHUNK;
        let bytes = unsafe {
            std::slice::from_raw_parts((out_base + byte_start) as *const u8, DIGEST_CHUNK)
        };
        *partial = Some(digest_chunk_partial(chunk, bytes));
        discard(byte_start, DIGEST_CHUNK, out_base);
    }
}

#[cfg(target_os = "linux")]
fn discard(byte_start: usize, len: usize, out_base: usize) {
    unsafe {
        libc::madvise(
            (out_base + byte_start) as *mut libc::c_void,
            len,
            libc::MADV_DONTNEED,
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn discard(_byte_start: usize, _len: usize, _out_base: usize) {}
