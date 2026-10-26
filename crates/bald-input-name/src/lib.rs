#[cfg(target_arch = "x86_64")]
use std::sync::atomic::{AtomicPtr, Ordering};

#[cfg(target_arch = "x86_64")]
type NulLenFn = unsafe fn(&[u8]) -> usize;

#[cfg(target_arch = "x86_64")]
static NUL_LEN_IMPL: AtomicPtr<()> = AtomicPtr::new(nul_len_resolve as *mut ());

#[inline]
fn nul_len(rest: &[u8]) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        // ELF string tables are required to end in NUL. Proving that byte is
        // present makes libc's IFUNC-selected strlen safe here; its assembly
        // scanner is more aggressively tuned than an intrinsic loop. Keep
        // the bounded implementation for malformed or synthetic slices.
        if rest.last() == Some(&0) {
            // SAFETY: the last-byte check proves a NUL exists within rest.
            return unsafe { libc::strlen(rest.as_ptr().cast()) };
        }
        // Dispatch through a self-patching function pointer. Only the first
        // call performs feature detection; subsequent calls are one relaxed
        // load plus an indirect call to the selected implementation.
        let implementation = NUL_LEN_IMPL.load(Ordering::Relaxed);
        // SAFETY: NUL_LEN_IMPL is initialized and updated only from NulLenFn
        // values, whose code remains live for the duration of the process.
        let implementation: NulLenFn = unsafe { std::mem::transmute(implementation) };
        // SAFETY: the resolver selects an implementation supported by this
        // CPU, and both implementations bound their loads by rest.len().
        unsafe { implementation(rest) }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        rest.iter().position(|&b| b == 0).unwrap_or(rest.len())
    }
}

#[cfg(target_arch = "x86_64")]
#[cold]
unsafe fn nul_len_resolve(rest: &[u8]) -> usize {
    let implementation: NulLenFn = if bald_x86_features::has_avx2() {
        nul_len_avx2
    } else {
        nul_len_sse2
    };
    NUL_LEN_IMPL.store(implementation as *mut (), Ordering::Relaxed);
    // SAFETY: the selected implementation is supported by this CPU, and its
    // loads are bounded by rest.len().
    unsafe { implementation(rest) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn nul_len_avx2(rest: &[u8]) -> usize {
    use core::arch::x86_64::{
        _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_setzero_si128, _mm256_cmpeq_epi8,
        _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_setzero_si256,
    };
    // SAFETY: every load is bounded by its loop condition.
    unsafe {
        let p = rest.as_ptr();
        let zero = _mm256_setzero_si256();
        let mut i = 0;
        while i + 32 <= rest.len() {
            let v = _mm256_loadu_si256(p.add(i).cast());
            let m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, zero)) as u32;
            if m != 0 {
                return i + m.trailing_zeros() as usize;
            }
            i += 32;
        }
        if i + 16 <= rest.len() {
            let v = _mm_loadu_si128(p.add(i).cast());
            let m = _mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_setzero_si128())) as u32;
            if m != 0 {
                return i + m.trailing_zeros() as usize;
            }
            i += 16;
        }
        while i < rest.len() {
            if *p.add(i) == 0 {
                return i;
            }
            i += 1;
        }
        rest.len()
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn nul_len_sse2(rest: &[u8]) -> usize {
    use core::arch::x86_64::{
        _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_setzero_si128,
    };
    // SAFETY: every load is bounded by its loop condition.
    unsafe {
        let p = rest.as_ptr();
        let zero = _mm_setzero_si128();
        let mut i = 0;
        while i + 16 <= rest.len() {
            let v = _mm_loadu_si128(p.add(i).cast());
            let m = _mm_movemask_epi8(_mm_cmpeq_epi8(v, zero)) as u32;
            if m != 0 {
                return i + m.trailing_zeros() as usize;
            }
            i += 16;
        }
        while i < rest.len() {
            if *p.add(i) == 0 {
                return i;
            }
            i += 1;
        }
        rest.len()
    }
}

/// Find a NUL without accepting an unterminated suffix as a string.
/// Reuses the bounded scanner used for object and dynamic-symbol names.
#[inline]
pub fn find_nul(bytes: &[u8]) -> Option<usize> {
    let len = nul_len(bytes);
    (len < bytes.len()).then_some(len)
}

pub fn c_str(strtab: &[u8], offset: u32) -> &[u8] {
    let offset = offset as usize;
    if offset >= strtab.len() {
        return b"";
    }
    let rest = &strtab[offset..];
    &rest[..nul_len(rest)]
}

/// Multiplier for the deterministic name-route sample (a random odd 64-bit
/// constant, same spirit as FxHasher's).
const NAME_HASH_K: u64 = 0xf135_7aea_2e62_a9c5;

#[inline]
fn name_hash_finish(h: u64, len: usize) -> u64 {
    // xor-fold finalizer: shard selection and table masks use the LOW bits,
    // and a bare multiply leaves them correlated with the input's low bytes.
    let mut h = h ^ len as u64;
    h ^= h >> 32;
    h = h.wrapping_mul(NAME_HASH_K);
    h ^ (h >> 32)
}

/// Deterministic routing sample for symbol names.
///
/// Name identity is established by the independent keyed NH lane below; this
/// value assigns a deterministic resolution/COMDAT partition and supports
/// resolution's negative Bloom filter. Sample the beginning, middle, end and
/// length instead of hashing every word. The keyed hash still establishes
/// identity and hash-table bucket placement, so deliberately equal route
/// samples cause filter false positives rather than a collision chain.
#[inline]
fn name_route_hash(name: &[u8]) -> u64 {
    let len = name.len();
    let (head, middle, tail) = if len >= 8 {
        // SAFETY: all three unaligned words lie within `name`.
        unsafe {
            let p = name.as_ptr();
            (
                u64::from_le(p.cast::<u64>().read_unaligned()),
                u64::from_le(p.add((len - 8) / 2).cast::<u64>().read_unaligned()),
                u64::from_le(p.add(len - 8).cast::<u64>().read_unaligned()),
            )
        }
    } else {
        let word = if len == 0 {
            0
        } else {
            load_partial_word(name, 0)
        };
        (word, word, word)
    };
    let sampled = head
        ^ middle.rotate_left(42)
        ^ tail.rotate_left(21)
        ^ (len as u64).wrapping_mul(NAME_HASH_K);
    name_hash_finish(sampled, len)
}

/// NUL-terminated name at `offset` plus its deterministic routing sample.
#[cfg(test)]
fn c_str_hash(strtab: &[u8], offset: u32) -> (&[u8], u64) {
    let offset = offset as usize;
    if offset >= strtab.len() {
        return (b"", name_hash_finish(0, 0));
    }
    let rest = &strtab[offset..];
    let len = nul_len(rest);
    let name = &rest[..len];
    (name, name_route_hash(name))
}

/// Pack the final 1..7 bytes at `start` as a zero-extended little-endian
/// word. Once the complete input is at least one word long, an overlapping
/// load ending at `bytes.len()` is in bounds; shifting away the preceding
/// bytes avoids rebuilding the tail one byte at a time.
#[inline]
fn load_partial_word(bytes: &[u8], start: usize) -> u64 {
    let n = bytes.len() - start;
    debug_assert!(n > 0 && n < 8);
    if bytes.len() >= 8 {
        // SAFETY: the unaligned word is exactly the last eight bytes of the
        // slice. After little-endian conversion, its high `n` bytes are the
        // requested tail.
        let word = unsafe {
            u64::from_le(
                bytes
                    .as_ptr()
                    .add(bytes.len() - 8)
                    .cast::<u64>()
                    .read_unaligned(),
            )
        };
        word >> ((8 - n) * 8)
    } else {
        // Overlapping reads cover exactly the short suffix, without overread.
        let tail = &bytes[start..];
        if n >= 4 {
            let first = u64::from(u32::from_le_bytes(tail[..4].try_into().unwrap()));
            let last = u64::from(u32::from_le_bytes(tail[n - 4..].try_into().unwrap()));
            first | (last << ((n - 4) * 8))
        } else if n >= 2 {
            let first = u64::from(u16::from_le_bytes(tail[..2].try_into().unwrap()));
            let last = u64::from(u16::from_le_bytes(tail[n - 2..].try_into().unwrap()));
            first | (last << ((n - 2) * 8))
        } else {
            u64::from(tail[0])
        }
    }
}

// At most two data words plus the length tag. Keep their exact NH key
// positions while avoiding the bulk loop's pending-word state.
#[inline(always)]
fn short_confirm(keys: &NameHashKeys, name: &[u8]) -> u64 {
    let len = name.len();
    debug_assert!(len < 16);
    let first = if len >= 8 {
        // SAFETY: the branch proves the first complete word is in bounds.
        u64::from_le(unsafe { name.as_ptr().cast::<u64>().read_unaligned() })
    } else if len != 0 {
        load_partial_word(name, 0)
    } else {
        0
    };
    let second = if len <= 8 {
        len as u64
    } else {
        load_partial_word(name, 8)
    };
    let mut acc = (first.wrapping_add(keys.0[0]) as u128)
        .wrapping_mul(second.wrapping_add(keys.0[1]) as u128);
    if len > 8 {
        acc = acc.wrapping_add(
            ((len as u64).wrapping_add(keys.0[2]) as u128).wrapping_mul(keys.0[3] as u128),
        );
    }
    (acc as u64) ^ ((acc >> 64) as u64)
}

/// `c_str_hash` plus the keyed identity hash (`name_confirm`). Names longer
/// than one NH chunk (8KB) fall back to `name_confirm`'s recursive path — the
/// confirm value must be bit-identical because probe-time equality compares
/// values from both producers.
///
/// Always inlined: archive-member scanning calls this once per global symbol,
/// and the out-of-line call costs about as much as hashing a short C name.
/// PGO inlined it only in some trainings, which moved the musl static link
/// by about 6% between otherwise equal profiles.
#[inline(always)]
pub fn c_str_hash2<'a>(keys: &NameHashKeys, strtab: &'a [u8], offset: u32) -> (&'a [u8], u64, u64) {
    let offset = offset as usize;
    if offset >= strtab.len() {
        return (b"", name_hash_finish(0, 0), name_confirm(keys, b""));
    }
    let rest = &strtab[offset..];
    // Find the length first (SIMD), then run the keyed lane with no per-word
    // NUL tests. The deterministic route value samples three words after the
    // length is known instead of multiplying every word a second time.
    let len = nul_len(rest);
    let name = &rest[..len];
    let confirm = if len < 16 {
        short_confirm(keys, name)
    } else if len <= NH_CHUNK_WORDS * 8 {
        // The length check proves every complete pair indexes `keys`; keep
        // that invariant outside the hot loop instead of rechecking it for
        // each 16 bytes. Over-limit names discard this state and use the
        // recursive producer below, so do not walk them twice.
        let mut acc: u128 = 0;
        let mut wi = 0usize;
        let mut pending: Option<u64> = None;
        let mut i = 0;
        unsafe {
            let p = rest.as_ptr();
            // SAFETY: each 32/16-byte guard bounds all word loads; the
            // chunk-size bound keeps the corresponding key indices in range.
            if len >= 16 {
                let mut alternate = 0u128;
                while i + 32 <= len {
                    let w0 = u64::from_le(p.add(i).cast::<u64>().read_unaligned());
                    let w1 = u64::from_le(p.add(i + 8).cast::<u64>().read_unaligned());
                    let a = w0.wrapping_add(*keys.0.get_unchecked(wi));
                    let b = w1.wrapping_add(*keys.0.get_unchecked(wi + 1));
                    acc = acc.wrapping_add((a as u128).wrapping_mul(b as u128));
                    let w0 = u64::from_le(p.add(i + 16).cast::<u64>().read_unaligned());
                    let w1 = u64::from_le(p.add(i + 24).cast::<u64>().read_unaligned());
                    let a = w0.wrapping_add(*keys.0.get_unchecked(wi + 2));
                    let b = w1.wrapping_add(*keys.0.get_unchecked(wi + 3));
                    alternate = alternate.wrapping_add((a as u128).wrapping_mul(b as u128));
                    wi += 4;
                    i += 32;
                }
                acc = acc.wrapping_add(alternate);
                if i + 16 <= len {
                    let w0 = u64::from_le(p.add(i).cast::<u64>().read_unaligned());
                    let w1 = u64::from_le(p.add(i + 8).cast::<u64>().read_unaligned());
                    let a = w0.wrapping_add(*keys.0.get_unchecked(wi));
                    let b = w1.wrapping_add(*keys.0.get_unchecked(wi + 1));
                    acc = acc.wrapping_add((a as u128).wrapping_mul(b as u128));
                    wi += 2;
                    i += 16;
                }
            }
            // SAFETY: `i + 8 <= len <= rest.len()` bounds the read.
            if i + 8 <= len {
                let x = u64::from_le(p.add(i).cast::<u64>().read_unaligned());
                nh_push(x, &mut wi, &mut pending, &mut acc, keys);
                i += 8;
            }
            if i < len {
                nh_push(
                    load_partial_word(name, i),
                    &mut wi,
                    &mut pending,
                    &mut acc,
                    keys,
                );
            }
        }
        nh_push(len as u64, &mut wi, &mut pending, &mut acc, keys);
        if pending.is_some() {
            nh_push(0, &mut wi, &mut pending, &mut acc, keys);
        }
        (acc as u64) ^ ((acc >> 64) as u64)
    } else {
        name_confirm(keys, name)
    };
    (name, name_route_hash(name), confirm)
}

/// Route sample of an in-hand name slice, identical to what `c_str_hash`
/// returns for the same bytes. For the rare non-strtab names — --wrap
/// renames, --defsym, linker-defined symbols.
pub fn name_bytes_hash(name: &[u8]) -> u64 {
    name_route_hash(name)
}

// --- Keyed confirmation hash for symbol-name identity. ---------------------
//
// Every hash table keyed on symbol names uses the keyed lane below for bucket
// placement and identity. Confirming with memcmp is a full pass over the name,
// and on a large C++ link almost every confirmation of a ~100-byte mangled
// name is a true match. Confirming with the deterministic route sample alone would be
// unsound: it deliberately reads only three words, so colliding names are
// trivial to construct and a collision would mean silent misresolution.
//
// This lane closes that gap: an NH universal hash (the UMAC/VMAC core —
// one widening 64x64 multiply per 16 bytes) under a key drawn fresh per
// process. For ANY two distinct names, over the key draw, the probability
// their confirm values collide is ~2^-63 (NH's 2^-64 almost-universality
// plus the 128->64 fold) — an attacker without the key cannot do better
// than that by construction. Tables also compare length, and sharded tables
// independently require the same deterministic route, but soundness and
// adversarial resistance do not assume those public bits are independent.
// Names never contain NUL, the padded word stream appends the byte length, and
// different word counts engage fresh key words, so distinct names map to
// distinct NH message vectors.
//
// The ROUTING sample stays keyless and deterministic on purpose: shard
// assignment decides interning order and thus output symbol order, and a
// random key there would make builds non-reproducible. The confirm lane's
// random bucket layout is never iterated and only answers "are these equal",
// so outputs remain reproducible (up to the collision bound).
const NH_CHUNK_WORDS: usize = 1024; // 8KB of name per NH level
pub const NH_KEY_WORDS: usize = NH_CHUNK_WORDS + 2;

/// Per-link key material for the symbol-name confirmation hash.
///
/// Keeping the keys behind a distinct type makes it impossible to hash a
/// name without naming the link whose cache and resolution tables own that
/// hash. The wrapper is transparent to the hot hashing loops.
pub struct NameHashKeys([u64; NH_KEY_WORDS]);

impl NameHashKeys {
    pub fn words(&self) -> &[u64; NH_KEY_WORDS] {
        &self.0
    }
}

/// Lazily initialized name-hash state owned by one link.
///
/// A cache may install its persisted keys before the first symbol is parsed.
/// Otherwise `keys` draws fresh process entropy on first use. Independent
/// links therefore cannot accidentally inherit each other's cache identity.
#[derive(Default)]
pub struct NameHashContext {
    keys: std::sync::OnceLock<Box<NameHashKeys>>,
}

impl NameHashContext {
    /// Install key material read from this link's warm-relink cache. Returns
    /// false only when this context was already initialized with different
    /// keys.
    pub fn install(&self, keys: &[u64; NH_KEY_WORDS]) -> bool {
        self.keys.set(Box::new(NameHashKeys(*keys))).is_ok()
            || self
                .keys
                .get()
                .is_some_and(|current| current.words() == keys)
    }

    pub fn keys(&self) -> &NameHashKeys {
        self.keys
            .get_or_init(|| Box::new(NameHashKeys(generate_nh_keys(self as *const _ as u64))))
    }
}

/// Fill `bytes` at `buf` with kernel entropy. False if the OS declined, which
/// puts the caller on its own weaker fallback.
fn os_random(buf: *mut libc::c_void, bytes: usize) -> bool {
    #[cfg(target_os = "linux")]
    {
        unsafe { libc::getrandom(buf.cast(), bytes, 0) == bytes as isize }
    }
    // Darwin has no getrandom(2). getentropy(2) is the equivalent, capped at
    // 256 bytes per call — far above the key size, but chunked so the cap can
    // never silently truncate if NH_KEY_WORDS grows.
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let mut done = 0usize;
        while done < bytes {
            let n = (bytes - done).min(256);
            if unsafe { libc::getentropy(buf.cast::<u8>().add(done).cast(), n) } != 0 {
                return false;
            }
            done += n;
        }
        true
    }
    #[cfg(windows)]
    {
        // SAFETY: the caller supplies a live writable region of `bytes`
        // bytes. `getrandom` delegates to the Windows system RNG.
        let out = unsafe { std::slice::from_raw_parts_mut(buf.cast::<u8>(), bytes) };
        getrandom::fill(out).is_ok()
    }
}

/// Stable stat identity used by both cold input loading and the warm-relink
/// cache. Platform-specific implementations are compile-time selected so the
/// established Unix hot path remains unchanged.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetadataIdentity {
    pub size: u64,
    pub mtime_ns: u64,
    pub inode: u64,
    pub device: u64,
}

const _: [(); 32] = [(); std::mem::size_of::<MetadataIdentity>()];

#[cfg(unix)]
pub fn metadata_identity(md: &std::fs::Metadata) -> MetadataIdentity {
    use std::os::unix::fs::MetadataExt;
    let mtime_ns = (md.mtime() as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(md.mtime_nsec() as u64);
    MetadataIdentity {
        size: md.len(),
        mtime_ns,
        inode: md.ino(),
        device: md.dev(),
    }
}

/// A file's status-change time (ctime) in nanoseconds: what an in-place
/// write that restores the mtime (`touch -r`, `cp -p`) still moves. Windows
/// metadata carries none, so there it is zero and checks fall back to the
/// rest of the identity.
#[cfg(unix)]
pub fn change_time_ns(md: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    (md.ctime() as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(md.ctime_nsec() as u64)
}

#[cfg(windows)]
pub fn change_time_ns(_md: &std::fs::Metadata) -> u64 {
    0
}

#[cfg(windows)]
pub fn metadata_identity(md: &std::fs::Metadata) -> MetadataIdentity {
    use std::os::windows::fs::MetadataExt;
    MetadataIdentity {
        size: md.len(),
        mtime_ns: md.last_write_time().wrapping_mul(100),
        // Keep this cheap: the unchanged-input sweep uses metadata only.
        // Race-sensitive proofs upgrade to the by-handle identity below.
        inode: md.creation_time(),
        device: md.file_attributes() as u64,
    }
}

/// The timestamps a relink cache records for an input: its mtime, and a
/// stamp of what replacing it at the same size and mtime still changes (a
/// file renamed into place has a new inode; any write, even one restoring
/// the mtime as `cp -p` does, moves the ctime). A differing stamp sends the
/// input to the content check rather than counting it unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteTime {
    pub mtime_ns: u64,
    pub stamp: u32,
}

#[cfg(unix)]
pub fn note_time(md: &std::fs::Metadata) -> NoteTime {
    use std::os::unix::fs::MetadataExt;
    let ctime_ns = (md.ctime() as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(md.ctime_nsec() as u64);
    NoteTime {
        mtime_ns: metadata_identity(md).mtime_ns,
        stamp: fold_stamp(md.ino(), ctime_ns),
    }
}

/// Windows has no ctime: a replacement shows as a new creation time.
#[cfg(windows)]
pub fn note_time(md: &std::fs::Metadata) -> NoteTime {
    use std::os::windows::fs::MetadataExt;
    NoteTime {
        mtime_ns: metadata_identity(md).mtime_ns,
        stamp: fold_stamp(md.creation_time(), 0),
    }
}

/// A file's size and the times a relink cache records, by path. Windows
/// opens a file to stat it, which links of tens of thousands of inputs
/// feel; its attributes by path need no handle. None for what that cannot
/// read as the file itself (a directory, a reparse point): the caller stats
/// it instead.
#[cfg(windows)]
pub fn path_note_time(path: &std::path::Path) -> Option<(u64, NoteTime)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesExW,
        GetFileExInfoStandard, WIN32_FILE_ATTRIBUTE_DATA,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: an all-zero WIN32_FILE_ATTRIBUTE_DATA is valid plain data.
    let mut data: WIN32_FILE_ATTRIBUTE_DATA = unsafe { std::mem::zeroed() };
    // SAFETY: `wide` is NUL-terminated and `data` is the standard level's
    // output structure.
    let read = unsafe {
        GetFileAttributesExW(wide.as_ptr(), GetFileExInfoStandard, (&raw mut data).cast())
    };
    if read == 0
        || data.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return None;
    }
    let ticks = |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
    let size = (u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow);
    // As `metadata_identity` and `note_time` read the same times.
    Some((
        size,
        NoteTime {
            mtime_ns: ticks(data.ftLastWriteTime).wrapping_mul(100),
            stamp: fold_stamp(ticks(data.ftCreationTime), 0),
        },
    ))
}

#[cfg(not(windows))]
pub fn path_note_time(path: &std::path::Path) -> Option<(u64, NoteTime)> {
    let metadata = std::fs::metadata(path).ok()?;
    Some((metadata.len(), note_time(&metadata)))
}

/// Whether a file stat-ed just now changed within a timestamp tick of the
/// stat: it could change again, at the same size, without moving its times
/// (git's "racily clean" index entries). A relink cache records its stamp as
/// zero, which sends it to the content check next time.
pub fn changed_recently(md: &std::fs::Metadata) -> bool {
    changed_at(md).is_none_or(|changed| racy_at(changed, std::time::SystemTime::now()))
}

/// Whether a file whose change time reads `changed` may still change, at
/// `now`, without moving it. A filesystem with coarse timestamps (FAT's two
/// seconds, whole seconds on HFS+ or 128-byte ext4 inodes) truncates them: a
/// rewrite later in the same tick reads the same. Such a time shows its tick
/// in its trailing zeros, which a nanosecond clock almost never writes.
pub fn racy_at(changed: std::time::SystemTime, now: std::time::SystemTime) -> bool {
    /// Wider than a kernel timestamp tick (a jiffy, up to 10 ms).
    const RACY: std::time::Duration = std::time::Duration::from_millis(25);
    let since = changed.duration_since(std::time::UNIX_EPOCH);
    let tick = timestamp_tick(since.unwrap_or_default());
    now.duration_since(changed)
        .map_or(true, |age| age < tick + RACY)
}

/// The filesystem timestamp tick a time `since` the epoch shows in its
/// trailing zeros (see `racy_at`): zero for a nanosecond time.
pub fn timestamp_tick(since: std::time::Duration) -> std::time::Duration {
    use std::time::Duration;
    match since.subsec_nanos() {
        0 if since.as_secs().is_multiple_of(2) => Duration::from_secs(2),
        0 => Duration::from_secs(1),
        nanos if nanos.is_multiple_of(10_000_000) => Duration::from_millis(10),
        _ => Duration::ZERO,
    }
}

#[cfg(unix)]
fn changed_at(md: &std::fs::Metadata) -> Option<std::time::SystemTime> {
    use std::os::unix::fs::MetadataExt;
    let seconds = u64::try_from(md.ctime()).ok()?;
    let nanos = u32::try_from(md.ctime_nsec()).ok()?;
    std::time::UNIX_EPOCH.checked_add(std::time::Duration::new(seconds, nanos))
}

#[cfg(windows)]
fn changed_at(md: &std::fs::Metadata) -> Option<std::time::SystemTime> {
    md.modified().ok()
}

fn fold_stamp(a: u64, b: u64) -> u32 {
    let mixed = (a ^ b.rotate_left(29)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (mixed >> 32) as u32
}

/// Strong by-handle identity for race-sensitive cache proofs. The ordinary
/// metadata helper above stays cheap for mtime-only input bookkeeping.
#[cfg(windows)]
pub fn file_identity(file: &std::fs::File, md: &std::fs::Metadata) -> Option<MetadataIdentity> {
    let identity = windows_file_identity(file)?;
    Some(MetadataIdentity {
        size: md.len(),
        mtime_ns: metadata_identity(md).mtime_ns,
        inode: identity.inode,
        device: identity.device,
    })
}

/// Identity and link count from one open Windows file handle. Shared by input
/// cache proofs and output replacement, which must agree on file identity.
#[cfg(windows)]
pub struct WindowsFileIdentity {
    pub inode: u64,
    pub device: u64,
    pub links: u32,
}

#[cfg(windows)]
pub fn windows_file_identity(file: &std::fs::File) -> Option<WindowsFileIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: File owns a live handle and the output record is writable for
    // the duration of this synchronous query. No handle ownership transfers.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut information) } == 0 {
        return None;
    }
    let file_index = ((information.nFileIndexHigh as u64) << 32) | information.nFileIndexLow as u64;
    Some(WindowsFileIdentity {
        inode: file_index,
        device: information.dwVolumeSerialNumber as u64,
        links: information.nNumberOfLinks,
    })
}

fn generate_nh_keys(context_address: u64) -> [u64; NH_KEY_WORDS] {
    let mut keys = [0u64; NH_KEY_WORDS];
    let bytes = std::mem::size_of_val(&keys);
    if !os_random(keys.as_mut_ptr().cast(), bytes) {
        // Fallback entropy (containers without getrandom): ASLR + time.
        // Weaker, but the scheme degrades toward "hard to predict", never
        // toward wrong linking — equality still requires the length to
        // agree, and sharded tables also require the deterministic route.
        let t = std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut x = (t as u64) ^ context_address.rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15;
        for word in &mut keys {
            // splitmix64
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *word = z ^ (z >> 31);
        }
    }
    keys
}

/// One NH word step: pair the word (⊞ its key word) with the previous
/// unpaired one and accumulate the widening product, or hold it as the
/// pending half of the next pair. Shared by `nh_chunk` and the direct
/// `c_str_hash2` so their accumulation is the same code, not two copies
/// that must be kept bit-identical by hand.
#[inline]
fn nh_push(w: u64, wi: &mut usize, pending: &mut Option<u64>, acc: &mut u128, keys: &NameHashKeys) {
    match pending.take() {
        None => *pending = Some(w.wrapping_add(keys.0[*wi])),
        Some(a) => {
            let b = w.wrapping_add(keys.0[*wi]);
            *acc = acc.wrapping_add((a as u128).wrapping_mul(b as u128));
        }
    }
    *wi += 1;
}

/// NH over one <= NH_CHUNK_WORDS chunk of 8-byte LE words (the final
/// partial word zero-padded), with `tag` appended as one more word. One
/// widening multiply per word pair, summed mod 2^128.
fn nh_chunk(bytes: &[u8], keys: &NameHashKeys, tag: u64) -> u128 {
    debug_assert!(bytes.len() <= NH_CHUNK_WORDS * 8);
    let mut acc: u128 = 0;
    let mut wi = 0usize; // word index (key position)
    let mut i = 0usize;
    unsafe {
        let p = bytes.as_ptr();
        while i + 16 <= bytes.len() {
            // SAFETY: i + 16 <= len bounds both reads. NH consumes pairs,
            // so keep the pair together instead of representing its midpoint
            // with an Option on every word.
            let w0 = u64::from_le(p.add(i).cast::<u64>().read_unaligned());
            let w1 = u64::from_le(p.add(i + 8).cast::<u64>().read_unaligned());
            let a = w0.wrapping_add(keys.0[wi]);
            let b = w1.wrapping_add(keys.0[wi + 1]);
            acc = acc.wrapping_add((a as u128).wrapping_mul(b as u128));
            wi += 2;
            i += 16;
        }
    }

    // The final 0..15 bytes are not a bulk pair. Keep the compact shared tail
    // for them; short C names should not pay for a branchy pair synthesizer.
    let mut pending: Option<u64> = None;
    unsafe {
        if i + 8 <= bytes.len() {
            // SAFETY: the guard bounds the read.
            let w = u64::from_le(bytes.as_ptr().add(i).cast::<u64>().read_unaligned());
            nh_push(w, &mut wi, &mut pending, &mut acc, keys);
            i += 8;
        }
    }
    if i < bytes.len() {
        let x = load_partial_word(bytes, i);
        nh_push(x, &mut wi, &mut pending, &mut acc, keys);
    }
    nh_push(tag, &mut wi, &mut pending, &mut acc, keys);
    if pending.is_some() {
        nh_push(0, &mut wi, &mut pending, &mut acc, keys);
    }
    acc
}

/// Keyed confirmation hash of a symbol name. Names longer than one NH
/// chunk (8KB — pathological template instantiations) hash chunkwise and
/// then hash the chunk digests, recursively; each level folds its level
/// number into the appended tag so levels cannot alias.
pub fn name_confirm(keys: &NameHashKeys, name: &[u8]) -> u64 {
    if name.len() < 16 {
        return short_confirm(keys, name);
    }
    const CHUNK: usize = NH_CHUNK_WORDS * 8;
    fn digests(bytes: &[u8], keys: &NameHashKeys, tag: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 * bytes.len().div_ceil(CHUNK));
        for chunk in bytes.chunks(CHUNK) {
            out.extend_from_slice(&nh_chunk(chunk, keys, tag).to_le_bytes());
        }
        out
    }
    let len = name.len() as u64;
    let acc128 = if name.len() <= CHUNK {
        nh_chunk(name, keys, len)
    } else {
        let mut cur = digests(name, keys, len);
        let mut level = 1u64;
        loop {
            let tag = len | (level << 56);
            if cur.len() <= CHUNK {
                break nh_chunk(&cur, keys, tag);
            }
            cur = digests(&cur, keys, tag);
            level += 1;
        }
    };
    (acc128 as u64) ^ ((acc128 >> 64) as u64)
}

/// The name a link gives an input whose path changes on every link. rustc
/// writes `symbols.o` into a fresh `rustcXXXXXX` directory each time, which
/// is named `rustc`; and since Rust 1.86 its object files carry a random
/// per-invocation component, `crate.cgu.XXXXXXX.rcgu.o`, which is dropped.
/// Other paths are their own names.
pub fn stable_input_name(path: &str) -> std::borrow::Cow<'_, str> {
    let file_at = path.rfind(['/', '\\']).map_or(0, |at| at + 1);
    let (directory, file) = path.split_at(file_at);
    let file = bald_rustc_unit_name::unit_name(file);
    let parent = directory.strip_suffix(['/', '\\']).unwrap_or(directory);
    let start = parent.rfind(['/', '\\']).map_or(0, |at| at + 1);
    let random = !parent.is_empty()
        && parent[start..]
            .strip_prefix("rustc")
            .is_some_and(|tail| tail.len() == 6 && tail.bytes().all(|b| b.is_ascii_alphanumeric()));
    match (random, file) {
        (true, file) => format!(
            "{}rustc{}{file}",
            &path[..start],
            &directory[parent.len()..]
        )
        .into(),
        (false, std::borrow::Cow::Owned(file)) => format!("{directory}{file}").into(),
        (false, std::borrow::Cow::Borrowed(_)) => path.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_producers_agree_at_word_and_slice_boundaries() {
        for seed in [0, 1, 0x9e37_79b9_7f4a_7c15, u64::MAX] {
            let keys = NameHashKeys(std::array::from_fn(|i| {
                seed.wrapping_add((i as u64).wrapping_mul(0xd6e8_feb8_6659_fd93))
            }));
            for len in 0..=40 {
                let name: Vec<u8> = (0..len)
                    .map(|i| ((i * 73 + len * 11) % 255 + 1) as u8)
                    .collect();
                let expected = (
                    name.as_slice(),
                    name_bytes_hash(&name),
                    name_confirm(&keys, &name),
                );
                for offset in 0..16 {
                    let mut table = vec![0x55; offset];
                    table.extend_from_slice(&name);
                    // Synthetic slices need not have a terminating NUL. No
                    // short load may depend on memory beyond the slice.
                    assert_eq!(c_str_hash2(&keys, &table, offset as u32), expected);
                    table.push(0);
                    let nul_end = table.len();
                    table.extend(std::iter::repeat_n(0xa5, 16));
                    for end in nul_end..=table.len() {
                        assert_eq!(c_str_hash2(&keys, &table[..end], offset as u32), expected);
                    }
                }
            }
            for len in [63, 64, 65, 8_191, 8_192, 8_193, 16_384, 16_385] {
                let mut name = vec![b'x'; len];
                name[len / 2] = 0xfe;
                let mut table = name.clone();
                table.push(0);
                assert_eq!(
                    c_str_hash2(&keys, &table, 0),
                    (
                        name.as_slice(),
                        name_bytes_hash(&name),
                        name_confirm(&keys, &name)
                    ),
                );
            }
            let empty = (
                b"".as_slice(),
                name_bytes_hash(b""),
                name_confirm(&keys, b""),
            );
            for offset in [0, 1, u32::MAX] {
                assert_eq!(c_str_hash2(&keys, &[], offset), empty);
            }
            assert_eq!(c_str_hash2(&keys, b"abc", 3), empty);
            assert_eq!(c_str_hash2(&keys, b"abc", u32::MAX), empty);
        }
    }

    // xorshift so the test needs no dev-dependencies; coverage matters more
    // than the quality of the randomness here.
    fn rng(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    /// The combined metadata producer must agree with the two separate
    /// producers (`c_str_hash` for routing, `name_confirm` for keyed identity)
    /// for every name length — probe-time equality
    /// compares values from both, so any divergence is silent misresolution.
    #[test]
    fn combined_metadata_matches_separate_lanes() {
        let context = NameHashContext::default();
        let keys = context.keys();
        let mut state = 0x1234_5678_9abc_def0u64;
        // Every length through several NH pair/word/chunk boundaries, the 8KB
        // chunk edge (8185..8200 crosses the recursive fallback), and a deep
        // multi-chunk name.
        let lengths: Vec<usize> = (0..64)
            .chain([100, 255, 1000, 4095, 4096, 4097])
            .chain(8185..8200)
            .chain([16384, 40000])
            .collect();
        for &len in &lengths {
            for pad in [1usize, 9] {
                // strtab = [prefix byte][name][NUL][pad garbage] so reads are
                // exercised both mid-buffer and near the end (pad=1: the NUL
                // is the final byte, forcing the scalar tail).
                let mut strtab = vec![0xA5u8; 1 + len + pad];
                for b in &mut strtab[1..1 + len] {
                    *b = (rng(&mut state) % 255) as u8 + 1; // non-NUL
                }
                strtab[1 + len] = 0;
                let (name, h, c) = c_str_hash2(keys, &strtab, 1);
                let (name1, h1) = c_str_hash(&strtab, 1);
                assert_eq!(name, name1);
                assert_eq!(name.len(), len);
                assert_eq!(h, h1, "routing lane diverged at len {len} pad {pad}");
                assert_eq!(
                    c,
                    name_confirm(keys, name),
                    "confirm lane diverged at len {len} pad {pad}"
                );
                assert_eq!(h, name_bytes_hash(name));
            }
        }
        // Degenerate offsets: empty name, offset at/past the end.
        let strtab = b"\0abc\0";
        assert_eq!(
            c_str_hash2(keys, strtab, 0),
            (&b""[..], c_str_hash(strtab, 0).1, name_confirm(keys, b""))
        );
        assert_eq!(c_str_hash2(keys, strtab, 5).2, name_confirm(keys, b""));
        assert_eq!(c_str_hash2(keys, strtab, 9).2, name_confirm(keys, b""));
        // Unterminated name running to the end of the strtab.
        let strtab = b"xhello";
        let (name, h, c) = c_str_hash2(keys, strtab, 1);
        assert_eq!(name, b"hello");
        assert_eq!(h, c_str_hash(strtab, 1).1);
        assert_eq!(c, name_confirm(keys, b"hello"));
    }

    #[test]
    fn route_collision_keeps_distinct_keyed_identity() {
        let context = NameHashContext::default();
        let keys = context.keys();
        // The route deliberately samples [0..8], [36..44], and [72..80].
        // A difference elsewhere must be allowed to collide there while the
        // keyed identity lane still distinguishes the two symbol names.
        let a = [b'x'; 80];
        let mut b = a;
        b[16] = b'y';
        assert_eq!(name_bytes_hash(&a), name_bytes_hash(&b));
        assert_ne!(name_confirm(keys, &a), name_confirm(keys, &b));
    }

    #[test]
    fn key_installation_is_scoped_to_one_context() {
        let first_words = [1; NH_KEY_WORDS];
        let second_words = [2; NH_KEY_WORDS];
        let first = NameHashContext::default();
        let second = NameHashContext::default();

        assert!(first.install(&first_words));
        assert!(second.install(&second_words));
        assert_eq!(first.keys().words(), &first_words);
        assert_eq!(second.keys().words(), &second_words);
        assert!(!first.install(&second_words));
    }
}
