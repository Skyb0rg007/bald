//! Advisory identities of the last cold invocation, never reuse proofs.
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
const MAX_LEN: usize = 24 + 16 * 65536;
const MAGIC: &[u8; 8] = b"BALDRSI2";
#[derive(Clone, Copy)]
pub(super) struct Record {
    path: u64,
    pub size: u64,
}
impl Record {
    pub fn new(path: &str, size: u64) -> Self {
        let mut hash = DefaultHasher::new();
        path.hash(&mut hash);
        Self {
            path: hash.finish(),
            size,
        }
    }
    pub fn matches_path(self, other: Self) -> bool {
        self.path == other.path
    }
}
pub(super) fn path(history: &Path) -> PathBuf {
    let mut name = history.as_os_str().to_os_string();
    name.push(".inputs");
    PathBuf::from(name)
}
pub(super) fn encode(records: &[Record], output: &Path) -> Option<Vec<u8>> {
    let identity = output_identity(output)?;
    let mut data = Vec::with_capacity(24 + records.len() * 16);
    data.extend_from_slice(MAGIC);
    data.extend_from_slice(&(records.len() as u64).to_le_bytes());
    data.extend_from_slice(&identity.to_le_bytes());
    for record in records {
        for word in [record.path, record.size] {
            data.extend_from_slice(&word.to_le_bytes());
        }
    }
    Some(data)
}
fn output_identity(path: &Path) -> Option<u64> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let time = bald_input_name::note_time(&metadata);
    if !bald_input_name::timestamp_tick(std::time::Duration::from_nanos(time.mtime_ns)).is_zero() {
        return None;
    }
    let mut hash = DefaultHasher::new();
    (metadata.len(), time.mtime_ns, time.stamp).hash(&mut hash);
    Some(hash.finish())
}
pub(super) fn checksum(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf29ce484222325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    })
}
pub(super) fn read(
    history: &Path,
    expected: u64,
    count: usize,
    output: &Path,
) -> Option<Vec<Record>> {
    if expected == 0 || !(129..=65536).contains(&count) {
        return None;
    }
    let mut data = Vec::with_capacity(24 + count * 16 + 1);
    std::fs::File::open(path(history))
        .ok()?
        .take((MAX_LEN + 1) as u64)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() != 24 + count * 16 || data.get(..8)? != MAGIC || checksum(&data) != expected {
        return None;
    }
    let word = |offset: usize| u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
    if word(8) != count as u64 || word(16) != output_identity(output)? {
        return None;
    }
    Some(
        (0..count)
            .map(|i| Record {
                path: word(24 + i * 16),
                size: word(32 + i * 16),
            })
            .collect(),
    )
}
