//! Advisory identities of the last cold invocation, never reuse proofs.
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
const RECORD_LEN: usize = 32;
const HEADER_LEN: usize = 40;
const MAX_LEN: usize = HEADER_LEN + RECORD_LEN * 65536;
const MAGIC: &[u8; 8] = b"BALDRSI3";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Record {
    path: u64,
    pub size: u64,
    pub time: bald_input_name::NoteTime,
    pub sample_hash: u64,
}
impl Record {
    pub fn new(path: &str, size: u64, time: bald_input_name::NoteTime) -> Self {
        let mut hash = DefaultHasher::new();
        path.hash(&mut hash);
        Self {
            path: hash.finish(),
            size,
            time,
            sample_hash: 0,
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
    let mut data = Vec::with_capacity(HEADER_LEN + records.len() * RECORD_LEN);
    data.extend_from_slice(MAGIC);
    data.extend_from_slice(&(records.len() as u64).to_le_bytes());
    data.extend_from_slice(&identity.to_le_bytes());
    let (index, hash) = records
        .iter()
        .enumerate()
        .find(|(_, record)| record.sample_hash != 0)
        .map_or((u64::MAX, 0), |(i, record)| (i as u64, record.sample_hash));
    data.extend_from_slice(&index.to_le_bytes());
    data.extend_from_slice(&hash.to_le_bytes());
    for record in records {
        for word in [
            record.path,
            record.size,
            record.time.mtime_ns,
            u64::from(record.time.stamp),
        ] {
            data.extend_from_slice(&word.to_le_bytes());
        }
    }
    Some(data)
}
pub(super) fn output_identity(path: &Path) -> Option<u64> {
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
/// Rebind only the output timestamp of a proven null. The caller captures
/// both identities before release and verifies the policy's original scope.
pub(super) fn rebind(history: &Path, expected: u64, before: u64, after: u64) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    bald_input_cache_io::open_regular(&path(history), false)
        .ok()?
        .take((MAX_LEN + 1) as u64)
        .read_to_end(&mut data)
        .ok()?;
    if expected == 0
        || data.len() < HEADER_LEN
        || data.get(..8)? != MAGIC
        || checksum(&data) != expected
    {
        return None;
    }
    let count = usize::try_from(u64::from_le_bytes(data.get(8..16)?.try_into().ok()?)).ok()?;
    if !(129..=65536).contains(&count)
        || data.len() != HEADER_LEN + count * RECORD_LEN
        || u64::from_le_bytes(data.get(16..24)?.try_into().ok()?) != before
    {
        return None;
    }
    data[16..24].copy_from_slice(&after.to_le_bytes());
    Some(data)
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
    let mut data = Vec::with_capacity(HEADER_LEN + count * RECORD_LEN + 1);
    std::fs::File::open(path(history))
        .ok()?
        .take((MAX_LEN + 1) as u64)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() != HEADER_LEN + count * RECORD_LEN
        || data.get(..8)? != MAGIC
        || checksum(&data) != expected
    {
        return None;
    }
    let word = |offset: usize| u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
    if word(8) != count as u64 || word(16) != output_identity(output)? {
        return None;
    }
    let sampled = word(24);
    let hash = word(32);
    if (hash == 0 && sampled != u64::MAX) || (hash != 0 && sampled >= count as u64) {
        return None;
    }
    (0..count)
        .map(|i| {
            Some(Record {
                path: word(HEADER_LEN + i * RECORD_LEN),
                size: word(HEADER_LEN + 8 + i * RECORD_LEN),
                time: bald_input_name::NoteTime {
                    mtime_ns: word(HEADER_LEN + 16 + i * RECORD_LEN),
                    stamp: u32::try_from(word(HEADER_LEN + 24 + i * RECORD_LEN)).ok()?,
                },
                sample_hash: if i as u64 == sampled { hash } else { 0 },
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{HEADER_LEN, Record, checksum, encode, output_identity, path, read, rebind};
    use bald_input_name::NoteTime;

    #[test]
    fn summary_preserves_metadata_and_the_bounded_content_sample() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("out");
        std::fs::write(&output, b"output").unwrap();
        let file = std::fs::File::open(&output).unwrap();
        file.set_modified(
            std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_001, 123_456_789),
        )
        .unwrap();
        let records: Vec<_> = (0..129)
            .map(|i| {
                let mut record = Record::new(
                    &format!("{i}.o"),
                    1024 + i,
                    NoteTime {
                        mtime_ns: 456 + i,
                        stamp: i as u32 + 1,
                    },
                );
                if i == 3 {
                    record.sample_hash = 789;
                }
                record
            })
            .collect();
        let data = encode(&records, &output).unwrap();
        let history = dir.path().join("policy");
        std::fs::write(path(&history), &data).unwrap();
        assert_eq!(
            read(&history, checksum(&data), records.len(), &output),
            Some(records.clone())
        );
        // Even with a matching checksum, invalid optional-sample indices and
        // stamps, and the old wire format, must fall back to preparing.
        for (at, bytes) in [
            (24, 129u64.to_le_bytes()),
            (HEADER_LEN + 24, (1u64 << 40).to_le_bytes()),
            (0, *b"BALDRSI2"),
        ] {
            let mut bad = data.clone();
            bad[at..at + 8].copy_from_slice(&bytes);
            std::fs::write(path(&history), &bad).unwrap();
            assert!(read(&history, checksum(&bad), 129, &output).is_none());
        }
        std::fs::write(path(&history), &data).unwrap();
        let before = output_identity(&output).unwrap();
        std::fs::write(&output, b"a different output").unwrap();
        assert!(read(&history, checksum(&data), 129, &output).is_none());
        let after = output_identity(&output).unwrap();
        assert!(rebind(&history, checksum(&data), before ^ 1, after).is_none());
        assert!(rebind(&history, checksum(&data) ^ 1, before, after).is_none());
        let rebound = rebind(&history, checksum(&data), before, after).unwrap();
        std::fs::write(path(&history), &rebound).unwrap();
        assert_eq!(
            read(&history, checksum(&rebound), 129, &output),
            Some(records)
        );
        assert!(read(&history, checksum(&data), 129, &output).is_none());
    }
}
