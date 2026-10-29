//! Bounded, atomic side-output records and proofs of their published identities.
use bald_input_cache_io::stat_path;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Record published paths, including ctime so replacing or restoring a file
/// cannot make a different side output pass an old proof.
pub fn output_proof(paths: &[PathBuf]) -> Option<Vec<u8>> {
    Some(SideOutputs::read(paths)?.proof())
}

/// Identities a patch read and verified. Refresh only outputs it deliberately
/// wrote; an untouched artifact must never be certified after another writer
/// modified it while the patch was being prepared or committed.
pub struct SideOutputs {
    paths: Vec<PathBuf>,
    records: Vec<Vec<u8>>,
}
impl SideOutputs {
    pub fn read(paths: &[PathBuf]) -> Option<Self> {
        Some(Self {
            paths: paths.to_vec(),
            records: paths
                .iter()
                .map(|p| path_proof(p, false))
                .collect::<Option<_>>()?,
        })
    }
    pub fn proof(&self) -> Vec<u8> {
        let mut bytes = b"BPEOUT\0\x01".to_vec();
        for record in &self.records {
            bytes.extend_from_slice(record);
        }
        bytes
    }
    /// An absence snapshot contains no artifact bytes that need a replay seal.
    pub fn all_missing(&self) -> bool {
        self.records.iter().all(|record| {
            record.get(..4).is_some_and(|length| {
                let length = u32::from_le_bytes(length.try_into().unwrap()) as usize;
                length.checked_add(5) == Some(record.len()) && record.last() == Some(&0)
            })
        })
    }
    /// Compare the recorded identities, allowing only named outputs to differ.
    /// Parse the complete old record so malformed or reordered paths decline.
    pub fn matches_except(&self, old: &[u8], allowed: &[&Path]) -> bool {
        let parse = || -> Option<bool> {
            let mut bytes = old.strip_prefix(b"BPEOUT\0\x01")?;
            for (path, current) in self.paths.iter().zip(&self.records) {
                let before = bytes;
                let len = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
                let name = bytes.get(4..4usize.checked_add(len)?)?;
                if name != path.to_str()?.as_bytes() {
                    return None;
                }
                bytes = bytes.get(4 + len..)?;
                let size = match *bytes.first()? {
                    0 => 1,
                    1 => 41,
                    _ => return None,
                };
                bytes = bytes.get(size..)?;
                let record = before.get(..before.len() - bytes.len())?;
                if record != current && !allowed.contains(&path.as_path()) {
                    return Some(false);
                }
            }
            Some(bytes.is_empty())
        };
        parse() == Some(true)
    }
    /// Refresh a small replayed artifact only when the published bytes are
    /// exactly the payload written, with a stable identity across the read.
    pub fn refresh_bytes(&mut self, path: &Path, expected: &[u8]) -> bool {
        let Some(index) = self.paths.iter().position(|p| p == path) else {
            return false;
        };
        let Some(record) = path_proof(path, true) else {
            return false;
        };
        let matches = || -> Option<bool> {
            let file = bald_input_cache_io::open_regular(path, false).ok()?;
            if file.metadata().ok()?.len() != expected.len() as u64 {
                return Some(false);
            }
            if expected.is_empty() {
                return Some(true);
            }
            // SAFETY: read-only mapping held only while verifying this artifact.
            let bytes = unsafe { memmap2::Mmap::map(&file).ok()? };
            Some(bytes.as_ref() == expected)
        };
        if matches() != Some(true) || path_proof(path, true).as_ref() != Some(&record) {
            return false;
        }
        self.records[index] = record;
        true
    }
    pub fn refresh(&mut self, path: &Path) -> bool {
        let Some(index) = self.paths.iter().position(|p| p == path) else {
            return false;
        };
        let Some(record) = path_proof(path, true) else {
            return false;
        };
        self.records[index] = record;
        true
    }
}
fn path_proof(path: &Path, required: bool) -> Option<Vec<u8>> {
    let name = path.to_str()?;
    let mut bytes = u32::try_from(name.len()).ok()?.to_le_bytes().to_vec();
    bytes.extend_from_slice(name.as_bytes());
    if let Some((metadata, id)) = stat_path(path) {
        if !metadata.is_file() {
            return None;
        }
        bytes.push(1);
        let ctime_ns = bald_input_name::change_time_ns(&metadata);
        for value in [id.size, id.mtime_ns, id.inode, id.device, ctime_ns] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
    } else if !required && !path.exists() {
        bytes.push(0);
    } else {
        return None;
    }
    Some(bytes)
}

pub fn save_bytes(path: &Path, bytes: &[u8]) -> Option<()> {
    save_with(path, |file| file.write_all(bytes))
}

/// Publish a streamed record atomically, leaving the previous file on error.
pub fn save_with(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Option<()> {
    // Side caches must never make an invalid output path valid. Atomic
    // replacement already fails harmlessly when its parent does not exist.
    bald_atomic_write::replace_with(path, write).ok()
}

pub fn read_bounded(path: &Path, maximum: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let file = bald_input_cache_io::open_regular(path, false).ok()?;
    if file.metadata().ok()?.len() > maximum as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= maximum).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::{SideOutputs, output_proof};
    #[test]
    fn absence_snapshots_distinguish_empty_files_and_nonregular_paths() {
        let directory = tempfile::tempdir().unwrap();
        let paths = [
            directory.path().join("manifest"),
            directory.path().join("map"),
        ];
        let missing = SideOutputs::read(&paths).unwrap();
        assert!(missing.all_missing());
        std::fs::write(&paths[0], b"").unwrap();
        let present = SideOutputs::read(&paths).unwrap();
        assert!(!present.all_missing());
        assert_ne!(present.proof(), missing.proof());
        std::fs::remove_file(&paths[0]).unwrap();
        assert_eq!(SideOutputs::read(&paths).unwrap().proof(), missing.proof());
        std::fs::create_dir(&paths[1]).unwrap();
        assert!(SideOutputs::read(&paths).is_none());
    }
    #[test]
    fn a_failed_stream_does_not_replace_the_previous_record() {
        use std::io::Write;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("record");
        std::fs::write(&path, b"previous").unwrap();
        assert!(
            super::save_with(&path, |file| {
                file.write_all(b"incomplete")?;
                Err(std::io::Error::other("interrupted record"))
            })
            .is_none()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_replayed_map_refresh_cannot_certify_someone_elses_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let map = directory.path().join("map");
        let mut held = SideOutputs::read(std::slice::from_ref(&map)).unwrap();
        let missing = held.proof();
        std::fs::write(&map, b"external map").unwrap();
        assert!(!held.refresh_bytes(&map, b"replayed map"));
        assert_eq!(held.proof(), missing);
        std::fs::write(&map, b"replayed map").unwrap();
        assert!(held.refresh_bytes(&map, b"replayed map"));
        assert_eq!(Some(held.proof()), output_proof(std::slice::from_ref(&map)));
        std::fs::remove_file(&map).unwrap();
        assert!(!held.refresh_bytes(&map, b"replayed map"));
    }

    #[test]
    fn refreshing_a_deliberately_written_output_requires_it_to_exist() {
        let directory = tempfile::tempdir().unwrap();
        let map = directory.path().join("map");
        std::fs::write(&map, b"original map").unwrap();
        let mut held = SideOutputs::read(std::slice::from_ref(&map)).unwrap();
        let original = held.proof();
        std::fs::remove_file(&map).unwrap();
        assert!(!held.refresh(&map));
        assert_eq!(held.proof(), original);
    }

    #[test]
    fn allowing_map_replay_keeps_every_other_side_output_proven() {
        let directory = tempfile::tempdir().unwrap();
        let map = directory.path().join("map");
        let pdb = directory.path().join("pdb");
        std::fs::write(&map, b"original map").unwrap();
        std::fs::write(&pdb, b"original pdb").unwrap();
        let paths = vec![map.clone(), pdb.clone()];
        let original = SideOutputs::read(&paths).unwrap().proof();
        std::fs::remove_file(&map).unwrap();
        let now = SideOutputs::read(&paths).unwrap();
        assert!(now.matches_except(&original, &[&map]));
        assert!(!now.matches_except(&original, &[]));
        assert!(!now.matches_except(&original, &[&pdb]));
        assert!(!now.matches_except(&original[..original.len() - 1], &[&map]));
        let mut trailing = original.clone();
        trailing.push(0);
        assert!(!now.matches_except(&trailing, &[&map]));
        std::fs::write(&pdb, b"unrelated external edit").unwrap();
        assert!(
            !SideOutputs::read(&paths)
                .unwrap()
                .matches_except(&original, &[&map])
        );
    }

    #[test]
    fn refreshing_a_written_pdb_does_not_certify_a_concurrently_modified_map() {
        for initially_present in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let map = directory.path().join("map");
            let pdb = directory.path().join("pdb");
            if initially_present {
                std::fs::write(&map, b"original map").unwrap();
            }
            std::fs::write(&pdb, b"old pdb").unwrap();
            let paths = vec![map.clone(), pdb.clone()];
            let mut held = SideOutputs::read(&paths).unwrap();
            std::fs::write(&pdb, b"intentionally updated pdb").unwrap();
            assert!(held.refresh(&pdb));
            assert_eq!(Some(held.proof()), output_proof(&paths));
            std::fs::write(&map, b"written by someone else").unwrap();
            std::fs::write(&pdb, b"another intentional pdb update").unwrap();
            assert!(held.refresh(&pdb));
            assert_ne!(Some(held.proof()), output_proof(&paths));
        }
    }
}
