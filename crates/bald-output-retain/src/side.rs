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
            records: paths.iter().map(|p| path_proof(p)).collect::<Option<_>>()?,
        })
    }
    pub fn proof(&self) -> Vec<u8> {
        let mut bytes = b"BPEOUT\0\x01".to_vec();
        for record in &self.records {
            bytes.extend_from_slice(record);
        }
        bytes
    }
    pub fn refresh(&mut self, path: &Path) -> bool {
        let Some(index) = self.paths.iter().position(|p| p == path) else {
            return false;
        };
        let Some(record) = path_proof(path) else {
            return false;
        };
        self.records[index] = record;
        true
    }
}
fn path_proof(path: &Path) -> Option<Vec<u8>> {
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
    } else if !path.exists() {
        bytes.push(0);
    } else {
        return None;
    }
    Some(bytes)
}

pub fn save_bytes(path: &Path, bytes: &[u8]) -> Option<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).ok()?;
    let mut file = tempfile::NamedTempFile::new_in(parent).ok()?;
    file.write_all(bytes).ok()?;
    file.persist(path).ok()?;
    Some(())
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
