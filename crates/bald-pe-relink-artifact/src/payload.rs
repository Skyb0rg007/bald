//! Side artifacts live outside the bounded generation manifest. Mapping them
//! avoids a heap-sized copy of a large PDB; the sealed descriptor binds every byte.
use memmap2::Mmap;
use std::path::{Path, PathBuf};

pub struct Artifact {
    index: u32,
    digest: [u8; 16],
    size: u64,
    bytes: Option<Mmap>,
    source: Option<std::fs::File>,
}
fn digest(bytes: &[u8]) -> [u8; 16] {
    twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes()
}
fn path(base: &Path, index: u32) -> PathBuf {
    let mut name = base.as_os_str().to_owned();
    name.push(format!(".pe-replay-{index}"));
    name.into()
}
fn map(path: &Path) -> Option<(std::fs::File, Option<Mmap>)> {
    let file = bald_input_cache_io::open_regular(path, false).ok()?;
    if file.metadata().ok()?.len() == 0 {
        return Some((file, None));
    }
    // SAFETY: read-only mapping of a regular file. Our writes replace the file
    // atomically, keeping mappings of the previous generation alive.
    let bytes = unsafe { Mmap::map(&file).ok()? };
    Some((file, Some(bytes)))
}
impl Artifact {
    pub fn source(&self) -> Option<&std::fs::File> {
        self.source.as_ref()
    }
    pub fn bytes(&self) -> Option<&[u8]> {
        if self.size == 0 { Some(&[]) } else { self.bytes.as_deref() }
    }
    pub fn recapture(&self, source: &Path, base: &Path) -> Option<Self> {
        Self::capture(source, base, self.index)
    }
    fn capture(source: &Path, base: &Path, index: u32) -> Option<Self> {
        let (_file, bytes) = map(source)?;
        let data = bytes.as_deref().unwrap_or_default();
        let hash = digest(data);
        let target = path(base, index);
        bald_output_side::save_bytes(&target, data)?;
        Self::load(base, index, data.len() as u64, hash, true)
    }
    fn load(base: &Path, index: u32, size: u64, hash: [u8; 16], verify: bool) -> Option<Self> {
        if !verify {
            return Some(Self { index, digest: hash, size, bytes: None, source: None });
        }
        let (source, bytes) = map(&path(base, index))?;
        let data = bytes.as_deref().unwrap_or_default();
        if data.len() as u64 != size || digest(data) != hash {
            return None;
        }
        Some(Self { index, digest: hash, size, bytes, source: Some(source) })
    }
}
/// Side outputs other than link maps larger than this are not retained. A
/// copy of a large PDB costs a full write on every link for the rare relink
/// that finds it deleted; that relink links in full instead.
pub const RETAIN_LIMIT: u64 = 64 << 20;

/// Retain each side output for replay: every map, and other outputs up to
/// [`RETAIN_LIMIT`].
pub fn capture(paths: &[PathBuf], base: &Path, maps: &[&Path]) -> Option<Vec<(PathBuf, Artifact)>> {
    let mut captured = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        let index = u32::try_from(index).ok()?;
        match std::fs::symlink_metadata(path) {
            // An optional side output may legitimately never have been emitted.
            // Its missing identity remains in the generation's ordinary proof.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            // Unretained, it keeps its ordinary strict proof; drop the
            // previous generation's copy.
            Ok(metadata) if metadata.len() > RETAIN_LIMIT && !maps.contains(&path.as_path()) => {
                let _ = std::fs::remove_file(self::path(base, index));
                continue;
            }
            _ => {}
        }
        captured.push((path.clone(), Artifact::capture(path, base, index)?));
    }
    Some(captured)
}
pub fn encode(artifacts: &[(PathBuf, Artifact)], args_hash: u64) -> Option<Vec<u8>> {
    let mut bytes = b"BPEMAPPY".to_vec();
    bytes.extend_from_slice(&args_hash.to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(artifacts.len()).ok()?.to_le_bytes());
    for (path, artifact) in artifacts {
        let name = path.to_str()?.as_bytes();
        bytes.extend_from_slice(&u32::try_from(name.len()).ok()?.to_le_bytes());
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&artifact.index.to_le_bytes());
        bytes.extend_from_slice(&artifact.size.to_le_bytes());
        bytes.extend_from_slice(&artifact.digest);
    }
    Some(bytes)
}
pub fn decode(
    mut bytes: &[u8],
    paths: &[&Path],
    args_hash: u64,
    base: &Path,
    inspect: impl Fn(&Path) -> bool,
) -> Option<Vec<(PathBuf, Artifact)>> {
    fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
        let (head, tail) = bytes.split_at_checked(len)?;
        *bytes = tail;
        Some(head)
    }
    fn number(bytes: &mut &[u8]) -> Option<u32> {
        Some(u32::from_le_bytes(take(bytes, 4)?.try_into().ok()?))
    }
    bytes = bytes.strip_prefix(b"BPEMAPPY")?;
    if take(&mut bytes, 8)? != args_hash.to_le_bytes() {
        return None;
    }
    let count = number(&mut bytes)? as usize;
    if count > paths.len() {
        return None;
    }
    let mut result = Vec::new();
    let mut previous = None;
    for _ in 0..count {
        let len = number(&mut bytes)? as usize;
        let name = take(&mut bytes, len)?;
        let index = number(&mut bytes)?;
        let path = *paths.get(index as usize)?;
        if name != path.to_str()?.as_bytes() || previous.is_some_and(|p| index <= p) {
            return None;
        }
        previous = Some(index);
        let size = u64::from_le_bytes(take(&mut bytes, 8)?.try_into().ok()?);
        let digest = take(&mut bytes, 16)?.try_into().ok()?;
        result.push((path.to_path_buf(), index, size, digest));
    }
    if !bytes.is_empty() {
        return None;
    }
    result
        .into_iter()
        .map(|(path, index, size, digest)| {
            let artifact = Artifact::load(base, index, size, digest, inspect(&path))?;
            Some((path, artifact))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_absent_optional_output_does_not_prevent_map_replay() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("cache");
        let optional = dir.path().join("unused.lib");
        let map = dir.path().join("app.map");
        std::fs::write(&map, b"current map").unwrap();
        let artifacts = capture(&[optional.clone(), map.clone()], &base, &[]).unwrap();
        assert_eq!(artifacts.len(), 1);
        let payload = encode(&artifacts, 42).unwrap();
        std::fs::remove_file(&map).unwrap();
        let restored = decode(&payload, &[&optional, &map], 42, &base, |_| true).unwrap();
        assert_eq!(restored[0].0, map);
        assert_eq!(restored[0].1.bytes().unwrap(), b"current map");
    }

    #[test]
    fn large_outputs_other_than_maps_are_not_retained() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("cache");
        let pdb = dir.path().join("large.pdb");
        let map = dir.path().join("app.map");
        std::fs::write(&map, b"current map").unwrap();
        // A copy kept by an earlier generation, when the PDB was small.
        std::fs::write(&pdb, b"small").unwrap();
        capture(&[pdb.clone(), map.clone()], &base, &[]).unwrap();
        assert!(path(&base, 0).exists());
        std::fs::File::create(&pdb).unwrap().set_len(RETAIN_LIMIT + 1).unwrap();
        let artifacts = capture(&[pdb.clone(), map.clone()], &base, &[&map]).unwrap();
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].0, map);
        assert!(!path(&base, 0).exists());
    }

    #[test]
    fn a_patched_pdb_cannot_be_replayed_from_the_previous_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("cache");
        let pdb = dir.path().join("app.pdb");
        std::fs::write(&pdb, b"old pdb generation").unwrap();
        let mut artifacts = capture(std::slice::from_ref(&pdb), &base, &[]).unwrap();
        let old = encode(&artifacts, 7).unwrap();
        std::fs::write(&pdb, b"patched pdb generation").unwrap();
        let current = artifacts[0].1.recapture(&pdb, &base).unwrap();
        assert_eq!(artifacts[0].1.bytes().unwrap(), b"old pdb generation");
        artifacts[0].1 = current;
        let new = encode(&artifacts, 7).unwrap();
        std::fs::remove_file(&pdb).unwrap();
        assert!(decode(&old, &[&pdb], 7, &base, |_| true).is_none());
        assert_eq!(decode(&new, &[&pdb], 7, &base, |_| true).unwrap()[0].1.bytes().unwrap(), b"patched pdb generation");
    }

    #[test]
    fn large_artifacts_replay_without_the_inline_budget() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("cache");
        let pdb = dir.path().join("large.pdb");
        let map = dir.path().join("app.map");
        std::fs::File::create(&pdb).unwrap().set_len(65 << 20).unwrap();
        std::fs::write(&map, b"current map").unwrap();
        let paths = vec![pdb.clone(), map.clone()];
        // A large map is retained whatever its size; here the PDB stands in for one.
        let artifacts = capture(&paths, &base, &[&pdb, &map]).unwrap();
        let payload = encode(&artifacts, 42).unwrap();
        assert!(payload.len() < 1024);
        let lazy = decode(&payload, &[&pdb, &map], 42, &base, |_| false).unwrap();
        assert!(lazy[0].1.bytes().is_none());
        assert_eq!(encode(&lazy, 42).unwrap(), payload);
        std::fs::remove_file(&pdb).unwrap();
        let recovered = decode(&payload, &[&pdb, &map], 42, &base, |_| true).unwrap();
        assert_eq!(recovered[0].1.bytes().unwrap().len(), 65 << 20);
        assert_eq!(recovered[1].1.bytes().unwrap(), b"current map");
        assert!(decode(&payload, &[&pdb, &map], 43, &base, |_| true).is_none());
        assert!(decode(&payload, &[&map, &pdb], 42, &base, |_| true).is_none());
        for end in 0..payload.len() {
            assert!(decode(&payload[..end], &[&pdb, &map], 42, &base, |_| true).is_none());
        }
        // Windows cannot truncate a file that is still mapped.
        drop((artifacts, lazy, recovered));
        std::fs::write(path(&base, 1), b"corrupted").unwrap();
        assert!(decode(&payload, &[&pdb, &map], 42, &base, |_| true).is_none());
    }
}
