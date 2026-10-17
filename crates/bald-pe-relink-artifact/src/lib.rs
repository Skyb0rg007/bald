//! Restore sealed PE side outputs while guarding external non-map edits.
use bald_input_cache_state::{CacheCommit, CacheRead};
use bald_output_retain::side::{SideOutputs, output_proof, read_bounded, save_bytes};
use bald_pe_driver_types::LinkRequest;
use std::path::{Path, PathBuf};

fn proof_path(cache: CacheRead<'_>) -> Option<PathBuf> {
    let mut path = cache.cache_path()?.as_os_str().to_owned();
    path.push(".pe-outputs");
    Some(path.into())
}

fn encode(maps: &[(PathBuf, Vec<u8>)], args_hash: u64) -> Option<Vec<u8>> {
    let mut bytes = b"BPEMAP04".to_vec();
    bytes.extend_from_slice(&args_hash.to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(maps.len()).ok()?.to_le_bytes());
    for (path, data) in maps {
        let name = path.to_str()?.as_bytes();
        bytes.extend_from_slice(&u32::try_from(name.len()).ok()?.to_le_bytes());
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&u32::try_from(data.len()).ok()?.to_le_bytes());
        bytes.extend_from_slice(data);
        if bytes.len() > (64 << 20) - 56 {
            return None;
        }
    }
    Some(bytes)
}

fn capture(paths: &[PathBuf], maps: &[PathBuf]) -> Option<Vec<(PathBuf, Vec<u8>)>> {
    let mut paths = paths.to_vec();
    paths.sort_by_key(|path| !maps.contains(path));
    let mut maps = Vec::new();
    let mut total = 0usize;
    for path in &paths {
        let Some(bytes) = read_bounded(path, (64usize << 20).checked_sub(total)?) else {
            continue;
        };
        total = total.checked_add(bytes.len())?;
        maps.push((path.clone(), bytes));
    }
    Some(maps)
}

fn decode(mut bytes: &[u8], paths: &[&Path], args_hash: u64) -> Option<Vec<(PathBuf, Vec<u8>)>> {
    fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
        let (head, tail) = bytes.split_at_checked(len)?;
        *bytes = tail;
        Some(head)
    }
    fn number(bytes: &mut &[u8]) -> Option<usize> {
        Some(u32::from_le_bytes(take(bytes, 4)?.try_into().ok()?) as usize)
    }
    bytes = bytes.strip_prefix(b"BPEMAP04")?;
    if take(&mut bytes, 8)? != args_hash.to_le_bytes() {
        return None;
    }
    let count = number(&mut bytes)?;
    if count > paths.len() {
        return None;
    }
    let mut result = Vec::new();
    for _ in 0..count {
        let len = number(&mut bytes)?;
        let name = std::str::from_utf8(take(&mut bytes, len)?).ok()?;
        let path = paths.iter().copied().find(|p| p.to_str() == Some(name))?;
        if result.iter().any(|(p, _)| p == path) {
            return None;
        }
        let len = number(&mut bytes)?;
        result.push((path.to_path_buf(), take(&mut bytes, len)?.to_vec()));
    }
    bytes.is_empty().then_some(result)
}

/// A verified generation and its optional, sealed map replay bytes.
pub struct Proof {
    sides: SideOutputs,
    maps: Vec<(PathBuf, Vec<u8>)>,
    rewrite_maps: bool,
    restore: Vec<PathBuf>,
    args_hash: u64,
}
impl Proof {
    /// Non-map edits invalidate reuse; missing artifacts and changed maps
    /// require a sealed payload bound to the current image, inputs and paths.
    pub fn read(cache: CacheRead<'_>, request: &LinkRequest<'_, '_>) -> Option<Self> {
        let args_hash = bald_input_cache_state::args_identity(cache)?.args_hash();
        let sides = SideOutputs::read(&request.side_outputs())?;
        let old = read_bounded(&proof_path(cache)?, 1 << 20)?;
        let requested = request.side_outputs();
        let paths: Vec<&Path> = requested.iter().map(PathBuf::as_path).collect();
        let intact = old == sides.proof();
        let maps = if let Some(data) =
            bald_relink_artifact::load(cache).and_then(|bytes| decode(&bytes, &paths, args_hash))
        {
            data
        } else if intact {
            let captured = capture(
                &requested,
                &request
                    .map_files()
                    .into_iter()
                    .map(Path::to_path_buf)
                    .collect::<Vec<_>>(),
            )
            .unwrap_or_default();
            if output_proof(&requested)? != sides.proof() {
                return None;
            }
            captured
        } else {
            return None;
        };
        // Missing non-map artifacts require retained bytes. Large artifacts
        // omitted by the replay budget retain their ordinary strict proof.
        let allowed: Vec<&Path> = maps
            .iter()
            .map(|(p, _)| p.as_path())
            .filter(|path| {
                request.map_files().contains(path)
                    || std::fs::symlink_metadata(path)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            })
            .collect();
        if !intact && !sides.matches_except(&old, &allowed) {
            return None;
        }
        let restore = allowed.into_iter().map(Path::to_path_buf).collect();
        Some(Self {
            sides,
            maps,
            rewrite_maps: !intact,
            restore,
            args_hash,
        })
    }

    /// Stage side outputs from the verified generation before publication.
    pub fn stage(&self, request: &LinkRequest<'_, '_>) -> anyhow::Result<()> {
        if !self.rewrite_maps {
            return Ok(());
        }
        for (path, bytes) in self
            .maps
            .iter()
            .filter(|(path, _)| self.restore.contains(path))
        {
            bald_output_io::write_artifact(path, bytes, request.output_transaction)?;
        }
        Ok(())
    }

    /// Certify only outputs this fast link deliberately restored or patched.
    pub fn finish(
        mut self,
        cache: CacheRead<'_>,
        request: &LinkRequest<'_, '_>,
        pdb: bool,
    ) -> bool {
        let mut valid = true;
        if self.rewrite_maps {
            for (path, bytes) in self
                .maps
                .iter()
                .filter(|(path, _)| self.restore.contains(path))
            {
                valid &= self.sides.refresh_bytes(path, bytes);
            }
        }
        if pdb && let Some(path) = &request.options.pdb {
            valid &= self.sides.refresh(path);
            // A PDB patch changed the replay generation too. Never seal old
            // PDB bytes under the newly patched image's identity.
            if let Some((_, bytes)) = self.maps.iter_mut().find(|(p, _)| p == path) {
                if let Some(current) = read_bounded(path, 64 << 20) {
                    valid &= self.sides.refresh_bytes(path, &current);
                    *bytes = current;
                } else {
                    valid = false;
                }
            }
        }
        // A failed refresh must not publish identities captured before replay
        // (which may legitimately describe a then-missing map).
        if !valid {
            return false;
        }
        valid = proof_path(cache).is_some_and(|p| save_bytes(&p, &self.sides.proof()).is_some());
        if valid
            && !self.maps.is_empty()
            && let (Some(path), Some(manifest), Some(payload)) = (
                cache.cache_path(),
                bald_relink_artifact::input_manifest(cache),
                encode(&self.maps, self.args_hash),
            )
        {
            let _ = bald_relink_artifact::save_payload(path, request.output, &payload, manifest);
        }
        valid
    }
}
/// Retire the old map generation before a full link can replace its image.
pub fn forget(context: &bald_input_load::InputContext<'_>) {
    bald_relink_artifact::forget(context);
}

/// Capture the full link's maps and side identities only after publication.
pub fn record<'a>(
    context: &bald_input_load::InputContext<'a>,
    cache: CacheCommit<'a>,
    transaction: &bald_output_io::OutputTransaction,
    paths: &[PathBuf],
    maps: &[PathBuf],
    output: &Path,
) {
    if !context.cache_read().is_enabled() {
        return;
    }
    let Some(path) = proof_path(cache.read()) else {
        return;
    };
    if std::fs::remove_file(&path).is_err() && path.exists() {
        bald_input_cache_state::veto_null(context.cache_recorder());
        return;
    }
    let (paths, output) = (paths.to_vec(), output.to_owned());
    let maps = maps.to_vec();
    let manifest = bald_relink_artifact::input_manifest(cache.read());
    let args_hash = bald_input_cache_state::args_identity(cache.read()).map(|a| a.args_hash());
    let cache_path = cache.cache_path().map(Path::to_path_buf);
    transaction.after_publish(move || {
        let record = || -> Option<()> {
            let proof = output_proof(&paths)?;
            let payload =
                args_hash.and_then(|args| capture(&paths, &maps).and_then(|m| encode(&m, args)));
            if output_proof(&paths)? != proof {
                return None;
            }
            save_bytes(&path, &proof)?;
            if let (Some(cache), Some(manifest), Some(payload)) = (cache_path, manifest, payload) {
                let _ = bald_relink_artifact::save_payload(&cache, &output, &payload, manifest);
            }
            Some(())
        };
        if record().is_none() {
            let _ = std::fs::remove_file(&path);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sparse_replay_payloads_bind_arguments_destinations_and_unique_paths() {
        let a = PathBuf::from("a.pdb");
        let b = PathBuf::from("b.map");
        let payload = encode(&[(b.clone(), b"map".to_vec())], 42).unwrap();
        assert_eq!(
            decode(&payload, &[&a, &b], 42).unwrap(),
            vec![(b.clone(), b"map".to_vec())]
        );
        assert!(decode(&payload, &[&a, &b], 43).is_none());
        assert!(decode(&payload, &[&a], 42).is_none());
        for end in 0..payload.len() {
            assert!(decode(&payload[..end], &[&a, &b], 42).is_none());
        }
        let duplicate = encode(&[(b.clone(), vec![1]), (b.clone(), vec![2])], 42).unwrap();
        assert!(decode(&duplicate, &[&a, &b], 42).is_none());
    }
    #[test]
    fn oversized_pdb_does_not_displace_a_recoverable_map() {
        let dir = tempfile::tempdir().unwrap();
        let pdb = dir.path().join("large.pdb");
        let map = dir.path().join("app.map");
        std::fs::File::create(&pdb)
            .unwrap()
            .set_len(65 << 20)
            .unwrap();
        std::fs::write(&map, b"current map").unwrap();
        let retained = capture(&[pdb, map.clone()], std::slice::from_ref(&map)).unwrap();
        assert_eq!(retained, vec![(map, b"current map".to_vec())]);
    }
}
