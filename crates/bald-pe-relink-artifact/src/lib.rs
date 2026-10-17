//! Restore PE maps without weakening proofs of other side outputs.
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
    let mut bytes = b"BPEMAP02".to_vec();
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

fn capture(paths: &[PathBuf]) -> Option<Vec<(PathBuf, Vec<u8>)>> {
    let mut maps = Vec::new();
    let mut total = 0usize;
    for path in paths {
        let bytes = read_bounded(path, (64usize << 20).checked_sub(total)?)?;
        total = total.checked_add(bytes.len())?;
        maps.push((path.clone(), bytes));
    }
    Some(maps)
}

fn decode(mut bytes: &[u8], paths: &[&Path], args_hash: u64) -> Option<Vec<Vec<u8>>> {
    fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
        let (head, tail) = bytes.split_at_checked(len)?;
        *bytes = tail;
        Some(head)
    }
    fn number(bytes: &mut &[u8]) -> Option<usize> {
        Some(u32::from_le_bytes(take(bytes, 4)?.try_into().ok()?) as usize)
    }
    bytes = bytes.strip_prefix(b"BPEMAP02")?;
    if take(&mut bytes, 8)? != args_hash.to_le_bytes() {
        return None;
    }
    if number(&mut bytes)? != paths.len() {
        return None;
    }
    let mut result = Vec::new();
    for path in paths {
        let len = number(&mut bytes)?;
        if take(&mut bytes, len)? != path.to_str()?.as_bytes() {
            return None;
        }
        let len = number(&mut bytes)?;
        result.push(take(&mut bytes, len)?.to_vec());
    }
    bytes.is_empty().then_some(result)
}

/// A verified generation and its optional, sealed map replay bytes.
pub struct Proof {
    sides: SideOutputs,
    maps: Vec<(PathBuf, Vec<u8>)>,
    rewrite_maps: bool,
    args_hash: u64,
}
impl Proof {
    /// Verify every non-map side output exactly. Map identity changes are
    /// allowed only with a payload bound to this image, inputs and map paths.
    pub fn read(cache: CacheRead<'_>, request: &LinkRequest<'_, '_>) -> Option<Self> {
        let args_hash = bald_input_cache_state::args_identity(cache)?.args_hash();
        let sides = SideOutputs::read(&request.side_outputs())?;
        let old = read_bounded(&proof_path(cache)?, 1 << 20)?;
        let paths = request.map_files();
        let intact = old == sides.proof();
        if !intact && !sides.matches_except(&old, &paths) {
            return None;
        }
        let maps = if paths.is_empty() {
            Vec::new()
        } else if let Some(data) =
            bald_relink_artifact::load(cache).and_then(|bytes| decode(&bytes, &paths, args_hash))
        {
            paths.into_iter().map(Path::to_path_buf).zip(data).collect()
        } else if intact {
            // Upgrade older caches only from the exact published identities.
            let owned: Vec<_> = paths.into_iter().map(Path::to_path_buf).collect();
            let captured = capture(&owned).unwrap_or_default();
            if output_proof(&request.side_outputs())? != sides.proof() {
                return None;
            }
            captured
        } else {
            return None;
        };
        Some(Self {
            sides,
            maps,
            rewrite_maps: !intact,
            args_hash,
        })
    }

    /// Stage maps from the verified generation before publishing any patch.
    pub fn stage(&self, request: &LinkRequest<'_, '_>) -> anyhow::Result<()> {
        if !self.rewrite_maps {
            return Ok(());
        }
        for (path, bytes) in &self.maps {
            bald_output_io::write_artifact(path, bytes, request.output_transaction)?;
        }
        Ok(())
    }

    /// Certify only outputs this fast link deliberately rewrote. Retain the
    /// old proof for import libraries, manifests, .def and base files.
    pub fn finish(
        mut self,
        cache: CacheRead<'_>,
        request: &LinkRequest<'_, '_>,
        pdb: bool,
    ) -> bool {
        let mut valid = true;
        if self.rewrite_maps {
            for (path, bytes) in &self.maps {
                valid &= self.sides.refresh_bytes(path, bytes);
            }
        }
        if pdb && let Some(path) = &request.options.pdb {
            valid &= self.sides.refresh(path);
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
    let (paths, maps, output) = (paths.to_vec(), maps.to_vec(), output.to_owned());
    let manifest = bald_relink_artifact::input_manifest(cache.read());
    let args_hash = bald_input_cache_state::args_identity(cache.read()).map(|a| a.args_hash());
    let cache_path = cache.cache_path().map(Path::to_path_buf);
    transaction.after_publish(move || {
        let record = || -> Option<()> {
            let proof = output_proof(&paths)?;
            let payload = if maps.is_empty() {
                None
            } else {
                args_hash.and_then(|args| capture(&maps).and_then(|m| encode(&m, args)))
            };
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
