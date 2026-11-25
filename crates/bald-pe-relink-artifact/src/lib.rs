use bald_input_cache_state::{CacheCommit, CacheRead};
use bald_output_side::{SideOutputs, output_proof, read_bounded, save_bytes};
use bald_pe_driver_types::LinkRequest;
use std::path::{Path, PathBuf};

fn proof_path(cache: CacheRead<'_>) -> Option<PathBuf> {
    Some(bald_input_cache_io::side_file(cache.cache_path()?, ".pe-outputs"))
}

mod payload;
use payload::{Artifact, capture, decode, encode};

#[cfg(test)]
mod tests;

/// A verified generation and its optional, sealed map replay bytes.
pub struct Proof {
    empty: bool,
    sealed: bool,
    sides: SideOutputs,
    maps: Vec<(PathBuf, Artifact)>,
    rewrite_maps: bool,
    restore: Vec<PathBuf>,
    args_hash: u64,
}
pub enum Update {
    /// Neither image bytes nor input paths changed.
    Null,
    Image,
    Pdb,
}
impl Proof {
    /// Non-map edits invalidate reuse; missing artifacts and changed maps
    /// require a sealed payload bound to the current image, inputs and paths.
    pub fn read(cache: CacheRead<'_>, request: &LinkRequest<'_, '_>) -> Option<Self> {
        let requested = request.cache_side_outputs();
        if requested.is_empty() {
            return Some(Self {
                empty: true,
                sealed: true,
                sides: SideOutputs::read(&[])?,
                maps: Vec::new(),
                rewrite_maps: false,
                restore: Vec::new(),
                args_hash: 0,
            });
        }
        let sides = SideOutputs::read(&requested)?;
        let old = read_bounded(&proof_path(cache)?, 1 << 20)?;
        let intact = old == sides.proof();
        if intact && sides.all_missing() {
            return Some(Self {
                empty: false,
                sealed: true,
                sides,
                maps: Vec::new(),
                rewrite_maps: false,
                restore: Vec::new(),
                args_hash: 0,
            });
        }
        let args_hash = bald_input_cache_state::args_identity(cache)?.args_hash();
        let paths: Vec<&Path> = requested.iter().map(PathBuf::as_path).collect();
        let mut sealed = false;
        let maps = if let Some(data) = bald_relink_artifact::load(cache).and_then(|bytes| {
            decode(&bytes, &paths, args_hash, cache.cache_path()?, |path| {
                request.map_files().contains(&path)
                    || std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            })
        }) {
            sealed = true;
            data
        } else if intact {
            let captured = capture(&requested, cache.cache_path()?, &request.map_files()).unwrap_or_default();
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
                    || std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            })
            .collect();
        if !intact && !sides.matches_except(&old, &allowed) {
            return None;
        }
        let restore = allowed.into_iter().map(Path::to_path_buf).collect();
        Some(Self { empty: false, sealed, sides, maps, rewrite_maps: !intact, restore, args_hash })
    }

    /// Stage side outputs from the verified generation before publication.
    pub fn stage(&self, request: &LinkRequest<'_, '_>) -> anyhow::Result<()> {
        if !self.rewrite_maps {
            return Ok(());
        }
        for (path, bytes) in self.maps.iter().filter(|(path, _)| self.restore.contains(path)) {
            if let Some(source) = bytes.source()
                && bald_output_io::clone_artifact(
                    path,
                    source,
                    request.output_transaction,
                    bald_output_io::OutputMode::Regular,
                )?
                .is_some()
            {
                continue;
            }
            bald_output_io::write_artifact(
                path,
                bytes.bytes().ok_or_else(|| anyhow::anyhow!("unverified PE replay artifact"))?,
                request.output_transaction,
            )?;
        }
        Ok(())
    }

    /// Certify only outputs this fast link deliberately restored or patched;
    /// with the replay payload to save once the build is released.
    pub fn finish(
        mut self,
        cache: CacheRead<'_>,
        request: &LinkRequest<'_, '_>,
        update: Update,
    ) -> (bool, Option<PendingPayload>) {
        // A proven null link leaves the payload's content manifest and image
        // digest unchanged. Retain that exact seal; only repairs need a write.
        if self.empty || matches!(update, Update::Null) && self.sealed && !self.rewrite_maps {
            return (true, None);
        }
        let mut valid = true;
        if self.rewrite_maps {
            for (path, bytes) in self.maps.iter().filter(|(path, _)| self.restore.contains(path)) {
                valid &= bytes.bytes().is_some_and(|data| self.sides.refresh_bytes(path, data));
            }
        }
        if matches!(update, Update::Pdb)
            && let Some(path) = &request.options.pdb
        {
            valid &= self.sides.refresh(path);
            // A PDB patch changed the replay generation too. Never seal old
            // PDB bytes under the newly patched image's identity.
            if let Some((_, bytes)) = self.maps.iter_mut().find(|(p, _)| p == path) {
                if let Some(current) = cache.cache_path().and_then(|base| bytes.recapture(path, base)) {
                    valid &= current.bytes().is_some_and(|data| self.sides.refresh_bytes(path, data));
                    *bytes = current;
                } else {
                    valid = false;
                }
            }
        }
        // A failed refresh must not publish identities captured before replay
        // (which may legitimately describe a then-missing map).
        if !valid {
            return (false, None);
        }
        // Replacing image bytes does not change untouched side identities.
        // Keep their existing record; restored maps and patched PDBs need one.
        if self.rewrite_maps || matches!(update, Update::Pdb) {
            valid = proof_path(cache).is_some_and(|p| save_bytes(&p, &self.sides.proof()).is_some());
        }
        let pending = (valid && !self.maps.is_empty())
            .then(|| {
                Some(PendingPayload {
                    cache: cache.cache_path()?.to_path_buf(),
                    output: request.output.to_path_buf(),
                    payload: encode(&self.maps, self.args_hash)?,
                })
            })
            .flatten();
        (valid, pending)
    }
}

/// A fast link's replay payload. Its input manifest hashes what the link
/// read, which after a selection retry is every input (0.2 s for Debug
/// clang): save it once the build is released, with the link's notes.
pub struct PendingPayload {
    cache: PathBuf,
    output: PathBuf,
    payload: Vec<u8>,
}
impl PendingPayload {
    pub fn save(self, cache: CacheRead<'_>) {
        if let Some(manifest) = bald_relink_artifact::input_manifest(cache) {
            let _ = bald_relink_artifact::save_payload(&self.cache, &self.output, &self.payload, manifest);
        }
    }
}
/// Retire the old map generation before a full link can replace its image.
pub fn forget(context: &bald_input_load::InputContext<'_>) {
    bald_relink_artifact::forget(context);
}

/// Capture the full link's maps and side identities once its outputs are
/// committed. That waits for the build's release: hashing every input for
/// the manifest took Debug clang's link 0.17 s. The manifest still reads
/// the bytes this link mapped, so an input rebuilt since cannot pass for
/// what was linked.
pub fn record(
    context: &bald_input_load::InputContext<'_>,
    cache: CacheCommit<'_>,
    paths: &[PathBuf],
    maps: &[PathBuf],
    output: &Path,
) -> anyhow::Result<()> {
    if !context.cache_read().is_enabled() || paths.is_empty() {
        return Ok(());
    }
    let Some(path) = proof_path(cache.read()) else {
        return Ok(());
    };
    if std::fs::remove_file(&path).is_err() && path.exists() {
        bald_input_cache_state::veto_null(context.cache_recorder());
        return Ok(());
    }
    let (paths, output, maps) = (paths.to_vec(), output.to_owned(), maps.to_vec());
    let args_hash = bald_input_cache_state::args_identity(cache.read()).map(|a| a.args_hash());
    let cache_path = cache.cache_path().map(Path::to_path_buf);
    // Deferred jobs run only after a commit, before the cache consumes the
    // input notes the manifest is made of.
    context.defer_before_cache(move |context| {
        let record = || -> Option<()> {
            let manifest = bald_relink_artifact::input_manifest(context.cache_read());
            let proof = output_proof(&paths)?;
            let payload = args_hash.and_then(|args| {
                cache_path
                    .as_deref()
                    .and_then(|base| {
                        let maps: Vec<&Path> = maps.iter().map(PathBuf::as_path).collect();
                        capture(&paths, base, &maps)
                    })
                    .and_then(|m| encode(&m, args))
            });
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
    Ok(())
}
