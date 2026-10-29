//! Restore sealed PE side outputs while guarding external non-map edits.
use bald_input_cache_state::{CacheCommit, CacheRead};
use bald_output_retain::side::{SideOutputs, output_proof, read_bounded, save_bytes};
use bald_pe_driver_types::LinkRequest;
use std::path::{Path, PathBuf};

fn proof_path(cache: CacheRead<'_>) -> Option<PathBuf> {
    Some(bald_input_cache_io::side_file(
        cache.cache_path()?,
        ".pe-outputs",
    ))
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
                    || std::fs::symlink_metadata(path)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            })
        }) {
            sealed = true;
            data
        } else if intact {
            let captured = capture(&requested, cache.cache_path()?).unwrap_or_default();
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
            empty: false,
            sealed,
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
                bytes
                    .bytes()
                    .ok_or_else(|| anyhow::anyhow!("unverified PE replay artifact"))?,
                request.output_transaction,
            )?;
        }
        Ok(())
    }

    /// Certify only outputs this fast link deliberately restored or patched.
    pub fn finish(
        mut self,
        cache: CacheRead<'_>,
        request: &LinkRequest<'_, '_>,
        update: Update,
    ) -> bool {
        // A proven null link leaves the payload's content manifest and image
        // digest unchanged. Retain that exact seal; only repairs need a write.
        if self.empty || matches!(update, Update::Null) && self.sealed && !self.rewrite_maps {
            return true;
        }
        let mut valid = true;
        if self.rewrite_maps {
            for (path, bytes) in self
                .maps
                .iter()
                .filter(|(path, _)| self.restore.contains(path))
            {
                valid &= bytes
                    .bytes()
                    .is_some_and(|data| self.sides.refresh_bytes(path, data));
            }
        }
        if matches!(update, Update::Pdb)
            && let Some(path) = &request.options.pdb
        {
            valid &= self.sides.refresh(path);
            // A PDB patch changed the replay generation too. Never seal old
            // PDB bytes under the newly patched image's identity.
            if let Some((_, bytes)) = self.maps.iter_mut().find(|(p, _)| p == path) {
                if let Some(current) = cache
                    .cache_path()
                    .and_then(|base| bytes.recapture(path, base))
                {
                    valid &= current
                        .bytes()
                        .is_some_and(|data| self.sides.refresh_bytes(path, data));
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
        // Replacing image bytes does not change untouched side identities.
        // Keep their existing record; restored maps and patched PDBs need one.
        if self.rewrite_maps || matches!(update, Update::Pdb) {
            valid =
                proof_path(cache).is_some_and(|p| save_bytes(&p, &self.sides.proof()).is_some());
        }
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
    let (paths, output) = (paths.to_vec(), output.to_owned());
    let _ = maps;
    let manifest = bald_relink_artifact::input_manifest(cache.read());
    let args_hash = bald_input_cache_state::args_identity(cache.read()).map(|a| a.args_hash());
    let cache_path = cache.cache_path().map(Path::to_path_buf);
    // A rollback after publication withdraws the proof and its replay bytes.
    let retract = (path.clone(), cache_path.clone());
    let record = move || {
        let record = || -> Option<()> {
            let proof = output_proof(&paths)?;
            let payload = args_hash.and_then(|args| {
                cache_path
                    .as_deref()
                    .and_then(|base| capture(&paths, base))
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
    };
    transaction.after_publish(record, move || {
        let _ = std::fs::remove_file(&retract.0);
        if let Some(cache) = &retract.1 {
            bald_relink_artifact::retract(cache);
        }
    });
    Ok(())
}
