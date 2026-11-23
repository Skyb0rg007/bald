//! Transactional publication of prepared PE patches and their cache proofs.
use bald_fast_relink_commit::patched_identity;
use bald_fast_relink_commit::transaction::Transaction;
use bald_input_cache_state::CacheCommit;
use bald_input_load::InputContext;
use bald_output_retain::side::save_bytes;
use bald_pe_driver_types::LinkRequest;
use bald_pe_relink_artifact::{Proof, Update};
use std::path::{Path, PathBuf};
pub const PDB_KEPT: &str = ".pdb-output";
/// Keep the image and PDB beside the cache, so a relink can patch them after
/// rustc deletes them. Run once the outputs are in place. Only Windows keeps
/// the image: the side-output proof needs its file identity, which only a
/// hard link preserves, so a restored copy would still link in full.
pub fn retain_outputs(output: &Path, pdb: Option<&Path>, cache: &Path) {
    if cfg!(windows) {
        bald_output_retain::retain(output, cache);
    }
    if let Some(pdb) = pdb {
        bald_output_retain::retain_side(pdb, cache, PDB_KEPT);
    }
}

/// Everything a patch writes, prepared before any of it is.
pub struct Commit<'r, 'c, 'k, 'v, 'a> {
    pub extra_inputs: Vec<bald_input_cache_manifest::Note>,
    pub removed_inputs: Vec<String>,
    pub removed_paths: Vec<String>,
    pub absolute: Option<bald_pe_incr_source_state::Pending>,
    pub context: &'r InputContext<'c>,
    pub cache: CacheCommit<'k>,
    pub request: &'r LinkRequest<'v, 'a>,
    pub identity: bald_input_name::MetadataIdentity,
    pub pdb: Option<(&'r PathBuf, bald_input_name::MetadataIdentity, bald_pe_incremental::incremental::PdbPlan)>,
    pub writes: Vec<(usize, Vec<u8>)>,
    pub revision: [u8; 16],
    /// The image's new length, if it changes.
    pub len: Option<u64>,
    /// Patch state files to write, and to remove, once the image is written.
    pub saves: Vec<(PathBuf, Vec<u8>)>,
    /// State files to rewrite in place: writes at offsets, and new lengths.
    pub tails: Vec<(PathBuf, bald_pdb_uses::uses::FileWrites)>,
    pub removes: Vec<PathBuf>,
    /// Cache note fields to rewrite: an offset and its little-endian bytes.
    pub repairs: Vec<(usize, Vec<u8>)>,
    pub renamed: bool,
    pub old_args_hash: u64,
    pub args: bald_cache_metadata_types::ArgumentIdentity,
    pub warnings: Vec<String>, // The full link's warnings that still hold.
    pub warnings_changed: bool,
}

/// A cache field write that must land for the patch to commit.
fn written(ok: bool) -> anyhow::Result<()> {
    anyhow::ensure!(ok, "the relink cache cannot be updated");
    Ok(())
}

/// Write a prepared patch: the cache's output identity is disowned first
/// and written last, so a crash leaves no reusable proof for a partly
/// written image.
pub fn commit(
    c: &Commit<'_, '_, '_, '_, '_>,
    timer: &mut bald_timing::Timer,
) -> Result<bald_error::Result<()>, bald_pe_incremental::incremental::Miss> {
    use bald_input_cache_format::CacheHeader;
    use bald_input_cache_io::{stat_file, write_all_at};
    const CACHE: &str = "the relink cache is unreadable";
    let request = c.request;
    let manifest = if c.renamed || !c.extra_inputs.is_empty() {
        let direct: Vec<_> = request
            .inputs
            .iter()
            .filter_map(|input| match &input.kind {
                bald_args_common::InputKind::File(path) => Some(path.as_ref()),
                bald_args_common::InputKind::ScriptFile(file) => file.path.to_str(),
                bald_args_common::InputKind::NativeFile(_)
                | bald_args_common::InputKind::Lib(_)
                | bald_args_common::InputKind::Framework(_) => None,
            })
            .collect();
        Some(
            bald_input_cache_manifest::prepare(c.cache.read(), &c.repairs, &direct, &c.removed_inputs, &c.extra_inputs)
                .ok_or("current input manifest cannot be proved")?,
        )
    } else {
        None
    };
    let side_outputs =
        Proof::read(c.cache.read(), request).ok_or("the side outputs changed during patch preparation")?;
    // Open all destinations and recheck identities before modifying anything.
    let raced = "the output or PDB changed during the patch";
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(request.output)
        .map_err(|e| format!("cannot open the output: {e}"))?;
    if stat_file(&file) != Some(c.identity) {
        return Err(raced.into());
    }
    let pdb_file = if let Some((path, id, writes)) = &c.pdb {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("cannot open the PDB: {e}"))?;
        if stat_file(&file) != Some(*id) {
            return Err(raced.into());
        }
        Some((*path, file, writes))
    } else {
        None
    };
    let mut tx = Transaction::open(c.cache).ok_or(CACHE)?;
    let result = (|| -> anyhow::Result<()> {
        side_outputs.stage(request)?;
        // Disown the output before mutation, as every format's commit does:
        // until the final identity below, no proof can reuse this cache for
        // a partly written image, PDB or patch state.
        written(tx.disown())?;
        // Staged, so a patch interrupted outright leaves neither torn. The
        // copies `retain_outputs` kept are hard links of these on Windows.
        let stage = |path: &Path, file: &std::fs::File, mode, kept: Option<PathBuf>| match kept {
            Some(kept) => bald_output_io::stage_retained_for_patch(path, file, request.output_transaction, mode, &kept),
            None => bald_output_io::stage_for_patch(path, file, request.output_transaction, mode),
        };
        let cache_path = c.cache.cache_path();
        stage(
            request.output,
            &file,
            bald_output_io::OutputMode::Executable,
            cache_path.map(bald_output_retain::path_beside),
        )?;
        if let Some((path, pdb, _)) = &pdb_file {
            let kept = cache_path.map(|cache| bald_input_cache_io::side_file(cache, PDB_KEPT));
            stage(path, pdb, bald_output_io::OutputMode::Regular, kept)?;
        }
        bald_output_patch_write::write_mapped(&file, &c.writes, c.len)?;
        if let Some((_, pdb, writes)) = &pdb_file {
            bald_output_patch_write::write_mapped(pdb, &writes.writes, Some(writes.len as u64))?;
        }
        request.output_transaction.publish()?;
        if let Some(digests) = bald_input_cache_state::output_digests(c.cache.read()) {
            let dirty: Vec<_> = (c.writes.iter()).map(|(at, b)| *at..at + b.len()).collect();
            digests.note_patched(request.output, &dirty);
        }
        // No fsync, as full links write without one: the next link proves the
        // outputs by identity and hash. Syncing flushed every page a recent
        // full link left dirty, over a second for a 1 GiB PDB.
        bald_input_cache_io::touch_modified(request.output)?;
        timer.phase("pe-patch-write");
        // Commit the new patch state before restoring the reusable cache header.
        let mut valid = c.saves.iter().all(|(path, bytes)| save_bytes(path, bytes).is_some());
        for (path, (writes, len)) in &c.tails {
            let rewritten = std::fs::OpenOptions::new().write(true).open(path).and_then(|file| {
                for (at, bytes) in writes {
                    write_all_at(&file, bytes, *at)?;
                }
                file.set_len(*len)
            });
            if rewritten.is_err() {
                let _ = std::fs::remove_file(path);
                valid = false;
            }
        }
        for path in &c.removes {
            let _ = std::fs::remove_file(path);
        }
        timer.phase("pe-patch-state");
        for (at, bytes) in &c.repairs {
            valid &= tx.write(*at, bytes);
        }
        valid &= tx.reseal_notes();
        valid &=
            side_outputs.finish(c.cache.read(), request, if c.pdb.is_some() { Update::Pdb } else { Update::Image });
        timer.phase("pe-patch-proof");
        // The old mapping may be overwritten by the bounded manifest rewrite.
        if let Some(plan) = &manifest {
            let (notes, at) = plan.notes();
            c.context.record_dependency_notes(notes, at);
        } else {
            c.context.record_cached_dependencies();
        }
        if valid && let Some(identity) = patched_identity(c.cache, request.output, None) {
            if let Some(plan) = &manifest {
                plan.write(tx.file())?;
            }
            written(tx.write_header(&CacheHeader::code_root_patch(c.revision)))?;
            for patch in [
                CacheHeader::rename_args_hash_patch(c.args.rename_args_hash()),
                CacheHeader::args_hash_patch(if c.renamed && manifest.is_none() {
                    c.old_args_hash
                } else {
                    c.args.args_hash()
                }),
            ] {
                written(tx.write_header(&patch))?;
            }
            // The commit marker.
            written(tx.seal_identity(identity))?;
            if let Some(pending) = &c.absolute {
                pending.record();
            }
        }
        // The image is published either way, so this link is done. An
        // invalid patch state leaves the cache disowned, a safe miss for the
        // next link, as `bald_fast_relink_commit::commit_patch` does. Marking
        // the commit also keeps teardown from re-owning that cache.
        bald_input_cache_state::mark_fast_relink_committed(c.cache);
        timer.phase("pe-patch-cache");
        let warnings = bald_pe_relink_warnings::refresh_metadata(
            &c.warnings,
            request.options.dependent_load_flags.is_some(),
            [request.options.guard_cf, request.options.guard_longjmp, request.options.guard_ehcont],
            request.output,
        )?;
        if let Some(cache_path) = c.cache.cache_path() {
            retain_outputs(request.output, request.options.pdb.as_deref(), cache_path);
            // Reuse the verified ledger when neither input replay nor metadata
            // changed its contents. A failed previous write leaves an absent
            // ledger, which the next attempt already rejects before patching.
            if c.warnings_changed || warnings.as_ref() != c.warnings {
                bald_pe_relink_warnings::save(cache_path, &warnings);
            }
        }
        timer.phase("patch-link");
        warnings.iter().for_each(|w| request.diagnostics.warn(format_args!("{w}")));
        Ok(())
    })();
    Ok(result.map_err(|e| bald_error::categorize(bald_error::ErrorKind::Environment, e)))
}
