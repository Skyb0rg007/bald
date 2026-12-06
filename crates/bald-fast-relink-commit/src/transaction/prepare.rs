use super::{Disowned, ReadyToSeal, RepairedNotes, Transaction};
use crate::{
    patched_identity, write_cache_rename_fields, write_code_root, write_note_time, write_patch_fields,
    write_repair_fields,
};
use bald_fast_relink_plan::{CacheRenamePlan, CacheUpdatePlan, FastPatchPlan, ForeignChanges};
use bald_input_cache_format::CacheHeader;
use bald_input_cache_io::stat_id;
use std::{io, path::Path};

pub(crate) struct PreparedNull<'c>(Transaction<'c>);

impl<'c> Transaction<'c> {
    pub(crate) fn prepare_null(mut self, plan: &CacheUpdatePlan) -> Option<PreparedNull<'c>> {
        let valid = write_repair_fields(plan, &mut |at, bytes| self.write(at, bytes))
            && plan
                .rename
                .as_ref()
                .is_none_or(|rename| write_cache_rename_fields(&mut |at, bytes| self.write(at, bytes), rename))
            && ((plan.repairs.is_empty() && plan.rename.is_none()) || self.reseal_notes());
        valid.then_some(PreparedNull(self))
    }

    pub(crate) fn prepare_patch(mut self, plan: &FastPatchPlan) -> Option<ReadyToSeal<'c>> {
        // A root is published only while the cache is disowned.
        if plan.cache.code_root.is_some() && !self.withdraw_identity() {
            return None;
        }
        // Keep the established small-batch writes; the paired crossover sweep
        // starts the mapped route at 64 patched files.
        if bald_performance_policy::fast_relink::PRODUCTION.mapped_commit(plan.output.files.len()) {
            self.map();
        }
        let fields_valid =
            write_repair_fields(&plan.cache, &mut |offset, bytes| self.write(offset, bytes))
                && write_patch_fields(&plan.output, &mut |offset, bytes| self.write(offset, bytes))
                && plan.cache.rename.as_ref().is_none_or(|rename| {
                    write_cache_rename_fields(&mut |offset, bytes| self.write(offset, bytes), rename)
                })
                && self.reseal_notes()
                && write_code_root(&plan.cache, &mut |offset, bytes| self.write(offset, bytes));
        if !fields_valid {
            return None;
        }
        Some(ReadyToSeal(self))
    }

    pub(crate) fn prepare_foreign(mut self, plan: &ForeignChanges) -> Option<ReadyToSeal<'c>> {
        if plan.cache.code_root.is_some() && !self.withdraw_identity() {
            return None;
        }
        // Match the established ELF batch policy while retaining the final
        // output-identity commit marker and notes checksum ordering below.
        if cfg!(target_os = "macos")
            && plan.cache.rename.is_none()
            && bald_performance_policy::fast_relink::PRODUCTION.mapped_commit(plan.files.len())
        {
            self.map();
        }
        let mut write = |offset, bytes: &[u8]| self.write(offset, bytes);
        let mut fields_valid = write_repair_fields(&plan.cache, &mut write);
        for input in &plan.files {
            if let Some(time) = input.verified_time {
                fields_valid &= write_note_time(&mut write, input.note_mtime_off, time);
            }
            fields_valid &= write(input.note_chash_off, &input.content_hash.to_le_bytes());
            fields_valid &= write(input.note_size_off, &(input.data.len() as u64).to_le_bytes());
        }
        fields_valid &= plan.cache.rename.as_ref().is_none_or(|rename| write_cache_rename_fields(&mut write, rename));
        self.unmap();
        if !fields_valid
            || !self.reseal_notes()
            || !write_code_root(&plan.cache, &mut |offset, bytes| self.write(offset, bytes))
        {
            return None;
        }
        Some(ReadyToSeal(self))
    }
}

impl PreparedNull<'_> {
    pub(crate) fn publish(mut self, out: &Path, restored: bool) {
        if restored {
            // Restoration installs a new inode. Times alone would leave the cache naming the old one.
            if let Some(identity) = patched_identity(self.0.cache, out, None) {
                self.0.write_header(&CacheHeader::output_identity_patch(identity));
            }
        } else if let Ok(metadata) = std::fs::metadata(out) {
            self.0.write_header(&CacheHeader::output_times_patch(
                stat_id(&metadata).mtime_ns,
                bald_input_name::change_time_ns(&metadata),
            ));
        }
    }
}

impl<'c> Disowned<'c> {
    pub fn prepare_churn(
        mut self,
        manifest: &bald_input_cache_manifest::Plan,
        rename: &CacheRenamePlan,
        entries: &[(usize, Vec<u8>)],
    ) -> Option<ReadyToSeal<'c>> {
        let tx = &mut self.0;
        manifest.write(&tx.file).ok()?;
        let mut valid = rename.writes.iter().all(|(at, path)| tx.write(*at, path.as_bytes()));
        valid &= rename.key_checks.iter().all(|&(at, check)| tx.write(at, &check.to_le_bytes()));
        valid &= entries.iter().all(|(at, bytes)| tx.write(*at, bytes));
        valid &= tx.write_header(&CacheHeader::rename_args_hash_patch(rename.rename_args_hash));
        valid &= tx.write_header(&CacheHeader::args_hash_patch(rename.args_hash));
        valid.then_some(ReadyToSeal(self.0))
    }

    pub fn repair_notes(mut self, repairs: &[(usize, Vec<u8>)]) -> Option<RepairedNotes<'c>> {
        let mut valid = true;
        for (at, bytes) in repairs {
            valid &= self.0.write(*at, bytes);
        }
        valid &= self.0.reseal_notes();
        valid.then_some(RepairedNotes(self.0))
    }
}

impl<'c> RepairedNotes<'c> {
    pub fn prepare_pe(
        mut self,
        manifest: Option<&bald_input_cache_manifest::Plan>,
        revision: [u8; 16],
        rename_args_hash: u64,
        args_hash: u64,
    ) -> io::Result<ReadyToSeal<'c>> {
        if let Some(plan) = manifest {
            plan.write(&self.0.file)?;
        }
        if self.0.write_header(&CacheHeader::code_root_patch(revision))
            && self.0.write_header(&CacheHeader::rename_args_hash_patch(rename_args_hash))
            && self.0.write_header(&CacheHeader::args_hash_patch(args_hash))
        {
            Ok(ReadyToSeal(self.0))
        } else {
            Err(io::Error::other("the relink cache cannot be updated"))
        }
    }
}
