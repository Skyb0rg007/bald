//! Prove synthetic tail ownership before any resize can overwrite a pool.
use bald_elf_incr_errata_state::{COVERAGE, COVERAGE_KEY, decode_section, decode_stub, stub_key};
use bald_fast_relink_plan::FastPatchPlan;
use bald_input_cache_state::CacheRead;
use bald_relink_state_map::Tree;
use std::collections::{BTreeMap, BTreeSet};

pub fn prove(cache: CacheRead<'_>, plan: &mut FastPatchPlan, tree: &Tree<'_>) -> bool {
    let proof = (|| {
        if tree.get(COVERAGE_KEY)?.as_deref() != Some(COVERAGE.as_slice()) {
            return None;
        }
        let file = bald_input_cache_io::open_regular(cache.output_path()?, false).ok()?;
        // SAFETY: the native generation proof authenticated this read-only image.
        let image = unsafe { memmap2::Mmap::map(&file) }.ok()?;
        if !matches!(image.get(18..20)?, [183, 0] | [0, 183]) {
            return None;
        }
        let mut seen = BTreeSet::new();
        for tail in plan
            .output
            .files
            .iter()
            .flat_map(|file| &file.protected_tails)
        {
            if !seen.insert(tail.offset) {
                return None;
            }
            let section = decode_section(&tree.get(u128::from(tail.offset))??)?;
            if !section.pool
                || section.input != tail.section.get()
                || section.offset != tail.offset
                || section.len != tail.size
                || section.capacity != tail.capacity
                || tail.size % 4 != 0
                || section.address != crate::view::address(&image, tail.offset)?
            {
                return None;
            }
            let start = tail.offset.checked_add(tail.size)?;
            let end = tail.offset.checked_add(tail.capacity)?;
            let mut words = BTreeMap::new();
            for &slot in &section.reserved {
                if words.insert(slot, 0).is_some()
                    || words.insert(slot.checked_add(4)?, 0).is_some()
                {
                    return None;
                }
            }
            let mut stubs = BTreeMap::new();
            for rewrite in &section.rewrites {
                if crate::record::word(&image, rewrite.offset)? != rewrite.applied {
                    return None;
                }
                if let Some(stub) = rewrite.stub {
                    crate::patch::verify_stub(&image, &section, rewrite)?;
                    if stubs
                        .insert(stub, (section.offset, rewrite.offset))
                        .is_some()
                    {
                        return None;
                    }
                    *words.get_mut(&stub)? = rewrite.original;
                    *words.get_mut(&stub.checked_add(4)?)? = crate::record::word(&image, stub + 4)?;
                }
            }
            let live = tree.range(stub_key(start.saturating_sub(7)), stub_key(end))?;
            if live.len() != stubs.len() {
                return None;
            }
            for (key, bytes) in live {
                if stubs.get(&(key as u64)).copied() != Some(decode_stub(&bytes)?) {
                    return None;
                }
            }
            // Neither a foreign veneer nor stale retired repair can hide in
            // the rest of a pool: every byte must match its full-link writer.
            for offset in (start..end).step_by(4) {
                let expected = words.get(&offset).copied().unwrap_or(0xd503201f);
                if crate::record::word(&image, offset)? != expected {
                    return None;
                }
            }
        }
        Some(())
    })();
    if proof.is_none() {
        return false;
    }
    for file in &mut plan.output.files {
        file.protected_tails.clear();
    }
    true
}
