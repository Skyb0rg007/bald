//! Input section names that a pending encapsulation symbol may select.

use bald_input_types::FileRef;
use bald_parallel_write::prefetch_read;
use rayon::prelude::*;
use rustc_hash::FxHashSet;

/// Cached lengths reject cold headers; unknown lengths retain the ordinary
/// header/name path. Lengths at least 63 share a conservative bit.
/// Exact names still decide membership, including on mask collisions.
/// Non-allocated sections count too: GNU ld and lld define `__start_x` and
/// `__stop_x` for an output section `x` without SHF_ALLOC, at its zero
/// address.
pub fn allocated<'link>(files: &[FileRef<'link>], lengths: u64) -> FxHashSet<&'link [u8]> {
    let per_file: Vec<Vec<&'link [u8]>> = files
        .par_iter()
        .map(|object| {
            let candidate = |index: usize| {
                let header = object.sections.get(index)?;
                let length_matches = object.sec_name_lens.get(index).is_none_or(|length| {
                    length
                        .get()
                        .is_none_or(|length| lengths & (1u64 << length.min(63)) != 0)
                });
                length_matches.then_some(header)
            };
            // Sparse matching lengths need explicit header prefetching;
            // the ring carries each result until its name is read.
            const AHEAD: usize = 8;
            let mut ring = [false; AHEAD];
            for (index, slot) in ring.iter_mut().enumerate() {
                *slot = candidate(index)
                    .inspect(|header| prefetch_read(*header))
                    .is_some();
            }
            let mut names = Vec::new();
            for index in 0..object.sections.len() {
                let ahead = candidate(index + AHEAD);
                if let Some(header) = ahead {
                    prefetch_read(header);
                }
                if !std::mem::replace(&mut ring[index % AHEAD], ahead.is_some()) {
                    continue;
                }
                let header = &object.sections[index];
                let name = object.section_name(header);
                if name
                    .first()
                    .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
                {
                    names.push(name);
                }
            }
            names
        })
        .collect();
    per_file.into_iter().flatten().collect()
}
