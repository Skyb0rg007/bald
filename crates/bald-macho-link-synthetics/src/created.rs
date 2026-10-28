//! Explicit byte pieces append to the one section having their output name.
use anyhow::{Context, Result};
use bald_macho_core::OutSec;
use bald_macho_ids::OutputSectionId;
use bald_macho_types::{
    S_4BYTE_LITERALS, S_8BYTE_LITERALS, S_16BYTE_LITERALS, S_CSTRING_LITERALS, S_REGULAR,
    SECTION_TYPE,
};
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::{Hash, Hasher};

fn key(segment: &str, section: &str) -> u64 {
    let mut hash = FxHasher::default();
    (segment, section).hash(&mut hash);
    hash.finish()
}

pub(super) fn append(
    output: &mut Vec<OutSec>,
    requests: &[(String, String, Vec<u8>)],
    routing: &bald_macho_section_renames::Routing,
) -> Result<Vec<(OutputSectionId, u64)>> {
    // Ordinary links do no indexing; many created sections get linear work.
    let mut indexed: Option<FxHashMap<u64, usize>> = (requests.len() > 8).then(|| {
        output
            .iter()
            .enumerate()
            .map(|(index, section)| (key(&section.segname, &section.sectname), index))
            .collect()
    });
    let mut pieces = Vec::with_capacity(requests.len());
    for (segment, name, bytes) in requests {
        let (segment, name) = if routing.active() {
            routing.input(segment, name)
        } else {
            (segment.as_str(), name.as_str())
        };
        let identity = key(segment, name);
        let matches = |section: &OutSec| section.segname == segment && section.sectname == name;
        let existing = match &indexed {
            Some(indexed) => indexed.get(&identity).and_then(|&index| {
                if matches(&output[index]) {
                    Some(index)
                } else {
                    output.iter().position(matches)
                } // hash collision
            }),
            None => output.iter().position(matches),
        };
        let index = existing.unwrap_or_else(|| {
            output.push(super::section(segment, name, S_REGULAR, 0, 0));
            let index = output.len() - 1;
            if let Some(indexed) = &mut indexed {
                indexed.entry(identity).or_insert(index);
            }
            index
        });
        let section = &mut output[index];
        anyhow::ensure!(
            !matches!(
                section.flags & SECTION_TYPE,
                S_CSTRING_LITERALS | S_4BYTE_LITERALS | S_8BYTE_LITERALS | S_16BYTE_LITERALS
            ),
            "created section conflicts with synthetic section {},{}",
            segment,
            name
        );
        let at = section.size;
        section.size = at
            .checked_add(u64::try_from(bytes.len())?)
            .context("Mach-O created section exceeds u64")?;
        pieces.push((OutputSectionId::from_usize_unchecked(index), at));
    }
    Ok(pieces)
}
