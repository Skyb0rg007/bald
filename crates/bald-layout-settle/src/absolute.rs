//! Ambiguous GNU unaligned words need the previous placement's residues.
use bald_layout_types::Layout;
use std::sync::Arc;

pub(super) fn addresses(layout: &Layout<'_>) -> Option<Arc<[u64]>> {
    layout.dynamic.info.as_ref().filter(|info| info.layout.address_dependent)?;
    let word = layout.target.arch.word_size();
    Some(layout.sections.outsecs.iter().map(|section| section.addr % word).collect())
}
