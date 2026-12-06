//! The order of an LLD-personality symbol table's globals. They follow
//! their global numbering, as GNU's do, except in links whose IFUNC plan
//! recorded LLD's insertion ranks, which keep them. The numbering is
//! deterministic, and which order globals take in the table is cosmetic
//! (clanker-docs/output-order-policy.md).
use bald_resolve_types::Resolution;

/// The globals in table order, or empty for numbering order.
#[inline]
pub fn indices(resolution: &Resolution<'_>) -> Vec<usize> {
    if resolution.lld_symbol_ranks.is_empty() { Vec::new() } else { crate::ranked_mentions(resolution) }
}
