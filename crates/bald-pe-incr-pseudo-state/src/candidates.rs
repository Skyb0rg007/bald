//! Archive-order proofs for dormant bare data imports, without source rows.
use crate::{View, aliases::Alias};

/// Existing active or overridden declarations retain their provenance. New
/// candidates have no generated binding until a transaction actually uses them.
pub fn record<'n>(
    bytes: &[u8],
    candidates: impl Iterator<Item = (u128, u128, &'n [u8])> + Clone,
    pinned: impl Iterator<Item = u128>,
    active: impl Iterator<Item = (u128, &'n [u8])>,
) -> Option<Vec<u8>> {
    let pinned = pinned.collect::<std::collections::BTreeSet<_>>();
    let view = View::parse(bytes)?;
    let mut aliases = view
        .aliases()
        .rows()
        .map(|alias| (alias.source, alias))
        .collect::<std::collections::BTreeMap<_, _>>();
    for (base, import, _) in candidates.clone() {
        aliases.entry(base).or_insert(Alias {
            source: base,
            base,
            import,
            owned: false,
            pinned: false,
        });
    }
    for alias in aliases.values_mut() {
        alias.pinned = pinned.contains(&alias.source);
    }
    view.rebind_providers(
        &aliases.into_values().collect::<Vec<_>>(),
        candidates.map(|(_, key, name)| (key, name)).chain(active),
    )
}

/// Retain dormant one-edge declarations whose terminal data provider is proven.
/// Active declarations keep the full resolver's original binding provenance.
pub fn declarations(bytes: &[u8], pairs: impl Iterator<Item = (u128, u128)>) -> Option<Vec<u8>> {
    let view = View::parse(bytes)?;
    let mut rows = view
        .aliases()
        .rows()
        .map(|row| (row.source, row))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut changed = false;
    for (source, target) in pairs {
        if rows.contains_key(&source) {
            continue;
        }
        let Some(base) = view.aliases().get(target).filter(|a| a.source == a.base) else {
            continue;
        };
        rows.insert(
            source,
            Alias {
                source,
                base: base.source,
                import: base.import,
                owned: false,
                pinned: false,
            },
        );
        changed = true;
    }
    if !changed {
        return Some(bytes.to_vec());
    }
    view.rebind(&rows.into_values().collect::<Vec<_>>())
}
