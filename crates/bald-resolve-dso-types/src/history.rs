//! Type facts for historical native winners; results remain contextual.
use bald_elf_types::{STT_FUNC, STT_GNU_IFUNC, STT_OBJECT, STT_TLS};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, PositionalHistory, Resolution};
use rustc_hash::FxHashMap;

pub(super) fn collect(
    resolution: &Resolution<'_>,
    files: &[FileRef<'_>],
    nominations: &[Option<GlobalId>],
) -> FxHashMap<GlobalId, u16> {
    let mut kinds: FxHashMap<_, _> = resolution
        .positional_history
        .iter()
        .filter_map(|event| {
            let global = match event {
                PositionalHistory::WeakDefinition { global, .. }
                | PositionalHistory::CommonDefinition { global, .. } => *global,
                PositionalHistory::Demand { .. } => return None,
            };
            matches!(
                resolution.globals[global.index()].def,
                Definition::Section(_) | Definition::Common { .. } | Definition::Absolute { .. }
            )
            .then_some((global, 0))
        })
        .collect();
    if !nominations.iter().flatten().any(|id| kinds.contains_key(id)) {
        return FxHashMap::default();
    }
    // Each file's definitions of historical winners, found in parallel; the
    // masks are unions, so merging them in any order is exact.
    use rayon::prelude::*;
    let found: Vec<Vec<(GlobalId, u16)>> = (files.par_iter().enumerate())
        .map(|(file, object)| {
            (object.symbols[object.first_global..].iter().zip(resolution.file_globals[file].iter()))
                .filter(|(symbol, id)| !symbol.is_undef() && kinds.contains_key(*id))
                .map(|(symbol, &id)| {
                    let kind =
                        if symbol.is_common() && symbol.sym_type() != STT_TLS { STT_OBJECT } else { symbol.sym_type() };
                    // Including discarded declarations is conservative: they can
                    // only request the original filtered replay, never bypass it.
                    (id, 1u16 << kind)
                })
                .collect()
        })
        .collect();
    for (id, bit) in found.into_iter().flatten() {
        if let Some(mask) = kinds.get_mut(&id) {
            *mask |= bit;
        }
    }
    kinds
}

/// Only a uniform concrete ordinary/function history can bypass replay.
/// Mixed kinds, NOTYPE, TLS and unknown kinds keep the original policy.
/// Equal IFUNC kinds also preserve the stricter versioned identity rule.
pub(super) fn requires_replay(kinds: u16, provider: u8) -> bool {
    !matches!(provider, STT_OBJECT | STT_FUNC | STT_GNU_IFUNC) || kinds != 1u16 << provider
}

#[cfg(test)]
mod tests {
    use super::requires_replay;
    use bald_elf_types::{STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT, STT_TLS};

    #[test]
    fn only_uniform_concrete_histories_bypass_contextual_replay() {
        for provider in [STT_OBJECT, STT_FUNC, STT_GNU_IFUNC] {
            let uniform = 1u16 << provider;
            assert!(!requires_replay(uniform, provider));
            assert!(requires_replay(0, provider));
            for historical in [STT_OBJECT, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_TLS] {
                if historical != provider {
                    assert!(requires_replay(uniform | (1u16 << historical), provider));
                    assert!(requires_replay(1u16 << historical, provider));
                }
            }
        }
        for provider in [STT_NOTYPE, STT_TLS, 15] {
            assert!(requires_replay(1u16 << provider, provider));
        }
    }
}
