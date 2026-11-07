//! Keep GNU's initial IR provider when replaying generated native references.
use bald_input_types::RawInput;
use bald_lto_abi::LDPK_UNDEF;
use bald_lto_resolution::ClaimedFile;
use rustc_hash::{FxHashMap, FxHashSet};

#[cold]
pub fn preserve(inputs: &mut [RawInput<'_>], references: &[&[u8]]) {
    preserve_at(inputs, references, None);
}

/// Input positions distinguish a pending default alias read after IR from
/// an earlier DSO that codegen must not reopen retroactively.
#[cold]
pub fn preserve_at<'link>(
    inputs: &mut [RawInput<'link>],
    references: &[&[u8]],
    order: Option<(&[usize], Option<&[usize]>, &[ClaimedFile<'link>])>,
) {
    if references.is_empty() {
        return;
    }
    // A still-unneeded DSO was passed before any original strong IR demand
    // for its names. Codegen combines IR modules at an earlier insertion
    // point; those surviving references must not retroactively retain it.
    // Backend-added calls are absent from `references` and keep their rescan.
    let mut original = None;
    let mut providers = Vec::new();
    let mut first_ir: Option<FxHashMap<&[u8], usize>> = None;
    for (index, input) in inputs.iter_mut().enumerate() {
        match input {
            RawInput::Dso(dso) if dso.as_needed => {
                let original = original.get_or_insert_with(|| references.iter().copied().collect::<FxHashSet<_>>());
                let mut remove = |name: &[u8], symbol: &bald_dynamic::DsoSym<'_>| {
                    if !original.contains(name) {
                        return false;
                    }
                    if symbol.version.is_some()
                        && !name.contains(&b'@')
                        && let Some((positions, ranks, claimed)) = order
                    {
                        let rank = |position: usize| ranks.map_or(position, |ranks| ranks[position]);
                        let first = first_ir.get_or_insert_with(|| {
                            let mut first = FxHashMap::default();
                            for file in claimed {
                                for symbol in file.symbols.iter().filter(|s| s.kind == LDPK_UNDEF) {
                                    first
                                        .entry(symbol.name.as_slice())
                                        .and_modify(|at: &mut usize| *at = (*at).min(rank(file.position.index)))
                                        .or_insert(rank(file.position.index));
                                }
                            }
                            first
                        });
                        // Default aliases do not keep a library for IR alone.
                        // Actual generated references may still retain a later
                        // library, and optimized-away references retain none.
                        if first.get(name).is_some_and(|&at| at < rank(positions[index])) {
                            return false;
                        }
                    }
                    true
                };
                if original.len() < dso.defs.len() {
                    for &name in original.iter() {
                        if dso.defs.get(name).is_some_and(|symbol| remove(name, symbol)) {
                            dso.defs.remove(name);
                        }
                    }
                } else {
                    dso.defs.retain(|name, symbol| !remove(name, symbol));
                }
            }
            RawInput::Dso(dso) => providers.push(&**dso),
            RawInput::Object(_) | RawInput::Lto(_) | RawInput::Member(_) => {}
        }
    }
    if providers.is_empty() {
        return;
    }
    let references: FxHashSet<&[u8]> = references.iter().copied().filter(|name| !name.contains(&b'@')).collect();
    let mut bound = FxHashSet::default();
    for dso in providers {
        if references.len() < dso.defs.len() {
            bound.extend(
                references.iter().copied().filter(|name| dso.defs.get(*name).is_some_and(|s| s.version.is_none())),
            );
        } else {
            bound.extend(
                dso.defs
                    .iter()
                    .filter_map(|(&name, s)| (s.version.is_none() && references.contains(name)).then_some(name)),
            );
        }
    }
    if bound.is_empty() {
        return;
    }
    for input in inputs {
        if let RawInput::Dso(dso) = input
            && dso.as_needed
        {
            // GNU's default-version indirect alias never acquired ref_ir_nonweak.
            // The plain provider already bound this IR reference; generated ELF
            // must not reopen an earlier discarded alias. Keep explicit version
            // keys and other symbols that can retain this DSO after codegen.
            // Native references before this DSO already made as_needed false;
            // later native references do not reopen a discarded GNU provider.
            if bound.len() < dso.defs.len() {
                for &name in &bound {
                    if dso.defs.get(name).is_some_and(|symbol| symbol.version.is_some()) {
                        dso.defs.remove(name);
                    }
                }
            } else {
                dso.defs
                    .retain(|name, symbol| symbol.version.is_none() || name.contains(&b'@') || !bound.contains(name));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::preserve;
    use bald_input_types::{MemberUnit, RawInput};

    #[test]
    fn large_archive_without_kept_providers_preserves_every_member() {
        let member = MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "lib.a(member.o)",
            archive_name_len: 5,
            rank: 1024,
            read_until: 1024.into(),
            data: &[],
            syms: &[],
            meta: &[],
        };
        let mut inputs: Vec<_> = (0..100_000).map(|_| RawInput::Member(&member)).collect();
        let names: Vec<_> = (0u32..16_384).map(u32::to_le_bytes).collect();
        let references: Vec<_> = names.iter().map(|name| name.as_slice()).collect();
        preserve(&mut inputs, &references);
        assert!(inputs.iter().all(|input| matches!(input, RawInput::Member(unit) if std::ptr::eq(*unit, &member))));
        preserve(&mut inputs, &[]);
    }
}
