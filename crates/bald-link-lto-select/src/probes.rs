//! GNU claims IR while checking archive members for COMMON upgrades.
use bald_input_types::{GsymMeta, LazySym, RawInput};
use bald_resolve_extract_types::ExtractionInput;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::atomic::Ordering;

pub(super) fn members(raw: &[RawInput<'_>], live: &[bool], kept_dsos: &[usize]) -> FxHashMap<usize, usize> {
    // Ordinary all-strong IR archives need no additional native-symbol walk.
    if !raw.iter().zip(live).any(|(unit, live)| {
        !live
            && matches!(unit, RawInput::Lto(unit) if unit.lazy && unit.syms.is_some_and(|symbols|
            symbols.iter().any(|symbol| matches!(symbol, LazySym::Def(_) | LazySym::Common(_)))))
    }) {
        return FxHashMap::default();
    }
    // Repeated archive arguments can expose another view of an already
    // selected IR member. COMMON probing must not claim that member twice.
    let claimed: FxHashMap<_, _> = raw
        .iter()
        .zip(live)
        .filter_map(|(unit, &live)| match unit {
            RawInput::Lto(unit) if live && unit.archive_name_len != 0 => {
                Some(((unit.name, unit.archive_offset), unit.data))
            }
            RawInput::Lto(_) | RawInput::Object(_) | RawInput::Member(_) | RawInput::Dso(_) => None,
        })
        .collect();
    let already_claimed = |unit: &bald_input_types::LtoUnit<'_>| {
        claimed.get(&(unit.name, unit.archive_offset)).is_some_and(|data| *data == unit.data)
    };
    let mut commons = FxHashMap::default();
    let mut defined = FxHashSet::default();
    let mut shared = Vec::<usize>::new();
    let mut probed = FxHashMap::default();
    for (index, (unit, live)) in raw.iter().zip(live).enumerate() {
        if !live {
            if let RawInput::Lto(unit) = unit
                && unit.lazy
                && !already_claimed(unit)
                && unit.syms.is_some_and(|symbols| {
                    symbols.iter().any(|symbol| match symbol {
                        LazySym::Def(name) | LazySym::Common(name) | LazySym::StrongDef(name) => {
                            commons.contains_key(name)
                        }
                        LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => false,
                    })
                })
            {
                probed.insert(index, index);
            }
            continue;
        }
        let shared_defines = |name: &[u8]| {
            shared.iter().any(|&index| {
                matches!(&raw[index], RawInput::Dso(dso)
                if dso.defs.get(name).is_some_and(|symbol| dso.displaces_common(symbol)))
            })
        };
        match unit {
            RawInput::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    let name = object.sym_name(symbol);
                    if symbol.is_common() {
                        let local = symbol.st_other & 3 != 0;
                        if !defined.contains(name) && (local || !shared_defines(name)) {
                            let common = commons.entry(name).or_insert((object.origin.rank(), false));
                            common.0 = object.origin.rank();
                            common.1 |= local;
                        }
                    } else if !symbol.is_undef() && symbol.binding() != bald_elf_types::STB_WEAK {
                        commons.remove(name);
                        defined.insert(name);
                    }
                }
            }
            RawInput::Lto(unit) => {
                record(unit.syms.unwrap_or(&[]), unit.meta, unit.rank, &mut commons, &mut defined, shared_defines)
            }
            RawInput::Member(unit) => {
                record(unit.syms, unit.meta, unit.rank, &mut commons, &mut defined, shared_defines)
            }
            RawInput::Dso(dso) if !dso.as_needed || kept_dsos.contains(&index) => {
                // Query only the active COMMON names, never all shared symbols.
                commons.retain(|name, &mut (_, local)| {
                    local || !dso.defs.get(*name).is_some_and(|symbol| dso.displaces_common(symbol))
                });
                shared.push(index);
            }
            RawInput::Dso(_) => {}
        }
    }
    // A group revisits its earlier archives after reading a later COMMON.
    let mut group_ends = FxHashMap::default();
    let mut revisited = Vec::new();
    for (index, unit) in raw.iter().enumerate() {
        if let RawInput::Lto(unit) = unit
            && !live[index]
            && unit.lazy
            && !already_claimed(unit)
            && unit.grouped.load(Ordering::Relaxed)
            && unit.syms.is_some_and(|symbols| {
                symbols.iter().any(|symbol| match symbol {
                    LazySym::Def(name) | LazySym::Common(name) | LazySym::StrongDef(name) => {
                        commons.get(name).is_some_and(|&(rank, _)| rank == unit.rank)
                    }
                    LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => false,
                })
            })
        {
            probed.entry(index).or_insert_with(|| {
                group_ends.entry(unit.rank).or_insert(index);
                revisited.push(index);
                index
            });
        }
    }
    if !group_ends.is_empty() {
        for (index, unit) in raw.iter().enumerate() {
            if let Some(end) = group_ends.get_mut(&unit.rank()) {
                *end = index;
            }
        }
        for index in revisited {
            if let Some(&end) = group_ends.get(&raw[index].rank()) {
                let at = probed.get_mut(&index).unwrap();
                *at = (*at).max(end);
            }
        }
    }
    probed
}
fn record<'a>(
    symbols: &[LazySym<'a>],
    metadata: &[GsymMeta],
    rank: u32,
    commons: &mut FxHashMap<&'a [u8], (u32, bool)>,
    defined: &mut FxHashSet<&'a [u8]>,
    shared_defines: impl Fn(&[u8]) -> bool,
) {
    for (index, symbol) in symbols.iter().enumerate() {
        let local = metadata.get(index).is_some_and(|row| row.flags & GsymMeta::LOCAL_REFERENCE != 0);
        match symbol {
            LazySym::Common(name) if !defined.contains(name) && (local || !shared_defines(name)) => {
                let common = commons.entry(name).or_insert((rank, false));
                common.0 = rank;
                common.1 |= local;
            }
            LazySym::StrongDef(name) => {
                commons.remove(name);
                defined.insert(name);
            }
            LazySym::StrongUndef(_) | LazySym::WeakUndef(_) | LazySym::Common(_) | LazySym::Def(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_input_types::LtoUnit;

    fn input<'a>(symbols: &'a [LazySym<'a>], lazy: bool, data: &'a [u8]) -> LtoUnit<'a> {
        LtoUnit {
            grouped: false.into(),
            name: if lazy { "lib.a(member.o)" } else { "main.o" },
            archive_name_len: if lazy { 5 } else { 0 },
            archive_offset: None,
            rank: if lazy { 4 } else { 2 },
            read_until: 4,
            data,
            syms: Some(symbols),
            meta: &[],
            lazy,
            has_object_only: false,
        }
    }

    #[test]
    fn common_inspection_claims_llvm_common_and_weak_members() {
        let common = [LazySym::Common(b"value")];
        let main = input(&common, false, b"gcc");
        for provider in [LazySym::Common(b"value"), LazySym::Def(b"value")] {
            let symbols = [provider, LazySym::StrongDef(b"optional")];
            let member = input(&symbols, true, b"BC\xc0\xde");
            let raw = [RawInput::Lto(&main), RawInput::Lto(&member)];
            assert_eq!(members(&raw, &[true, false], &[]), [(1, 1)].into_iter().collect());
        }
    }

    #[test]
    fn a_hidden_common_cannot_be_displaced_by_a_shared_definition() {
        for local in [false, true] {
            let symbols = [LazySym::Common(b"value")];
            let metadata = [GsymMeta { len: 5, flags: if local { GsymMeta::LOCAL_REFERENCE } else { 0 }, h: 0, c: 0 }];
            let mut commons = FxHashMap::default();
            record(&symbols, &metadata, 7, &mut commons, &mut FxHashSet::default(), |_| true);
            assert_eq!(commons.get(b"value".as_slice()), if local { Some(&(7, true)) } else { None });
        }
    }

    #[test]
    fn a_settled_definition_or_only_a_weak_reference_does_not_probe() {
        let providers = [LazySym::Common(b"value")];
        let member = input(&providers, true, b"BC\xc0\xde");
        for initial in [LazySym::StrongDef(b"value"), LazySym::WeakUndef(b"value")] {
            let symbols = [initial];
            let main = input(&symbols, false, b"gcc");
            let raw = [RawInput::Lto(&main), RawInput::Lto(&member)];
            assert!(members(&raw, &[true, false], &[]).is_empty());
        }
    }

    #[test]
    fn a_group_probe_records_the_revisit_after_its_remaining_inputs() {
        let symbols = [LazySym::Common(b"value")];
        let member = input(&symbols, true, b"BC\xc0\xde");
        member.grouped.store(true, Ordering::Relaxed);
        let mut main = input(&symbols, false, b"gcc");
        main.rank = member.rank;
        let tail_symbols = [LazySym::StrongDef(b"unrelated")];
        let mut tail = input(&tail_symbols, false, b"gcc");
        tail.rank = member.rank;
        let raw = [RawInput::Lto(&member), RawInput::Lto(&main), RawInput::Lto(&tail)];
        assert_eq!(members(&raw, &[false, true, true], &[]), [(0, 2)].into_iter().collect());
    }
}
