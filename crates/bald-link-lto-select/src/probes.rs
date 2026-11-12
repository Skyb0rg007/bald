//! GNU claims IR while checking archive members for COMMON upgrades.
use bald_input_types::{GsymMeta, LazySym, RawInput};
use bald_resolve_extract_types::ExtractionInput;
use bald_resolve_group_growing::Event;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::sync::atomic::Ordering;

pub(super) fn members(
    raw: &[RawInput<'_>],
    live: &[bool],
    kept_dsos: &FxHashSet<usize>,
    undefined: &[bald_script_name::Name],
    deferred: &[(usize, usize)],
    order: &[usize],
) -> FxHashMap<usize, usize> {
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
    // A group's second pass happens before the following input, and only
    // when its first pass grew GNU's unresolved-name list.
    let mut groups = FxHashMap::<u32, Vec<usize>>::default();
    for (index, unit) in raw.iter().enumerate() {
        if let RawInput::Lto(unit) = unit
            && !live[index]
            && unit.lazy
            && !already_claimed(unit)
            && unit.grouped.load(Ordering::Relaxed)
        {
            groups.entry(unit.rank).or_default().push(index);
        }
    }
    let mut ends = FxHashMap::default();
    for (index, unit) in raw.iter().enumerate() {
        if groups.contains_key(&unit.rank()) {
            ends.insert(unit.rank(), index);
        }
    }
    let mut growth = ends.values().max().map(|&last| Growth::seed(raw, live, kept_dsos, undefined, last));
    // Most COMMON inspections still use physical order without a schedule.
    // Only backward extractions need a sparse replay of their later arrival.
    let scheduled = !deferred.is_empty();
    let reads: Vec<(usize, usize)> = if scheduled {
        let mut sequence = vec![0usize; raw.len()];
        for (ordinal, &member) in order.iter().enumerate() {
            sequence[member] = ordinal + 1;
        }
        let mut arrival: Vec<_> = (0..raw.len()).collect();
        for &(member, at) in deferred {
            arrival[member] = arrival[member].max(at.min(raw.len()));
        }
        let mut reads: Vec<_> = (0..raw.len()).filter(|&index| live[index]).collect();
        reads.sort_by_key(|&index| (arrival[index], usize::from(arrival[index] != index), sequence[index]));
        reads.into_iter().map(|index| (arrival[index], index)).collect()
    } else {
        Vec::new()
    };
    let mut reads = reads.into_iter().peekable();
    let mut commons = FxHashMap::default();
    let mut defined = FxHashSet::default();
    let mut shared = Vec::<usize>::new();
    let mut probed = FxHashMap::default();
    for index in 0..=raw.len() {
        if let Some(RawInput::Lto(unit)) = raw.get(index)
            && !live[index]
            && unit.lazy
            && !already_claimed(unit)
            && probes(unit, &commons)
        {
            probed.insert(index, index);
        }
        let direct = (!scheduled && live.get(index).copied().unwrap_or(false)).then_some(index);
        let deferred_reads = std::iter::from_fn(|| reads.next_if(|&(at, _)| at == index).map(|(_, read)| read));
        for read in direct.into_iter().chain(deferred_reads) {
            let unit = &raw[read];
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
                        if let Some(growth) = &mut growth {
                            let event = if symbol.is_common() {
                                Event::Common
                            } else if symbol.is_undef() {
                                if symbol.binding() == bald_elf_types::STB_WEAK {
                                    Event::WeakReference
                                } else {
                                    Event::StrongReference
                                }
                            } else if symbol.binding() == bald_elf_types::STB_WEAK {
                                Event::WeakDefinition
                            } else {
                                Event::StrongDefinition
                            };
                            growth.note(name, event, unit.rank());
                        }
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
                RawInput::Lto(unit) => record(
                    unit.syms.unwrap_or(&[]),
                    unit.meta,
                    unit.rank,
                    &mut commons,
                    &mut defined,
                    &mut growth,
                    shared_defines,
                ),
                RawInput::Member(unit) => {
                    record(unit.syms, unit.meta, unit.rank, &mut commons, &mut defined, &mut growth, shared_defines)
                }
                RawInput::Dso(dso) if !dso.as_needed || kept_dsos.contains(&read) => {
                    // Query only the active COMMON names, never all shared symbols.
                    commons.retain(|name, &mut (_, local)| {
                        local || !dso.defs.get(*name).is_some_and(|symbol| dso.displaces_common(symbol))
                    });
                    if let Some(growth) = &mut growth {
                        for reference in &dso.refs {
                            let event = if reference.kind == bald_dynamic::DsoRefKind::Strong {
                                Event::StrongReference
                            } else {
                                Event::WeakReference
                            };
                            growth.note(reference.name, event, unit.rank());
                        }
                        // Only names read by regular inputs or DSO references
                        // can affect a group pass. Never copy a DSO's catalog.
                        for (name, flags) in &mut growth.flags {
                            let name: &[u8] = name.as_ref();
                            if dso.defs.contains_key(name) {
                                Event::StrongDefinition.note(flags);
                            }
                        }
                    }
                    shared.push(read);
                }
                RawInput::Dso(_) => {}
            }
        }
        let Some(unit) = raw.get(index) else { continue };
        let rank = unit.rank();
        if ends.get(&rank) == Some(&index) && growth.as_ref().is_some_and(|growth| growth.changed.contains(&rank)) {
            for &member in &groups[&rank] {
                if let RawInput::Lto(unit) = &raw[member]
                    && probes(unit, &commons)
                {
                    probed.entry(member).or_insert(index);
                }
            }
        }
    }
    probed
}
fn probes(unit: &bald_input_types::LtoUnit<'_>, commons: &FxHashMap<&[u8], (u32, bool)>) -> bool {
    unit.syms.is_some_and(|symbols| {
        symbols.iter().any(|symbol| match symbol {
            LazySym::Def(name) | LazySym::Common(name) | LazySym::StrongDef(name) => commons.contains_key(name),
            LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => false,
        })
    })
}
struct Growth<'a> {
    flags: FxHashMap<Cow<'a, [u8]>, u8>,
    changed: FxHashSet<u32>,
}
impl<'a> Growth<'a> {
    fn seed(
        raw: &[RawInput<'a>],
        live: &[bool],
        kept: &FxHashSet<usize>,
        undefined: &[bald_script_name::Name],
        last: usize,
    ) -> Self {
        let mut flags: FxHashMap<Cow<'a, [u8]>, u8> = undefined
            .iter()
            .map(|name| (Cow::Owned(name.as_bytes().to_vec()), bald_resolve_group_growing::SEEN))
            .collect();
        // Definitions need flags only if this link also reads the name.
        // Filter symbol headers before touching their strings; most native
        // and C++ IR definitions never enter this auxiliary history.
        let mut watch = |name| {
            flags.entry(Cow::Borrowed(name)).or_default();
        };
        for (index, (unit, &live)) in raw.iter().zip(live).enumerate().take(last + 1) {
            if !live {
                continue;
            }
            let symbols = match unit {
                RawInput::Object(object) => {
                    for symbol in &object.symbols[object.first_global..] {
                        if symbol.is_undef() || symbol.is_common() {
                            watch(object.sym_name(symbol));
                        }
                    }
                    continue;
                }
                RawInput::Lto(unit) => unit.syms.unwrap_or(&[]),
                RawInput::Member(unit) => unit.syms,
                RawInput::Dso(dso) => {
                    if !dso.as_needed || kept.contains(&index) {
                        for reference in &dso.refs {
                            watch(reference.name);
                        }
                    }
                    continue;
                }
            };
            for symbol in symbols {
                if matches!(symbol, LazySym::StrongUndef(_) | LazySym::WeakUndef(_) | LazySym::Common(_)) {
                    watch(symbol.name());
                }
            }
        }
        Self { flags, changed: FxHashSet::default() }
    }
    fn note(&mut self, name: &'a [u8], event: Event, rank: u32) {
        if let Some(flags) = self.flags.get_mut(name)
            && event.note(flags)
        {
            self.changed.insert(rank);
        }
    }
}

fn record<'a>(
    symbols: &[LazySym<'a>],
    metadata: &[GsymMeta],
    rank: u32,
    commons: &mut FxHashMap<&'a [u8], (u32, bool)>,
    defined: &mut FxHashSet<&'a [u8]>,
    growth: &mut Option<Growth<'a>>,
    shared_defines: impl Fn(&[u8]) -> bool,
) {
    for (index, symbol) in symbols.iter().enumerate() {
        if let Some(growth) = growth {
            let event = match symbol {
                LazySym::Common(_) => Event::Common,
                LazySym::Def(_) => Event::WeakDefinition,
                LazySym::StrongDef(_) => Event::StrongDefinition,
                LazySym::StrongUndef(_) => Event::StrongReference,
                LazySym::WeakUndef(_) => Event::WeakReference,
            };
            growth.note(symbol.name(), event, rank);
        }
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

/// Keep original arrival frontiers after unclaimed IR inputs are removed.
pub(super) fn remap_arrivals(deferred: &[(usize, usize)], positions: &[Option<usize>]) -> Vec<(usize, usize)> {
    if deferred.is_empty() {
        return Vec::new();
    }
    let mut retained = 0;
    let mut frontiers = Vec::with_capacity(positions.len() + 1);
    for position in positions {
        frontiers.push(retained);
        retained += usize::from(position.is_some());
    }
    frontiers.push(retained);
    deferred
        .iter()
        .filter_map(|&(member, at)| {
            let member = positions.get(member).copied().flatten()?;
            let at = positions.get(at).copied().flatten().unwrap_or(frontiers[at.min(positions.len())]);
            Some((member, at))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_input_types::LtoUnit;

    fn members(raw: &[RawInput<'_>], live: &[bool], kept: &[usize]) -> FxHashMap<usize, usize> {
        super::members(raw, live, &kept.iter().copied().collect(), &[], &[], &[])
    }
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
            record(&symbols, &metadata, 7, &mut commons, &mut FxHashSet::default(), &mut None, |_| true);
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

    #[test]
    fn a_group_probe_survives_a_common_upgrade_after_its_end() {
        let common = [LazySym::Common(b"value")];
        let weak = [LazySym::Def(b"value")];
        let strong = [LazySym::StrongDef(b"value")];
        let member = input(&weak, true, b"BC\xc0\xde");
        member.grouped.store(true, Ordering::Relaxed);
        let mut main = input(&common, false, b"gcc");
        main.rank = member.rank;
        let mut later = input(&strong, false, b"gcc");
        later.rank = member.rank + 2;
        let raw = [RawInput::Lto(&member), RawInput::Lto(&main), RawInput::Lto(&later)];
        assert_eq!(members(&raw, &[false, true, true], &[]), [(0, 1)].into_iter().collect());
    }

    #[test]
    fn a_common_after_a_weak_reference_does_not_schedule_a_group_probe() {
        let initial = [LazySym::WeakUndef(b"value")];
        let common = [LazySym::Common(b"value")];
        let main = input(&initial, false, b"gcc");
        let member = input(&common, true, b"BC\xc0\xde");
        member.grouped.store(true, Ordering::Relaxed);
        let mut later = input(&common, false, b"native");
        later.rank = member.rank;
        let raw = [RawInput::Lto(&main), RawInput::Lto(&member), RawInput::Lto(&later)];
        assert!(members(&raw, &[true, false, true], &[]).is_empty());
    }

    #[test]
    fn a_backward_loaded_definition_does_not_erase_an_earlier_probe() {
        let strong = [LazySym::StrongDef(b"value")];
        let common = [LazySym::Common(b"value")];
        let provider = input(&strong, true, b"strong");
        let main = input(&common, false, b"gcc");
        let member = input(&common, true, b"BC\xc0\xde");
        let tail = input(&[], false, b"tail");
        let raw = [RawInput::Lto(&provider), RawInput::Lto(&main), RawInput::Lto(&member), RawInput::Lto(&tail)];
        assert_eq!(
            super::members(&raw, &[true, true, false, true], &FxHashSet::default(), &[], &[(0, 3)], &[0]),
            [(2, 2)].into_iter().collect()
        );
    }

    #[test]
    fn deferred_arrivals_remap_removed_inputs_and_the_final_boundary() {
        let positions = [Some(0), None, Some(1), None, Some(2)];
        assert_eq!(remap_arrivals(&[(0, 2), (0, 3), (2, 5), (1, 4)], &positions), [(0, 1), (0, 2), (1, 3)]);
    }
    #[test]
    fn group_growth_watches_references_without_indexing_unrelated_definitions() {
        let symbols = [LazySym::StrongDef(b"unrelated"), LazySym::Def(b"weak"), LazySym::StrongUndef(b"needed")];
        let common = [LazySym::Common(b"weak")];
        let first = input(&symbols, false, b"first");
        let second = input(&common, false, b"second");
        let raw = [RawInput::Lto(&first), RawInput::Lto(&second)];
        let mut growth = Growth::seed(&raw, &[true, true], &FxHashSet::default(), &[], 1);
        growth.note(b"unrelated", Event::StrongDefinition, 2);
        growth.note(b"weak", Event::WeakDefinition, 2);
        assert!(!growth.flags.contains_key(b"unrelated".as_slice()));
        assert_eq!(growth.flags.len(), 2);
        growth.note(b"weak", Event::Common, 4);
        assert!(!growth.changed.contains(&4));
        growth.note(b"needed", Event::StrongReference, 4);
        assert!(growth.changed.contains(&4));
    }
}
