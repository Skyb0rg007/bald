//! GNU claims GCC IR while checking archive members for COMMON upgrades.
//! LLVM weak/common providers remain optional, including reconstructed summaries.
use bald_input_scan::is_bitcode;
use bald_input_types::{LazySym, RawInput};
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::atomic::Ordering;

pub(super) fn members(raw: &[RawInput<'_>], live: &[bool]) -> FxHashSet<usize> {
    // Ordinary all-strong IR archives need no additional native-symbol walk.
    if !raw.iter().zip(live).any(|(unit, live)| {
        !live
            && matches!(unit, RawInput::Lto(unit) if unit.lazy && !is_bitcode(unit.data) && unit.syms.is_some_and(|symbols|
            symbols.iter().any(|symbol| matches!(symbol, LazySym::Def(_) | LazySym::Common(_)))))
    }) {
        return FxHashSet::default();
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
    let mut probed = FxHashSet::default();
    for (index, (unit, live)) in raw.iter().zip(live).enumerate() {
        if !live {
            if let RawInput::Lto(unit) = unit
                && unit.lazy
                && !is_bitcode(unit.data)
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
                probed.insert(index);
            }
            continue;
        }
        match unit {
            RawInput::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    let name = object.sym_name(symbol);
                    if symbol.is_common() {
                        if !defined.contains(name) {
                            commons.insert(name, object.origin.rank());
                        }
                    } else if !symbol.is_undef() && symbol.binding() != bald_elf_types::STB_WEAK {
                        commons.remove(name);
                        defined.insert(name);
                    }
                }
            }
            RawInput::Lto(unit) => record(unit.syms.unwrap_or(&[]), unit.rank, &mut commons, &mut defined),
            RawInput::Member(unit) => record(unit.syms, unit.rank, &mut commons, &mut defined),
            RawInput::Dso(_) => {}
        }
    }
    // A group revisits its earlier archives after reading a later COMMON.
    for (index, unit) in raw.iter().enumerate() {
        if let RawInput::Lto(unit) = unit
            && !live[index]
            && unit.lazy
            && !is_bitcode(unit.data)
            && !already_claimed(unit)
            && unit.grouped.load(Ordering::Relaxed)
            && unit.syms.is_some_and(|symbols| {
                symbols.iter().any(|symbol| match symbol {
                    LazySym::Def(name) | LazySym::Common(name) | LazySym::StrongDef(name) => {
                        commons.get(name).is_some_and(|&rank| rank == unit.rank)
                    }
                    LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => false,
                })
            })
        {
            probed.insert(index);
        }
    }
    probed
}
fn record<'a>(
    symbols: &[LazySym<'a>],
    rank: u32,
    commons: &mut FxHashMap<&'a [u8], u32>,
    defined: &mut FxHashSet<&'a [u8]>,
) {
    for symbol in symbols {
        match symbol {
            LazySym::Common(name) if !defined.contains(name) => {
                commons.insert(name, rank);
            }
            LazySym::StrongDef(name) => {
                commons.remove(name);
                defined.insert(name);
            }
            LazySym::StrongUndef(_) | LazySym::WeakUndef(_) | LazySym::Common(_) | LazySym::Def(_) => {}
        }
    }
}
