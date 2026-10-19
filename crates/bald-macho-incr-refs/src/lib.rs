//! Address requirements that a function-entry thunk cannot preserve.
#![forbid(unsafe_code)]

pub mod commons;
pub mod slots;

use bald_macho_core::Def;
use bald_macho_ids::{AtomId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_incr_state::GlobalState;
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, ObjectNames};
use bald_macho_patch_snapshot::record::{IncrementalSource, PatchSource};
use bald_macho_types::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_BRANCH26,
    ARM64_RELOC_PAGE21, ARM64_RELOC_PAGEOFF12, ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED,
    CPU_TYPE_ARM64, RelocationInfo, X86_64_RELOC_BRANCH, X86_64_RELOC_GOT, X86_64_RELOC_GOT_LOAD,
    X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4,
    X86_64_RELOC_SUBTRACTOR, X86_64_RELOC_TLV, X86_64_RELOC_UNSIGNED,
};
use rustc_hash::{FxHashMap, FxHashSet};

/// External names used with a displacement in retained atoms. A jump at a
/// function's entry preserves its address, but not addresses relative to it.
/// Own unwind metadata is regenerated from the moved code and is excluded.
pub fn displaced(
    objects: &[MachoObject<'_>],
    names: &ObjectNames,
    keep: impl Fn(usize, usize) -> bool,
) -> FxHashSet<NameId> {
    let mut result = FxHashSet::default();
    for (oi, object) in objects.iter().enumerate() {
        let arm = object.cputype == CPU_TYPE_ARM64;
        for (si, section) in object.sections.iter().enumerate() {
            if section.relocs.is_empty() || !keep(oi, si) {
                continue;
            }
            let metadata = matches!(section.sectname.as_str(), "__eh_frame" | "__compact_unwind");
            let bytes = object.section_bytes(section);
            let mut pending = 0;
            let mut difference = false;
            for &r in &section.relocs {
                if arm && r.r_type() == ARM64_RELOC_ADDEND {
                    pending = r.arm64_addend();
                    continue;
                }
                let addend = std::mem::take(&mut pending);
                let paired = std::mem::take(&mut difference);
                difference = r.r_type()
                    == if arm {
                        ARM64_RELOC_SUBTRACTOR
                    } else {
                        X86_64_RELOC_SUBTRACTOR
                    };
                if !r.is_extern() {
                    continue;
                }
                let Some(symbol) = object.symbols.get(r.symbolnum() as usize) else {
                    continue;
                };
                if !symbol.is_ext() {
                    continue;
                }
                // Own symbol differences are re-relocated to the physical
                // body and never redirected through its public entry thunk.
                if symbol.is_defined_sect()
                    && (metadata || (paired || difference) && !symbol.is_weak_def())
                {
                    continue;
                }
                // A difference's field mixes both operands and an addend;
                // conservatively keep either public operand at its body.
                if paired || difference || has_addend(arm, r, addend, bytes) {
                    result.insert(names.get(InputSymbolId::from_indices_unchecked(
                        oi,
                        r.symbolnum() as usize,
                    )));
                }
            }
        }
    }
    result
}

fn has_addend(arm: bool, r: RelocationInfo, explicit: i64, bytes: &[u8]) -> bool {
    if arm {
        return match r.r_type() {
            ARM64_RELOC_UNSIGNED => explicit != 0 || field(r, bytes).is_none_or(|v| v != 0),
            ARM64_RELOC_AUTHENTICATED_POINTER => {
                explicit != 0 || field(r, bytes).is_none_or(|v| v as u32 != 0)
            }
            ARM64_RELOC_PAGE21 | ARM64_RELOC_PAGEOFF12 | ARM64_RELOC_BRANCH26 => explicit != 0,
            // Other references address a GOT or TLV slot, not its contents.
            _ => false,
        };
    }
    let bias = match r.r_type() {
        X86_64_RELOC_SIGNED_1 => 1,
        X86_64_RELOC_SIGNED_2 => 2,
        X86_64_RELOC_SIGNED_4 => 4,
        X86_64_RELOC_UNSIGNED | X86_64_RELOC_SIGNED | X86_64_RELOC_BRANCH => 0,
        X86_64_RELOC_GOT | X86_64_RELOC_GOT_LOAD | X86_64_RELOC_TLV => return false,
        _ => return true,
    };
    // SIGNED_N includes -N in the input field even for a zero displacement.
    field(r, bytes).is_none_or(|v| v.wrapping_add(bias) != 0)
}

fn field(r: RelocationInfo, bytes: &[u8]) -> Option<i64> {
    let at = usize::try_from(r.r_address).ok()?;
    let width = r.field_width();
    let field = bytes.get(at..at.checked_add(width)?)?;
    match width {
        4 => Some(i64::from(i32::from_le_bytes(field.try_into().ok()?))),
        8 => Some(i64::from_le_bytes(field.try_into().ok()?)),
        _ => None,
    }
}

/// Whether code contains a possible assembler-resolved address (x86 LEA,
/// local call/pop, or ARM64 ADR). False positives only enlarge the dependency
/// closure; this conservative scan never modifies instruction bytes.
pub fn implicit_addresses(object: &MachoObject<'_>) -> bool {
    object.sections.iter().any(|atom| {
        atom.flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS != 0
            && if object.cputype == CPU_TYPE_ARM64 {
                object
                    .section_bytes(atom)
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .enumerate()
                    .any(|(i, word)| {
                        u32::from_le_bytes(*word) & 0x9f00_0000 == 0x1000_0000
                            && !atom.relocs.iter().any(|r| r.r_address as usize == i * 4)
                    })
            } else {
                object
                    .section_bytes(atom)
                    .windows(6)
                    .enumerate()
                    .any(|(offset, field)| {
                        let operand = if field[0] == 0x8d && field[1] & 0xc7 == 0x05 {
                            offset + 2
                        } else if field[0] == 0xe8
                            && field[1..5] == [0, 0, 0, 0]
                            && matches!(field[5], 0x58..=0x5f | 0x41)
                        {
                            // CALL next; POP reg captures its own PC. A REX
                            // prefix may precede a high-register POP. An
                            // external CALL's zero placeholder is relocated.
                            offset + 1
                        } else {
                            return false;
                        };
                        !atom.relocs.iter().any(|r| r.r_address as usize == operand)
                    })
            }
    })
}

/// Objects whose source references must be relocated when a public address
/// follows its physical body. Losing weak copies are consumers as well.
pub fn consumers(
    state: &bald_macho_incr_state::StateView<'_>,
    replaced: &FxHashSet<u32>,
    globals: &FxHashSet<usize>,
) -> Vec<usize> {
    (0..state.object_count())
        .filter(|&index| {
            !replaced.contains(&(index as u32))
                && (state.refs(index).any(|global| globals.contains(&global))
                    || state
                        .weak_copies(index)
                        .any(|(global, _)| globals.contains(&global)))
        })
        .collect()
}

/// Record each global and the constraints its retained references require.
pub fn globals(source: &PatchSource<'_>, link: &IncrementalSource<'_>) -> Vec<GlobalState> {
    // The object defining each absolute name, which its definition does
    // not carry.
    let absolute: FxHashMap<NameId, u32> = (source.objects.iter().enumerate())
        .flat_map(|(object_index, object)| {
            (object.symbols.iter().enumerate())
                .filter(|(_, symbol)| symbol.is_ext() && symbol.is_absolute())
                .map(move |(symbol_index, _)| {
                    let name = link.object_names.get(InputSymbolId::new(
                        ObjectId::from_usize_unchecked(object_index),
                        SymbolId::from_usize_unchecked(symbol_index),
                    ));
                    (name, object_index as u32)
                })
        })
        .collect();
    // Which object defines each name, and which names another object uses.
    let definer = |name: NameId, def: &Def| match def {
        Def::Section { obj, .. } => obj.index() as u32,
        Def::Absolute { .. } => absolute.get(&name).copied().unwrap_or(u32::MAX),
        Def::Common { .. } => u32::MAX,
    };
    let mut seen_outside: FxHashSet<NameId> = FxHashSet::default();
    for (object_index, object) in source.objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() {
                continue;
            }
            let name = link.object_names.get(InputSymbolId::new(
                ObjectId::from_usize_unchecked(object_index),
                SymbolId::from_usize_unchecked(symbol_index),
            ));
            if link
                .globals
                .get(&name)
                .is_some_and(|def| definer(name, def) != object_index as u32)
            {
                seen_outside.insert(name);
            }
        }
    }
    let commons: FxHashSet<NameId> = source
        .objects
        .iter()
        .enumerate()
        .flat_map(|(oi, object)| {
            object
                .symbols
                .iter()
                .enumerate()
                .filter(|(_, s)| s.is_common())
                .map(move |(si, _)| {
                    link.object_names
                        .get(InputSymbolId::from_indices_unchecked(oi, si))
                })
        })
        .filter(|name| matches!(link.globals.get(name), Some(Def::Common { .. })))
        .collect();
    let interior = displaced(&source.objects, &link.object_names, |oi, si| {
        let atom = AtomId::from_indices_unchecked(oi, si);
        source.placements.get(atom).is_some() && !source.folds.contains_key(&atom)
    });
    let mut globals: Vec<GlobalState> = (link.globals.iter())
        .map(|(&name, &def)| {
            let weak = match def {
                Def::Section { obj, sect, value } => {
                    let object = &source.objects[obj.index()];
                    object.symbols.iter().enumerate().any(|(index, symbol)| {
                        symbol.is_weak_def()
                            && symbol.n_value == value
                            && object.sym_sect[index] == sect
                            && link
                                .object_names
                                .get(InputSymbolId::from_indices_unchecked(obj.index(), index))
                                == name
                    })
                }
                Def::Common { .. } | Def::Absolute { .. } => false,
            };
            GlobalState {
                name: String::from_utf8_lossy(link.names.get(name)).into_owned(),
                addr: bald_macho_reloc_target::final_addr(
                    &link.sections,
                    &source.placements,
                    &source.objects,
                    def,
                ),
                definer: definer(name, &def),
                flags: if seen_outside.contains(&name) {
                    GlobalState::SEEN_OUTSIDE
                } else {
                    0
                } | if weak { GlobalState::WEAK } else { 0 }
                    | if interior.contains(&name) {
                        GlobalState::INTERIOR
                    } else {
                        0
                    }
                    | if commons.contains(&name) {
                        GlobalState::COMMON
                    } else {
                        0
                    }
                    | if matches!(def, Def::Absolute { .. }) {
                        GlobalState::ABSOLUTE
                    } else {
                        0
                    },
            }
        })
        .collect();
    globals.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    globals
}

/// Stable public entries and their command-line aliases. Physical source
/// addresses remain in placements for unwind, debug and function-start tables.
pub fn public_entries<'a>(
    names: &'a bald_macho_names::NameTable<'_>,
    thunks: impl Iterator<Item = (NameId, u64)>,
    aliases: &'a [(String, String)],
) -> FxHashMap<&'a [u8], u64> {
    let mut result: FxHashMap<&[u8], u64> =
        thunks.map(|(name, at)| (names.get(name), at)).collect();
    if !result.is_empty() {
        loop {
            let before = result.len();
            for (real, alias) in aliases {
                if let Some(&at) = result.get(real.as_bytes()) {
                    result.insert(alias.as_bytes(), at);
                }
            }
            if result.len() == before {
                break;
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::has_addend;
    use bald_macho_types::{
        ARM64_RELOC_PAGE21, RelocationInfo, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2,
        X86_64_RELOC_SIGNED_4,
    };

    #[test]
    fn trailing_x86_immediates_are_not_symbol_displacements() {
        for (kind, bias) in [
            (X86_64_RELOC_SIGNED_1, 1i32),
            (X86_64_RELOC_SIGNED_2, 2),
            (X86_64_RELOC_SIGNED_4, 4),
        ] {
            let r = RelocationInfo {
                r_address: 0,
                r_info: (u32::from(kind) << 28) | (2 << 25) | (1 << 27),
            };
            assert!(!has_addend(false, r, 0, &(-bias).to_le_bytes()));
            assert!(has_addend(false, r, 0, &(8 - bias).to_le_bytes()));
            assert!(has_addend(false, r, 0, &(-8 - bias).to_le_bytes()));
        }
    }

    #[test]
    fn arm_opcode_bits_do_not_mask_an_explicit_offset() {
        let r = RelocationInfo {
            r_address: 0,
            r_info: (u32::from(ARM64_RELOC_PAGE21) << 28) | (2 << 25) | (1 << 27),
        };
        let adrp = 0x9000_0008u32.to_le_bytes();
        assert!(!has_addend(true, r, 0, &adrp));
        assert!(has_addend(true, r, 8, &adrp));
        assert!(has_addend(true, r, -8, &adrp));
    }
}
