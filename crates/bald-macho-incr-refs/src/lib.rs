//! Address requirements that a function-entry thunk cannot preserve.
#![forbid(unsafe_code)]

pub mod commons;
pub mod slots;

#[cfg(test)]
mod weak_tests;

use bald_id::NonMaxU32;
use bald_macho_core::{Def, MachoPlacements, OutSec};
use bald_macho_ids::{AtomId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_incr_state::GlobalState;
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, ObjectNames};
use bald_macho_patch_snapshot::record::{IncrementalSource, PatchSource};
use bald_macho_types::pairs::{Pairing, paired_relocations};
use bald_macho_types::{
    ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_BRANCH26, ARM64_RELOC_PAGE21, ARM64_RELOC_PAGEOFF12,
    ARM64_RELOC_UNSIGNED, CPU_TYPE_ARM64, RelocationInfo, X86_64_RELOC_BRANCH, X86_64_RELOC_GOT, X86_64_RELOC_GOT_LOAD,
    X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4, X86_64_RELOC_TLV,
    X86_64_RELOC_UNSIGNED,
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
            let metadata = section.is_section(bald_macho_types::SectionKind::EhFrame)
                || section.is_section(bald_macho_types::SectionKind::CompactUnwind);
            let bytes = object.section_bytes(section);
            for entry in paired_relocations(&section.relocs, object.cputype) {
                let (r, addend) = (entry.reloc, entry.addend());
                let paired = entry.pairing == Pairing::Minuend;
                let difference = matches!(entry.pairing, Pairing::Subtrahend(_));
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
                if symbol.is_defined_sect() && (metadata || (paired || difference) && !symbol.is_weak_def()) {
                    continue;
                }
                // A difference's field mixes both operands and an addend;
                // conservatively keep either public operand at its body.
                if paired || difference || has_addend(arm, r, addend, bytes) {
                    result.insert(names.get(InputSymbolId::from_indices_unchecked(oi, r.symbolnum() as usize)));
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
            ARM64_RELOC_AUTHENTICATED_POINTER => explicit != 0 || field(r, bytes).is_none_or(|v| v as u32 != 0),
            ARM64_RELOC_PAGE21 | ARM64_RELOC_PAGEOFF12 | ARM64_RELOC_BRANCH26 => explicit != 0,
            // Other references address a GOT or TLV slot, not its contents.
            _ => false,
        };
    }
    match r.r_type() {
        X86_64_RELOC_UNSIGNED | X86_64_RELOC_BRANCH => field(r, bytes).is_none_or(|v| v != 0),
        // The assembler picks among these by the field's value, not by the
        // bytes the instruction has after it: `movl $7, f+3(%rip)` is
        // SIGNED_1 with -1. The displacement from the symbol is the field
        // plus those bytes, which only the instruction tells.
        X86_64_RELOC_SIGNED | X86_64_RELOC_SIGNED_1 | X86_64_RELOC_SIGNED_2 | X86_64_RELOC_SIGNED_4 => {
            let at = usize::try_from(r.r_address).ok();
            let trailing = at.and_then(|at| rip_immediate(bytes, at));
            trailing.zip(field(r, bytes)).is_none_or(|(trailing, v)| v.wrapping_add(trailing) != 0)
        }
        X86_64_RELOC_GOT | X86_64_RELOC_GOT_LOAD | X86_64_RELOC_TLV => false,
        _ => true,
    }
}

/// The bytes of immediate after the RIP-relative displacement at `at`, by
/// the one-byte opcode before its ModRM byte; `None` for any instruction
/// whose opcode the bytes before it leave in doubt (an escape, a VEX, EVEX
/// or XOP prefix, an operand-size prefix before an immediate that it sizes).
fn rip_immediate(bytes: &[u8], at: usize) -> Option<i64> {
    let before = |back: usize| at.checked_sub(back).and_then(|i| bytes.get(i).copied());
    let (modrm, opcode) = (before(1)?, before(2)?);
    if modrm & 0xc7 != 0x05 {
        return None;
    }
    // A longer opcode, or a byte of one, whichever the earlier bytes are.
    if matches!(before(3), Some(0x0f | 0x38 | 0x3a))
        || before(4) == Some(0xc5)
        || matches!(before(5), Some(0xc4 | 0x8f))
        || before(6) == Some(0x62)
    {
        return None;
    }
    let reg = (modrm >> 3) & 7;
    let word = || if matches!(before(3), Some(0x66)) || matches!(before(4), Some(0x66)) { None } else { Some(4) };
    match opcode {
        0x80 | 0x83 | 0xc0 | 0xc1 | 0x6b => Some(1),
        0xc6 if reg == 0 => Some(1),
        0xf6 if reg < 2 => Some(1),
        0x81 | 0x69 => word(),
        0xc7 if reg == 0 => word(),
        0xf7 if reg < 2 => word(),
        0x00..=0x03 | 0x08..=0x0b | 0x10..=0x13 | 0x18..=0x1b | 0x20..=0x23 | 0x28..=0x2b | 0x30..=0x33 => Some(0),
        0x38..=0x3b | 0x63 | 0x84..=0x8b | 0x8d | 0xd0..=0xd3 | 0xd8..=0xdf | 0xf6 | 0xf7 | 0xfe | 0xff => Some(0),
        0x8f if reg == 0 => Some(0),
        _ => None,
    }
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
/// local CALL, or ARM64 ADR/ADRP/BL). False positives only enlarge the dependency
/// closure; this conservative scan never modifies instruction bytes.
/// Executable status follows current output placements, including merged flags.
pub fn implicit_addresses(
    object: &MachoObject<'_>,
    oi: ObjectId,
    placements: &MachoPlacements,
    out_secs: &[OutSec],
) -> bool {
    let executable = |si| {
        placements
            .get(AtomId::new(oi, bald_macho_ids::InputSectionId::from_usize_unchecked(si)))
            .is_some_and(|p| out_secs[p.out_sec.index()].flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS != 0)
    };
    object.sections.iter().enumerate().any(|(si, atom)| {
        executable(si) && {
            let relocated = bald_code_addresses::relocation_sites(atom.relocs.iter().map(|r| r.r_address as usize));
            if object.cputype == CPU_TYPE_ARM64 {
                bald_code_addresses::arm64(object.section_bytes(atom), relocated)
            } else {
                bald_code_addresses::x86(object.section_bytes(atom), true, relocated)
            }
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
                    || state.weak_copies(index).any(|(global, _)| globals.contains(&global)))
        })
        .collect()
}

// Share the existing external-reference walk. Record a weak name only after
// checking the selected definition's exact object, atom and value; this keeps
// aliases and losing weak definitions from marking a strong winner weak.
fn global_constraints(
    objects: &[MachoObject<'_>],
    names: &ObjectNames,
    globals: &FxHashMap<NameId, Def>,
    definer: impl Fn(NameId, &Def) -> Option<NonMaxU32>,
) -> (FxHashSet<NameId>, FxHashSet<NameId>) {
    let (mut outside, mut weak) = (FxHashSet::default(), FxHashSet::default());
    for (oi, object) in objects.iter().enumerate() {
        for (si, symbol) in object.symbols.iter().enumerate() {
            let external = !symbol.is_stab() && symbol.is_ext();
            let weak_def = symbol.is_weak_def();
            if !external && !weak_def {
                continue;
            }
            let name = names.get(InputSymbolId::from_indices_unchecked(oi, si));
            let Some(def) = globals.get(&name) else {
                continue;
            };
            if external && definer(name, def) != NonMaxU32::new(oi as u32) {
                outside.insert(name);
            }
            if weak_def
                && matches!(*def, Def::Section { obj, sect, value }
                    if obj.index() == oi && sect == object.sym_sect[si] && value == symbol.n_value)
            {
                weak.insert(name);
            }
        }
    }
    (outside, weak)
}

/// Record each global and the constraints its retained references require.
pub fn globals(source: &PatchSource<'_>, link: &IncrementalSource<'_>) -> Vec<GlobalState> {
    // The object defining each absolute name, which its definition does
    // not carry.
    let absolute: FxHashMap<NameId, u32> = (source.objects.iter().enumerate())
        .flat_map(|(object_index, object)| {
            (object.symbols.iter().enumerate()).filter(|(_, symbol)| symbol.is_ext() && symbol.is_absolute()).map(
                move |(symbol_index, _)| {
                    let name = link.object_names.get(InputSymbolId::new(
                        ObjectId::from_usize_unchecked(object_index),
                        SymbolId::from_usize_unchecked(symbol_index),
                    ));
                    (name, object_index as u32)
                },
            )
        })
        .collect();
    // Which object defines each name, and which names another object uses.
    let definer = |name: NameId, def: &Def| match def {
        Def::Section { obj, .. } => NonMaxU32::new(obj.get()),
        Def::Absolute { .. } => absolute.get(&name).copied().and_then(NonMaxU32::new),
        Def::Common { .. } => None,
    };
    let (seen_outside, weak_definitions) =
        global_constraints(&source.objects, &link.object_names, &link.globals, definer);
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
                .map(move |(si, _)| link.object_names.get(InputSymbolId::from_indices_unchecked(oi, si)))
        })
        .filter(|name| matches!(link.globals.get(name), Some(Def::Common { .. })))
        .collect();
    let interior = displaced(&source.objects, &link.object_names, |oi, si| {
        let atom = AtomId::from_indices_unchecked(oi, si);
        source.placements.get(atom).is_some() && !source.folds.contains_key(&atom)
    });
    let mut globals: Vec<GlobalState> = (link.globals.iter())
        .map(|(&name, &def)| {
            let weak = weak_definitions.contains(&name);
            GlobalState {
                name: String::from_utf8_lossy(link.names.get(name)).into_owned(),
                addr: bald_macho_reloc_target::final_addr(&link.sections, &source.placements, &source.objects, def),
                definer: definer(name, &def),
                flags: if seen_outside.contains(&name) { GlobalState::SEEN_OUTSIDE } else { 0 }
                    | if weak { GlobalState::WEAK } else { 0 }
                    | if interior.contains(&name) { GlobalState::INTERIOR } else { 0 }
                    | if commons.contains(&name) { GlobalState::COMMON } else { 0 }
                    | if matches!(def, Def::Absolute { .. }) { GlobalState::ABSOLUTE } else { 0 },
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
    let mut result: FxHashMap<&[u8], u64> = thunks.map(|(name, at)| (names.get(name), at)).collect();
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
        ARM64_RELOC_PAGE21, RelocationInfo, X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2,
        X86_64_RELOC_SIGNED_4,
    };

    #[test]
    fn trailing_x86_immediates_are_not_symbol_displacements() {
        // (instruction up to its displacement, immediate, relocation type,
        // the field's value, whether the symbol is displaced)
        type Case = (&'static [u8], &'static [u8], u8, i32, bool);
        let cases: [Case; 9] = [
            (&[0x48, 0x8d, 0x05], &[], X86_64_RELOC_SIGNED, 0, false),
            (&[0x80, 0x3d], &[0], X86_64_RELOC_SIGNED_1, -1, false),
            (&[0xc7, 0x05], &[7, 0, 0, 0], X86_64_RELOC_SIGNED_4, -4, false),
            // `movl $7, f+3(%rip)` and `movl $7, f+4(%rip)`.
            (&[0xc7, 0x05], &[7, 0, 0, 0], X86_64_RELOC_SIGNED_1, -1, true),
            (&[0xc7, 0x05], &[7, 0, 0, 0], X86_64_RELOC_SIGNED, 0, true),
            // `movb $1, f+1(%rip)`.
            (&[0xc6, 0x05], &[1], X86_64_RELOC_SIGNED, 0, true),
            (&[0x48, 0x8b, 0x05], &[], X86_64_RELOC_SIGNED, 8, true),
            // An operand-size prefix makes the immediate two bytes.
            (&[0x66, 0xc7, 0x05], &[7, 0], X86_64_RELOC_SIGNED_2, -2, true),
            // `roundsd $1, f(%rip), %xmm0`: an escape the opcode table leaves.
            (&[0x66, 0x0f, 0x3a, 0x0b, 0x05], &[1], X86_64_RELOC_SIGNED_1, -1, true),
        ];
        for (code, immediate, kind, value, displaced) in cases {
            let bytes = [code, &value.to_le_bytes(), immediate].concat();
            let r = RelocationInfo {
                r_address: code.len() as i32,
                r_info: (u32::from(kind) << 28) | (2 << 25) | (1 << 24),
            };
            assert_eq!(has_addend(false, r, 0, &bytes), displaced, "{code:x?} {value}");
        }
    }

    #[test]
    fn arm_opcode_bits_do_not_mask_an_explicit_offset() {
        let r = RelocationInfo { r_address: 0, r_info: (u32::from(ARM64_RELOC_PAGE21) << 28) | (2 << 25) | (1 << 27) };
        let adrp = 0x9000_0008u32.to_le_bytes();
        assert!(!has_addend(true, r, 0, &adrp));
        assert!(has_addend(true, r, 8, &adrp));
        assert!(has_addend(true, r, -8, &adrp));
    }
}
