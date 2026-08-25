//! Mach-O relocation application for arm64 and x86-64, plus the
//! address-resolution helpers the unwind and link crates share.

use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;

use bald_macho::*;
use bald_macho_core::*;
use bald_macho_input::MachoObject;

/// Link-wide tables shared by every per-section relocation job.
#[derive(Clone, Copy)]
pub struct RelocContext<'a> {
    pub out_secs: &'a [OutSec],
    pub placements: &'a [Vec<Option<Placement>>],
    pub objects: &'a [MachoObject],
    pub globals: &'a FxHashMap<&'a [u8], Def>,
    pub imports: &'a Imports,
}

pub fn reloc_is_import(
    obj: &MachoObject,
    r: RelocationInfo,
    imports: &FxHashMap<Vec<u8>, i64>,
) -> bool {
    import_ord(obj, r, imports).is_some()
}

/// The dylib ordinal for an extern relocation targeting an import, if any.
pub fn import_ord(
    obj: &MachoObject,
    r: RelocationInfo,
    imports: &FxHashMap<Vec<u8>, i64>,
) -> Option<i64> {
    if !r.is_extern() {
        return None;
    }
    let sym = &obj.symbols[r.symbolnum() as usize];
    if sym.is_defined_sect() {
        return None;
    }
    imports.get(obj.sym_name(sym)).copied()
}

// Load-command sizes.
/// Final linked address of a symbol defined in some object.
pub fn final_addr(
    out_secs: &[OutSec],
    placements: &[Vec<Option<Placement>>],
    objects: &[MachoObject],
    def: Def,
) -> u64 {
    match def {
        Def::Section { obj, sect, value } => {
            // A malformed object can point a "defined" symbol at a section that
            // was never placed (e.g. an empty/dropped one); treat it as 0 rather
            // than panicking.
            let Some(pl) = placements
                .get(obj)
                .and_then(|v| v.get(sect))
                .copied()
                .flatten()
            else {
                return 0;
            };
            let os = &out_secs[pl.out_sec];
            let in_sec = &objects[obj].sections[sect];
            os.addr + pl.offset + (value - in_sec.addr)
        }
        Def::Common { addr } => addr,
    }
}

/// Address of an input section's origin in the output.
pub fn section_out_addr(
    out_secs: &[OutSec],
    placements: &[Vec<Option<Placement>>],
    obj: usize,
    sect: usize,
) -> Option<u64> {
    let pl = (*placements.get(obj)?.get(sect)?)?;
    Some(out_secs[pl.out_sec].addr + pl.offset)
}

fn loh_location(
    out_len: usize,
    out_secs: &[OutSec],
    placements: &[Vec<Option<Placement>>],
    objects: &[MachoObject],
    oi: usize,
    address: u64,
) -> Option<(usize, u64, usize)> {
    if address & 3 != 0 {
        return None;
    }
    let obj = objects.get(oi)?;
    let address_end = address.checked_add(4)?;
    let (si, sec) = obj.sections.iter().enumerate().find(|(_, sec)| {
        sec.is_code()
            && address >= sec.addr
            && sec
                .addr
                .checked_add(sec.size)
                .is_some_and(|section_end| address_end <= section_end)
    })?;
    let placement = placements.get(oi)?.get(si).copied().flatten()?;
    let output = out_secs.get(placement.out_sec)?;
    if output.zerofill {
        return None;
    }
    let offset = address - sec.addr;
    let field = u64::from(output.offset)
        .checked_add(placement.offset)?
        .checked_add(offset)?;
    let field = usize::try_from(field).ok()?;
    if field.checked_add(4)? > out_len {
        return None;
    }
    let pc = output
        .addr
        .checked_add(placement.offset)?
        .checked_add(offset)?;
    Some((field, pc, si))
}

fn adrp_page(instruction: u32, pc: u64) -> Option<u64> {
    if instruction & 0x9f00_0000 != 0x9000_0000 {
        return None;
    }
    let encoded = (((instruction >> 5) & 0x7ffff) << 2) | ((instruction >> 29) & 3);
    let pages = ((encoded as i64) << 43) >> 43;
    Some(((pc & !0xfff) as i64).wrapping_add(pages << 12) as u64)
}

fn encode_adr(pc: u64, target: u64, register: u32) -> Option<u32> {
    if register == 31 {
        return None;
    }
    let displacement = i128::from(target) - i128::from(pc);
    if !(-(1i128 << 20)..(1i128 << 20)).contains(&displacement) {
        return None;
    }
    let encoded = displacement as u64 & 0x1f_ffff;
    Some(
        0x1000_0000
            | (((encoded as u32) & 3) << 29)
            | ((((encoded as u32) >> 2) & 0x7ffff) << 5)
            | register,
    )
}

fn encode_adrp_add(pc: u64, target: u64, register: u32) -> Option<(u32, u32)> {
    if register == 31 {
        return None;
    }
    let pages = (i128::from(target & !0xfff) - i128::from(pc & !0xfff)) >> 12;
    if !(-(1i128 << 20)..(1i128 << 20)).contains(&pages) {
        return None;
    }
    let encoded = pages as u64 & 0x1f_ffff;
    let adrp = 0x9000_0000
        | (((encoded as u32) & 3) << 29)
        | ((((encoded as u32) >> 2) & 0x7ffff) << 5)
        | register;
    let add = 0x9100_0000 | (((target as u32) & 0xfff) << 10) | (register << 5) | register;
    Some((adrp, add))
}

fn output_location(
    out_len: usize,
    out_secs: &[OutSec],
    address: u64,
    width: u64,
) -> Option<(usize, &OutSec)> {
    let address_end = address.checked_add(width)?;
    let section = out_secs.iter().find(|section| {
        !section.zerofill
            && address >= section.addr
            && section
                .addr
                .checked_add(section.size)
                .is_some_and(|section_end| address_end <= section_end)
    })?;
    let field = u64::from(section.offset).checked_add(address - section.addr)?;
    let field = usize::try_from(field).ok()?;
    if field.checked_add(usize::try_from(width).ok()?)? > out_len {
        return None;
    }
    Some((field, section))
}

fn adrp_add_target(adrp: u32, adrp_pc: u64, add: u32) -> Option<(u32, u64)> {
    if add & 0xffc0_0000 != 0x9100_0000 {
        return None;
    }
    let register = adrp & 31;
    if register == 31 || (add >> 5) & 31 != register || add & 31 != register {
        return None;
    }
    let target = adrp_page(adrp, adrp_pc)?.checked_add(((add >> 10) & 0xfff) as u64)?;
    Some((register, target))
}

fn relax_adrp_add(out: &mut [u8], adrp_field: usize, adrp_pc: u64, add_field: usize) -> bool {
    let adrp = read32(out, adrp_field);
    let add = read32(out, add_field);
    let Some((register, target)) = adrp_add_target(adrp, adrp_pc, add) else {
        return false;
    };
    let Some(adr) = encode_adr(adrp_pc, target, register) else {
        return false;
    };
    write32(out, adrp_field, adr);
    write32(out, add_field, 0xd503_201f);
    true
}

fn relax_adrp_adrp(
    out: &mut [u8],
    first_field: usize,
    first_pc: u64,
    second_field: usize,
    second_pc: u64,
) -> bool {
    if second_field <= first_field {
        return false;
    }
    let first = read32(out, first_field);
    let second = read32(out, second_field);
    if first & 31 == 31 || first & 31 != second & 31 {
        return false;
    }
    let (Some(first_page), Some(second_page)) =
        (adrp_page(first, first_pc), adrp_page(second, second_pc))
    else {
        return false;
    };
    if first_page != second_page {
        return false;
    }
    write32(out, second_field, 0xd503_201f);
    true
}

fn literal_load(instruction: u32, pc: u64, target: u64) -> Option<u32> {
    let (scale, literal_opcode) = match instruction & 0xffc0_0000 {
        0xb940_0000 => (2, 0x1800_0000),
        0xf940_0000 => (3, 0x5800_0000),
        0xb980_0000 => (2, 0x9800_0000),
        _ => return None,
    };
    let effective_target =
        target.checked_add((((instruction >> 10) & 0xfff) as u64).checked_shl(scale)?)?;
    let displacement = i128::from(effective_target) - i128::from(pc);
    if displacement & 3 != 0 || !(-(1i128 << 20)..(1i128 << 20)).contains(&displacement) {
        return None;
    }
    let immediate = ((displacement >> 2) as u32) & 0x7ffff;
    Some(literal_opcode | (immediate << 5) | (instruction & 31))
}

fn fold_pageoff_into_memory(instruction: u32, target: u64, is_load: bool) -> Option<u32> {
    let (scale, instruction_is_load) = match instruction & 0xffc0_0000 {
        0x3900_0000 => (0, false),
        0x3940_0000 | 0x3980_0000 | 0x39c0_0000 => (0, true),
        0x7900_0000 => (1, false),
        0x7940_0000 | 0x7980_0000 | 0x79c0_0000 => (1, true),
        0xb900_0000 => (2, false),
        0xb940_0000 | 0xb980_0000 => (2, true),
        0xf900_0000 => (3, false),
        0xf940_0000 => (3, true),
        0x3d00_0000 => (0, false),
        0x3d40_0000 => (0, true),
        0x7d00_0000 => (1, false),
        0x7d40_0000 => (1, true),
        0xbd00_0000 => (2, false),
        0xbd40_0000 => (2, true),
        0xfd00_0000 => (3, false),
        0xfd40_0000 => (3, true),
        0x3d80_0000 => (4, false),
        0x3dc0_0000 => (4, true),
        _ => return None,
    };
    if instruction_is_load != is_load {
        return None;
    }
    let existing = u64::from((instruction >> 10) & 0xfff) << scale;
    let offset = (target & 0xfff).checked_add(existing)?;
    let alignment = 1u64 << scale;
    if offset & (alignment - 1) != 0 || offset / alignment > 0xfff {
        return None;
    }
    Some((instruction & !(0xfff << 10)) | ((offset as u32 >> scale) << 10))
}

fn relax_adrp_ldr(
    out: &mut [u8],
    adrp_field: usize,
    adrp_pc: u64,
    load_field: usize,
    load_pc: u64,
) -> bool {
    let adrp = read32(out, adrp_field);
    let load = read32(out, load_field);
    if adrp & 31 == 31 || (load >> 5) & 31 != adrp & 31 {
        return false;
    }
    let Some(page) = adrp_page(adrp, adrp_pc) else {
        return false;
    };
    let Some(literal) = literal_load(load, load_pc, page) else {
        return false;
    };
    write32(out, adrp_field, 0xd503_201f);
    write32(out, load_field, literal);
    true
}

fn relax_adrp_add_memory(
    out: &mut [u8],
    adrp_field: usize,
    adrp_pc: u64,
    add_field: usize,
    memory_field: usize,
    memory_pc: u64,
    is_load: bool,
) -> bool {
    let adrp = read32(out, adrp_field);
    let add = read32(out, add_field);
    let Some((target_register, target)) = adrp_add_target(adrp, adrp_pc, add) else {
        return false;
    };
    let memory = read32(out, memory_field);
    if (memory >> 5) & 31 != target_register {
        return false;
    }
    if is_load && let Some(literal) = literal_load(memory, memory_pc, target) {
        write32(out, adrp_field, 0xd503_201f);
        write32(out, add_field, 0xd503_201f);
        write32(out, memory_field, literal);
        return true;
    }
    let Some(folded) = fold_pageoff_into_memory(memory, target, is_load) else {
        return false;
    };
    write32(out, add_field, 0xd503_201f);
    write32(out, memory_field, folded);
    true
}

fn got_target(
    out: &[u8],
    out_secs: &[OutSec],
    adrp: u32,
    adrp_pc: u64,
    load: u32,
) -> Option<(u32, u64)> {
    if load & 0xffc0_0000 != 0xf940_0000 {
        return None;
    }
    let adrp_register = adrp & 31;
    let target_register = load & 31;
    if adrp_register == 31 || target_register != adrp_register || (load >> 5) & 31 != adrp_register
    {
        return None;
    }
    let got_address =
        adrp_page(adrp, adrp_pc)?.checked_add((((load >> 10) & 0xfff) as u64) << 3)?;
    let (got_field, section) = output_location(out.len(), out_secs, got_address, 8)?;
    if section.sectname != "__got" {
        return None;
    }
    let target = read_field(out, got_field, 8);
    (target != 0).then_some((target_register, target))
}

fn relax_adrp_ldr_got(
    out: &mut [u8],
    out_secs: &[OutSec],
    adrp_field: usize,
    adrp_pc: u64,
    got_load_field: usize,
    tail: Option<(usize, u64, bool)>,
) -> bool {
    let adrp = read32(out, adrp_field);
    let got_load = read32(out, got_load_field);
    let Some((target_register, target)) = got_target(out, out_secs, adrp, adrp_pc, got_load) else {
        return false;
    };

    if let Some((tail_field, tail_pc, is_load)) = tail {
        let tail_instruction = read32(out, tail_field);
        if tail_instruction & 0x3a00_0000 != 0x3800_0000
            || (tail_instruction >> 5) & 31 != target_register
        {
            return false;
        }
        if is_load && let Some(literal) = literal_load(tail_instruction, tail_pc, target) {
            write32(out, adrp_field, 0xd503_201f);
            write32(out, got_load_field, 0xd503_201f);
            write32(out, tail_field, literal);
            return true;
        }
    }

    if let Some(adr) = encode_adr(adrp_pc, target, target_register) {
        write32(out, adrp_field, adr);
        write32(out, got_load_field, 0xd503_201f);
    } else if let Some((adrp, add)) = encode_adrp_add(adrp_pc, target, target_register) {
        write32(out, adrp_field, adrp);
        write32(out, got_load_field, add);
    } else {
        return false;
    }
    true
}

/// Apply safe ARM64 linker optimization hints after ordinary relocations.
pub fn apply_optimization_hints_arm64(
    out: &mut [u8],
    out_secs: &[OutSec],
    placements: &[Vec<Option<Placement>>],
    objects: &[MachoObject],
) -> usize {
    let mut applied = 0usize;
    for (oi, object) in objects.iter().enumerate() {
        for hint in &object.optimization_hints {
            let Some((first_field, first_pc, first_section)) =
                loh_location(out.len(), out_secs, placements, objects, oi, hint.args[0])
            else {
                continue;
            };
            let Some((second_field, second_pc, second_section)) =
                loh_location(out.len(), out_secs, placements, objects, oi, hint.args[1])
            else {
                continue;
            };
            if first_section != second_section || second_pc <= first_pc {
                continue;
            }
            let changed = match hint.kind {
                LOH_ARM64_ADRP_ADRP => {
                    relax_adrp_adrp(out, first_field, first_pc, second_field, second_pc)
                }
                LOH_ARM64_ADRP_ADD => relax_adrp_add(out, first_field, first_pc, second_field),
                LOH_ARM64_ADRP_LDR => {
                    relax_adrp_ldr(out, first_field, first_pc, second_field, second_pc)
                }
                LOH_ARM64_ADRP_ADD_LDR | LOH_ARM64_ADRP_ADD_STR => {
                    let Some((third_field, third_pc, third_section)) =
                        loh_location(out.len(), out_secs, placements, objects, oi, hint.args[2])
                    else {
                        continue;
                    };
                    if third_section != first_section || third_pc <= second_pc {
                        continue;
                    }
                    relax_adrp_add_memory(
                        out,
                        first_field,
                        first_pc,
                        second_field,
                        third_field,
                        third_pc,
                        hint.kind == LOH_ARM64_ADRP_ADD_LDR,
                    )
                }
                LOH_ARM64_ADRP_LDR_GOT => {
                    relax_adrp_ldr_got(out, out_secs, first_field, first_pc, second_field, None)
                }
                LOH_ARM64_ADRP_LDR_GOT_LDR | LOH_ARM64_ADRP_LDR_GOT_STR => {
                    let Some((third_field, third_pc, third_section)) =
                        loh_location(out.len(), out_secs, placements, objects, oi, hint.args[2])
                    else {
                        continue;
                    };
                    if third_section != first_section || third_pc <= second_pc {
                        continue;
                    }
                    relax_adrp_ldr_got(
                        out,
                        out_secs,
                        first_field,
                        first_pc,
                        second_field,
                        Some((
                            third_field,
                            third_pc,
                            hint.kind == LOH_ARM64_ADRP_LDR_GOT_LDR,
                        )),
                    )
                }
                _ => false,
            };
            applied += usize::from(changed);
        }
    }
    applied
}

pub fn apply_relocs_arm64(
    out: &mut [u8],
    context: &RelocContext<'_>,
    oi: usize,
    si: usize,
    pl: Placement,
) -> Result<()> {
    let out_secs = context.out_secs;
    let placements = context.placements;
    let objects = context.objects;
    let globals = context.globals;
    let imports = context.imports;
    let obj = &objects[oi];
    let sec = &obj.sections[si];
    let in_addr = sec.addr;
    let out_base = out_secs[pl.out_sec].offset as u64 + pl.offset;
    let out_addr = out_secs[pl.out_sec].addr + pl.offset;

    // ARM64_RELOC_ADDEND carries an explicit addend for the *next* relocation.
    let mut pending_addend: i64 = 0;

    // Process in FILE order — do not reverse.
    //
    // The array is emitted descending by address, and an earlier version
    // reversed it to walk addresses upward. That silently broke every PAIRED
    // relocation, because a pair's pseudo-entry comes first *in array order*,
    // not at a lower address. A real rustc object has
    //
    //     [136] addr=0xe14c ADDEND(1560)
    //     [137] addr=0xe14c PAGEOFF12     <- the entry the addend belongs to
    //
    // and after reversing, the PAGEOFF12 is seen before its ADDEND: the addend
    // lands on whatever relocation follows, or is dropped. SUBTRACTOR/UNSIGNED
    // pairs break the same way, which is how this surfaced — "SUBTRACTOR
    // without its paired relocation" when such a pair sat at the end. Nothing
    // else depends on address order: each relocation patches its own site.
    let relocs: Vec<RelocationInfo> = sec.relocs.clone();
    let mut idx = 0;
    while idx < relocs.len() {
        let r = relocs[idx];
        let rtype = r.r_type();

        if rtype == ARM64_RELOC_ADDEND {
            pending_addend = r.symbolnum() as i64;
            idx += 1;
            continue;
        }

        // ARM64_RELOC_SUBTRACTOR is a pair: (SUBTRACTOR from, UNSIGNED to).
        if rtype == ARM64_RELOC_SUBTRACTOR {
            let r2 = *relocs
                .get(idx + 1)
                .context("ARM64_RELOC_SUBTRACTOR without its paired relocation")?;
            let from = reloc_target(out_secs, placements, objects, globals, obj, r)?;
            let to = reloc_target(out_secs, placements, objects, globals, obj, r2)?;
            let field = (out_base as i64 + r.r_address as i64) as usize;
            // The pair's addend lives IN the field, and dropping it is not a
            // rounding error — it is usually the whole distance. An FDE's
            // pc_begin is `func - .`, which the assembler emits against the
            // section-start label with the field holding -(offset of the field
            // within the section):
            //
            //   SUBTRACTOR ltmp6 (0x3c8)  UNSIGNED ___rust_try (0x1a0)  field -0x168
            //   value = (0x1a0 - 0x3c8) + (-0x168) = -0x390 = 0x1a0 - (0x3c8+0x168)
            //
            // Ignoring it left every FDE pointing at some other address: only
            // 20 of 1406 pc_begin values in a Rust link landed on a function,
            // against 1406 of 1406 for ld64.
            let addend = match r.field_width() {
                8 => i64::from_le_bytes(out[field..field + 8].try_into().unwrap()),
                4 => i32::from_le_bytes(out[field..field + 4].try_into().unwrap()) as i64,
                w => bail!("{}: SUBTRACTOR width {w}", obj.name),
            };
            let value = to as i64 - from as i64 + addend + pending_addend;
            match r.field_width() {
                8 => out[field..field + 8].copy_from_slice(&(value as u64).to_le_bytes()),
                4 => out[field..field + 4].copy_from_slice(&(value as i32 as u32).to_le_bytes()),
                w => bail!("{}: SUBTRACTOR width {w}", obj.name),
            }
            pending_addend = 0;
            idx += 2;
            continue;
        }

        // Dylib imports: a call goes through the symbol's stub, a GOT load
        // through its GOT slot, and a bare 64-bit pointer is bound by dyld at
        // load time (leave the field holding just the addend).
        let import_name = if r.is_extern() {
            let sym = &obj.symbols[r.symbolnum() as usize];
            (!sym.is_defined_sect())
                .then(|| obj.sym_name(sym))
                .filter(|n| imports.names.contains(*n))
        } else {
            None
        };
        let import_target = match (import_name, rtype) {
            (Some(n), ARM64_RELOC_BRANCH26) => Some(imports.stub[n]),
            (
                Some(n),
                ARM64_RELOC_GOT_LOAD_PAGE21
                | ARM64_RELOC_GOT_LOAD_PAGEOFF12
                | ARM64_RELOC_POINTER_TO_GOT,
            ) => Some(imports.got[n]),
            (Some(_), ARM64_RELOC_UNSIGNED | ARM64_RELOC_AUTHENTICATED_POINTER) => {
                // Bound by dyld; leave the field (dyld writes symbol + addend).
                pending_addend = 0;
                idx += 1;
                continue;
            }
            _ => None,
        };
        let objc_stub_target = if r.is_extern() && rtype == ARM64_RELOC_BRANCH26 {
            let name = obj.sym_name(&obj.symbols[r.symbolnum() as usize]);
            imports.objc_stub.get(name).copied()
        } else {
            None
        };
        // A GOT-kind relocation against a symbol DEFINED in this image gets a
        // local GOT slot holding that symbol's address (see Imports::local_got).
        // Without this the relocation resolved to the symbol itself, which is a
        // different thing entirely: the consumer indirects through what it is
        // given, so it read the symbol's first word instead of its address.
        let local_got_target = if import_target.is_none() && r.is_extern() {
            let name = obj.sym_name(&obj.symbols[r.symbolnum() as usize]);
            match rtype {
                ARM64_RELOC_GOT_LOAD_PAGE21
                | ARM64_RELOC_GOT_LOAD_PAGEOFF12
                | ARM64_RELOC_POINTER_TO_GOT => imports.local_got.get(name).copied(),
                _ => None,
            }
        } else {
            None
        };
        // A TLVP reference resolves to the symbol's __thread_ptrs slot, then is
        // applied exactly like the corresponding GOT page/pageoff form.
        let tlv_target = if is_tlvp_reloc(Arch::Arm64, rtype) {
            let name = obj.sym_name(&obj.symbols[r.symbolnum() as usize]);
            imports.tlv.get(name).copied()
        } else {
            None
        };

        let target = match import_target
            .or(objc_stub_target)
            .or(local_got_target)
            .or(tlv_target)
        {
            Some(t) => t,
            None => reloc_target(out_secs, placements, objects, globals, obj, r)?,
        };
        let addend = pending_addend;
        pending_addend = 0;
        let field = (out_base as i64 + r.r_address as i64) as usize;
        let p = out_addr + r.r_address as u64; // address of the field being patched
        // `symbol + addend` is resolved through the atom that actually holds
        // the target, not by offsetting the symbol's own address. With
        // sections cut into atoms those are different answers whenever the
        // addend reaches past the symbol's piece — see `addr_in_object`. This
        // has to cover EVERY relocation kind: an `adrp`/`add` pair carries its
        // addend in ARM64_RELOC_ADDEND, so handling only UNSIGNED leaves the
        // common case wrong.
        let mut s = (target as i64 + addend) as u64;
        if addend != 0 && r.is_extern()
            && let Some(sym) = obj.symbols.get(r.symbolnum() as usize)
                && sym.is_defined_sect() && !(sym.is_weak_def() && sym.is_ext()) {
                    let want = (sym.n_value as i64 + addend) as u64;
                    if let Some(a) = addr_in_object(out_secs, placements, objects, oi, want) {
                        s = a;
                    }
                }

        match rtype {
            // Resolved like an 8-byte absolute, except that the addend is
            // the field's LOW half only — the high half is the signing
            // scheme, which the chained record carries instead.
            ARM64_RELOC_AUTHENTICATED_POINTER => {
                let f = read_field(out, field, 8);
                let (_, addend) = bald_macho_dyld::chained::decode_auth(f);
                write_field(out, field, 8, s.wrapping_add(addend as u64));
            }
            ARM64_RELOC_UNSIGNED => {
                // The addend is IMPLICIT — Mach-O keeps it in the field, not
                // in the relocation — and that is true of extern relocations
                // too, which this used to treat as always zero.
                //
                // The assembler wrote `target's in-object address + addend`.
                // Subtracting what the target was in the object leaves the
                // addend, which is then added to the linked address. For a
                // section-based relocation that baseline is the section's
                // address; for a symbol it is the symbol's value.
                //
                // Losing it is not a rounding error. Swift class metadata
                // stores its rodata pointer as `rodata + 2`, the low bit being
                // SWIFT_CLASS_IS_SWIFT_MASK — the flag that tells the runtime
                // this is a Swift class at all. Dropping the +2 left every
                // Swift class looking like a plain Objective-C one:
                // `type(of:)` reported the mangled ObjC name (`_TtC1r6Widget`
                // instead of `Widget`) and every dynamic cast to a protocol
                // returned nil, with no diagnostic anywhere.
                // The two relocation kinds store it differently. A SECTION
                // based one holds the target's in-object ADDRESS, so the
                // section's own address has to come off to leave the addend.
                // An EXTERN one names a symbol and holds the addend on its
                // own, with nothing to subtract.
                let baseline = if r.is_extern() {
                    0
                } else {
                    section_in_addr(objects, oi, r)
                };
                let implicit = read_field(out, field, r.field_width()).wrapping_sub(baseline);
                // Same rule as above, for the addend UNSIGNED keeps in its
                // field rather than in a companion relocation.
                let mut v = s.wrapping_add(implicit);
                if implicit != 0 && r.is_extern()
                    && let Some(sym) = obj.symbols.get(r.symbolnum() as usize)
                        && sym.is_defined_sect() && !(sym.is_weak_def() && sym.is_ext()) {
                            let want = sym.n_value.wrapping_add(implicit);
                            if let Some(a) = addr_in_object(out_secs, placements, objects, oi, want)
                            {
                                v = a;
                            }
                        }
                write_field(out, field, r.field_width(), v);
            }
            ARM64_RELOC_BRANCH26 => {
                let disp = s as i64 - p as i64;
                if !(-(1 << 27)..(1 << 27)).contains(&disp) || disp & 3 != 0 {
                    bail!("{}: BRANCH26 out of range", obj.name);
                }
                let imm = ((disp >> 2) & 0x03ff_ffff) as u32;
                let insn = read32(out, field) & 0xfc00_0000;
                write32(out, field, insn | imm);
            }
            ARM64_RELOC_PAGE21 | ARM64_RELOC_GOT_LOAD_PAGE21 | ARM64_RELOC_TLVP_LOAD_PAGE21 => {
                let page_s = s & !0xfff;
                let page_p = p & !0xfff;
                let disp = page_s as i64 - page_p as i64;
                let imm = (disp >> 12) as u32;
                let immlo = (imm & 3) << 29;
                let immhi = ((imm >> 2) & 0x7ffff) << 5;
                let insn = read32(out, field) & 0x9f00_001f;
                write32(out, field, insn | immlo | immhi);
            }
            ARM64_RELOC_PAGEOFF12
            | ARM64_RELOC_GOT_LOAD_PAGEOFF12
            | ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => {
                let off = (s & 0xfff) as u32;
                let insn = read32(out, field);
                // The imm12 of an unsigned-offset LDR/STR counts ACCESS UNITS,
                // not bytes, so the byte offset has to be shifted down by the
                // access size. An ADD immediate counts bytes and is left alone.
                //
                // For the integer forms the shift is the size field alone. The
                // SIMD&FP forms (V, bit 26) extend it with opc<1> (bit 23):
                // a 128-bit `ldr q` encodes size = 00 with opc<1> = 1, so
                // reading the size field on its own yields a shift of 0 and the
                // byte offset is written unscaled — the hardware then multiplies
                // it by 16. That put a 16-byte-aligned constant load 15/16ths of
                // the way past its target, landing in whatever follows:
                //
                //   ldr q0, [x8, #0x5d00]   for a literal at page + 0x5d0
                //
                // which read a hole between __unwind_info and __DATA as if it
                // were a vector constant, so `(0..5).map(|x| x * x)` collected
                // [0, 0, 0, 0, 16].
                let is_ldst = (insn & 0x3b00_0000) == 0x3900_0000;
                let scaled = if is_ldst {
                    let size = (insn >> 30) & 3;
                    let simd = (insn >> 26) & 1 == 1;
                    let shift = if simd {
                        (((insn >> 23) & 1) << 2) | size
                    } else {
                        size
                    };
                    off >> shift
                } else {
                    off
                };
                let insn = insn & !(0xfff << 10);
                write32(out, field, insn | ((scaled & 0xfff) << 10));
            }
            ARM64_RELOC_POINTER_TO_GOT => {
                // The value of the GOT slot itself: pc-relative 32-bit (used in
                // exception/RTTI tables) or an absolute 64-bit pointer. `target`
                // is already the GOT slot address for imports.
                if r.pcrel() {
                    let v = s as i64 - p as i64;
                    check_i32(v).map_err(|_| {
                        anyhow::anyhow!("{}: POINTER_TO_GOT out of range", obj.name)
                    })?;
                    write32(out, field, v as u32);
                } else {
                    write_field(out, field, 8, s);
                }
            }
            other => bail!("{}: unsupported arm64 reloc type {other}", obj.name),
        }
        let _ = in_addr;
        idx += 1;
    }
    Ok(())
}

pub fn apply_relocs_x86_64(
    out: &mut [u8],
    context: &RelocContext<'_>,
    oi: usize,
    si: usize,
    pl: Placement,
) -> Result<()> {
    let out_secs = context.out_secs;
    let placements = context.placements;
    let objects = context.objects;
    let globals = context.globals;
    let imports = context.imports;
    let obj = &objects[oi];
    let sec = &obj.sections[si];
    let out_base = out_secs[pl.out_sec].offset as u64 + pl.offset;
    let out_addr = out_secs[pl.out_sec].addr + pl.offset;
    // File order, for the pairing reason documented in apply_relocs_arm64.
    let relocs: Vec<RelocationInfo> = sec.relocs.clone();

    let mut idx = 0;
    while idx < relocs.len() {
        let r = relocs[idx];
        let rtype = r.r_type();
        let field = (out_base as i64 + r.r_address as i64) as usize;

        // SUBTRACTOR pair (SUBTRACTOR from, then UNSIGNED to): to - from.
        if rtype == X86_64_RELOC_SUBTRACTOR {
            let r2 = *relocs
                .get(idx + 1)
                .context("X86_64_RELOC_SUBTRACTOR without its paired relocation")?;
            let from = reloc_target(out_secs, placements, objects, globals, obj, r)?;
            let to = reloc_target(out_secs, placements, objects, globals, obj, r2)?;
            let w = r.field_width();
            let addend = read_field(out, field, w) as i64;
            let value = to as i64 - from as i64 + addend;
            write_field(out, field, w, value as u64);
            idx += 2;
            continue;
        }

        // Imports: a call goes through a stub, a GOT load through a GOT slot,
        // a bare pointer is bound by dyld (left for the bind).
        let import_name = if r.is_extern() {
            let sym = &obj.symbols[r.symbolnum() as usize];
            (!sym.is_defined_sect())
                .then(|| obj.sym_name(sym))
                .filter(|n| imports.names.contains(*n))
        } else {
            None
        };
        let mut import_target = match (import_name, rtype) {
            (Some(n), X86_64_RELOC_BRANCH) => Some(imports.stub[n]),
            (Some(n), X86_64_RELOC_GOT_LOAD | X86_64_RELOC_GOT) => Some(imports.got[n]),
            (Some(_), X86_64_RELOC_UNSIGNED) => {
                idx += 1;
                continue; // bound by dyld
            }
            _ => None,
        };
        // A GOT relocation against a symbol DEFINED in this image resolves to
        // its local GOT slot (see Imports::local_got and the arm64 twin of
        // this in apply_relocs_arm64) — the C++ LSDA type table case.
        if import_target.is_none()
            && r.is_extern()
            && matches!(rtype, X86_64_RELOC_GOT | X86_64_RELOC_GOT_LOAD)
        {
            let name = obj.sym_name(&obj.symbols[r.symbolnum() as usize]);
            import_target = imports.local_got.get(name).copied();
        }
        // TLV reference resolves to the descriptor's __thread_ptrs slot.
        if rtype == X86_64_RELOC_TLV {
            let name = obj.sym_name(&obj.symbols[r.symbolnum() as usize]);
            import_target = imports.tlv.get(name).copied();
        }

        match rtype {
            X86_64_RELOC_UNSIGNED => {
                let w = r.field_width();
                let s = reloc_target(out_secs, placements, objects, globals, obj, r)?;
                // Non-extern fields hold the target's in-object address; rebase.
                let implicit = if r.is_extern() {
                    read_field(out, field, w) // extern: addend is in the field
                } else {
                    read_field(out, field, w).wrapping_sub(section_in_addr(objects, oi, r))
                };
                write_field(out, field, w, s.wrapping_add(implicit));
            }
            X86_64_RELOC_BRANCH
            | X86_64_RELOC_SIGNED
            | X86_64_RELOC_SIGNED_1
            | X86_64_RELOC_SIGNED_2
            | X86_64_RELOC_SIGNED_4
            | X86_64_RELOC_GOT
            | X86_64_RELOC_GOT_LOAD
            | X86_64_RELOC_TLV => {
                // PC-relative 32-bit. The addend lives in the field; the program
                // counter is the address just past the field plus any trailing
                // immediate bytes (SIGNED_1/2/4).
                let extra = match rtype {
                    X86_64_RELOC_SIGNED_1 => 1i64,
                    X86_64_RELOC_SIGNED_2 => 2,
                    X86_64_RELOC_SIGNED_4 => 4,
                    _ => 0,
                };
                let addend = read32(out, field) as i32 as i64;
                let next_pc_out = out_addr as i64 + r.r_address as i64 + 4 + extra;
                let value = if let Some(t) = import_target {
                    t as i64 + addend - next_pc_out
                } else if r.is_extern() {
                    let s = reloc_target(out_secs, placements, objects, globals, obj, r)?;
                    s as i64 + addend - next_pc_out
                } else {
                    // Non-extern: the field holds a relative displacement built
                    // from in-object addresses; rebase both ends.
                    let next_pc_in = sec.addr as i64 + r.r_address as i64 + 4 + extra;
                    let target_in = addend + next_pc_in;
                    let sec_base = section_in_addr(objects, oi, r) as i64;
                    let sec_out =
                        reloc_target(out_secs, placements, objects, globals, obj, r)? as i64;
                    let target_out = sec_out + (target_in - sec_base);
                    target_out - next_pc_out
                };
                check_i32(value).map_err(|_| {
                    anyhow::anyhow!("{}: x86-64 pc-relative relocation out of range", obj.name)
                })?;
                write32(out, field, value as u32);
            }
            other => bail!("{}: unsupported x86-64 reloc type {other}", obj.name),
        }
        idx += 1;
    }
    Ok(())
}

/// In-object address of a non-extern reloc's referenced section.
/// Final address of an in-object address, resolved through whichever ATOM now
/// contains it.
///
/// Splitting a section into atoms breaks the assumption that `symbol + addend`
/// stays inside the symbol's own piece: once the pieces can be placed
/// separately, "the symbol's new address + offset" lands in whatever now
/// follows it. Resolving the ADDRESS instead — find the atom holding the
/// target, then offset within it — is what ld64 does.
///
/// HARDENING, NOT A FIX FOR ANYTHING OBSERVED. Atoms from one section are
/// currently laid out adjacently and in order, so an addend that reaches past
/// its own atom still lands on the right bytes by accident. Disabling this
/// breaks no test and no real program. It is kept because the layout property
/// it relies on is incidental rather than guaranteed, and the failure it
/// would cause is a silently wrong address.
pub fn addr_in_object(
    out_secs: &[OutSec],
    placements: &[Vec<Option<Placement>>],
    objects: &[MachoObject],
    oi: usize,
    value: u64,
) -> Option<u64> {
    let obj = objects.get(oi)?;
    for (si, sec) in obj.sections.iter().enumerate() {
        if sec.size > 0 && value >= sec.addr && value < sec.addr + sec.size {
            let pl = placements.get(oi)?.get(si).copied().flatten()?;
            return Some(out_secs[pl.out_sec].addr + pl.offset + (value - sec.addr));
        }
    }
    None
}

pub fn section_in_addr(objects: &[MachoObject], oi: usize, r: RelocationInfo) -> u64 {
    if r.is_extern() {
        return 0;
    }
    let sect = (r.symbolnum() as usize).saturating_sub(1);
    objects[oi].sections.get(sect).map(|s| s.addr).unwrap_or(0)
}

/// Resolve a relocation's referenced symbol/section to a final address.
pub fn reloc_target(
    out_secs: &[OutSec],
    placements: &[Vec<Option<Placement>>],
    objects: &[MachoObject],
    globals: &FxHashMap<&[u8], Def>,
    obj: &MachoObject,
    r: RelocationInfo,
) -> Result<u64> {
    let oi = objects.iter().position(|o| std::ptr::eq(o, obj)).unwrap();
    if r.is_extern() {
        let sym = &obj.symbols[r.symbolnum() as usize];
        if sym.is_defined_sect() {
            // A WEAK definition is C++ vague linkage: every translation unit
            // that needs the entity emits its own copy, and all of them must
            // collapse to one. Resolving to this object's copy because it
            // happens to have one gives each TU a different address for the
            // same entity — and for a typeinfo that breaks `catch`, because
            // RTTI matching compares typeinfo identity. Two TUs sharing a
            // `struct Err` produced two `__ZTI3Err`s and the exception went
            // uncaught. `globals` already holds the coalesced winner.
            //
            // A strong local definition is unique by construction, and a
            // non-external label is not in `globals` at all, so both keep the
            // direct path.
            if sym.is_weak_def() && sym.is_ext()
                && let Some(&def) = globals.get(obj.sym_name(sym)) {
                    return Ok(final_addr(out_secs, placements, objects, def));
                }
            // Locally defined (possibly a private label): address within this
            // object.
            let def = Def::Section {
                obj: oi,
                sect: obj.sym_sect[r.symbolnum() as usize] as usize,
                value: sym.n_value,
            };
            return Ok(final_addr(out_secs, placements, objects, def));
        }
        let name = obj.sym_name(sym);
        match globals.get(name) {
            Some(&def) => Ok(final_addr(out_secs, placements, objects, def)),
            None => bail!(
                "{}: undefined symbol {}",
                obj.name,
                String::from_utf8_lossy(name)
            ),
        }
    } else {
        // Non-extern: symbolnum is a 1-based section index in this object. The
        // final target address is that section's output origin; the in-field
        // value (minus the section's in-object base) supplies the offset.
        let sect = (r.symbolnum() as usize).saturating_sub(1);
        section_out_addr(out_secs, placements, oi, sect)
            .ok_or_else(|| anyhow::anyhow!("{}: reloc to unplaced section", obj.name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn far_direct_address_uses_adrp_add() {
        let pc = 0x1_0000_0400;
        let target = 0x1_0030_0abc;
        assert!(encode_adr(pc, target, 8).is_none());
        let (adrp, add) = encode_adrp_add(pc, target, 8).unwrap();
        assert_eq!(
            adrp_page(adrp, pc).unwrap() + u64::from((add >> 10) & 0xfff),
            target
        );
        assert_eq!(adrp & 31, 8);
        assert_eq!((add >> 5) & 31, 8);
        assert_eq!(add & 31, 8);
    }

    #[test]
    fn mismatched_adrp_add_registers_are_not_relaxed() {
        let adrp_x10 = 0x9000_000a;
        let add_x8_x10 = 0x9100_0000 | (10 << 5) | 8;
        assert!(adrp_add_target(adrp_x10, 0x1_0000_0000, add_x8_x10).is_none());

        let store_w0_x8 = 0xb900_0100;
        let folded = fold_pageoff_into_memory(store_w0_x8, 0x1_0000_0004, false).unwrap();
        assert_eq!((folded >> 10) & 0xfff, 1);
    }
}
