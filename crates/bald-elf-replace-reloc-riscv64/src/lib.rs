//! Apply a re-placed object's RISC-V relocations, as a full link would
//! (`bald_output_apply_riscv64`) that relaxes nothing: a patch deletes no
//! instruction, and the code as the compiler wrote it is correct where it
//! is. Unsupported forms decline the patch rather than approximate one.

pub mod code;

use bald_binary_read::leb128::read_uleb128;
use bald_binary_write::write_uleb128_fixed;
use bald_elf_replace_reloc::{Context, Dynamic, Paired, Resolved, Target, ThreadUse};
use bald_elf_types::{
    R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD8, R_RISCV_ADD16, R_RISCV_ADD32, R_RISCV_ADD64, R_RISCV_ALIGN,
    R_RISCV_BRANCH, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_GOT_HI20, R_RISCV_GOT32_PCREL, R_RISCV_HI20, R_RISCV_JAL,
    R_RISCV_LO12_I, R_RISCV_LO12_S, R_RISCV_NONE, R_RISCV_PCREL_HI20, R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S,
    R_RISCV_RELAX, R_RISCV_RVC_BRANCH, R_RISCV_RVC_JUMP, R_RISCV_SET_ULEB128, R_RISCV_SET6, R_RISCV_SET8,
    R_RISCV_SET16, R_RISCV_SET32, R_RISCV_SUB_ULEB128, R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB16, R_RISCV_SUB32,
    R_RISCV_SUB64, R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20, R_RISCV_TLSDESC_CALL, R_RISCV_TLSDESC_HI20,
    R_RISCV_TPREL_ADD, R_RISCV_TPREL_HI20, R_RISCV_TPREL_LO12_I, R_RISCV_TPREL_LO12_S,
};
use bald_riscv_encoding::{
    fits_branch, padding_alignment, patch_hi20, patch_lo12_i, patch_lo12_s, set_branch, set_jal, set_rvc_branch,
    set_rvc_jump,
};

/// A relocation as a patch applies it: its type, offset and addend.
pub type Relocation = (u32, u64, i64);

/// A `call` or `tail`: a reference to an import goes through a procedure
/// linkage entry, the image's or a stub of the patch's.
pub fn is_call(kind: u32) -> bool {
    matches!(kind, R_RISCV_CALL | R_RISCV_CALL_PLT)
}

/// A load of a symbol's address from its GOT slot. A patch keeps the load.
pub fn is_got_load(kind: u32) -> bool {
    kind == R_RISCV_GOT_HI20
}

/// An initial-exec access: the offset from the thread pointer, read from a
/// GOT slot. No link relaxes it, so the image's own variables have slots
/// too, which hold their offsets.
pub fn is_initial_exec(kind: u32) -> bool {
    kind == R_RISCV_TLS_GOT_HI20
}

/// A reference through a GOT slot of any kind. GNU ld exports every
/// definition that live code of a dynamic image reaches so.
pub fn takes_slot(kind: u32) -> bool {
    matches!(kind, R_RISCV_GOT_HI20 | R_RISCV_GOT32_PCREL | R_RISCV_TLS_GOT_HI20 | R_RISCV_TLS_GD_HI20)
}

/// A general-dynamic access, by `__tls_get_addr` or by a descriptor.
pub fn is_general_dynamic(kind: u32) -> bool {
    matches!(kind, R_RISCV_TLS_GD_HI20 | R_RISCV_TLSDESC_HI20..=R_RISCV_TLSDESC_CALL)
}

/// How a relocation of type `kind` in a shared library reaches a
/// thread-local: through the pair `__tls_get_addr` is given, or by an
/// offset the loader puts in a slot. An access by a descriptor is not
/// followed.
pub fn thread_use(kind: u32) -> Option<ThreadUse> {
    match kind {
        R_RISCV_TLS_GD_HI20 => Some(ThreadUse::GeneralDynamic),
        R_RISCV_TLS_GOT_HI20 => Some(ThreadUse::InitialExec),
        R_RISCV_TPREL_HI20 | R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S | R_RISCV_TPREL_ADD => {
            Some(ThreadUse::LocalExec)
        }
        _ => None,
    }
}

/// A label set, added or subtracted in a field: with another relocation
/// of the field, the distance between two labels.
pub fn is_difference(kind: u32) -> bool {
    matches!(
        kind,
        R_RISCV_ADD8..=R_RISCV_SUB64 | R_RISCV_SUB6..=R_RISCV_SET32 | R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128
    )
}

/// Whether a relocation of type `kind` in a section that is not writable
/// if `fixed` reads a variable's address directly: with one, a link
/// copies a shared library's variable into the image.
pub fn reads_directly(kind: u32, fixed: bool) -> bool {
    matches!(kind, R_RISCV_HI20 | R_RISCV_PCREL_HI20) || fixed && matches!(kind, R_RISCV_64 | R_RISCV_32)
}

/// Fail unless the reference is to a definition in the image: code that
/// reaches an import or an unbound weak name directly is a full link's to
/// bind (a copy of the variable, a canonical procedure linkage entry, the
/// place itself).
fn defined(target: &Target) -> Result<(), String> {
    if target.import.is_some() {
        return Err("a direct reference to an import needs a full link".into());
    }
    if target.weak_undefined {
        return Err("a direct reference to an undefined weak name needs a full link".into());
    }
    Ok(())
}

fn field(section: &mut [u8], at: usize, width: usize) -> Result<&mut [u8], String> {
    at.checked_add(width)
        .and_then(|end| section.get_mut(at..end))
        .ok_or_else(|| "a relocation is outside its section".into())
}

fn read32(section: &mut [u8], at: usize) -> Result<u32, String> {
    let field = field(section, at, 4)?;
    Ok(u32::from_le_bytes([field[0], field[1], field[2], field[3]]))
}

fn write32(section: &mut [u8], at: usize, word: u32) -> Result<(), String> {
    field(section, at, 4)?.copy_from_slice(&word.to_le_bytes());
    Ok(())
}

fn read16(section: &mut [u8], at: usize) -> Result<u32, String> {
    let field = field(section, at, 2)?;
    Ok(u32::from(u16::from_le_bytes([field[0], field[1]])))
}

fn write16(section: &mut [u8], at: usize, word: u32) -> Result<(), String> {
    field(section, at, 2)?.copy_from_slice(&(word as u16).to_le_bytes());
    Ok(())
}

/// A value an `auipc` or `lui` and the low part after it can hold.
fn split(value: i64) -> Result<i64, String> {
    match value.checked_add(0x800).map(i32::try_from) {
        Some(Ok(_)) => Ok(value),
        _ => Err("a high and low part cannot hold their value".into()),
    }
}

/// The value the high part `kind` at `place` computes, which the low parts
/// that name its instruction read too; `None` for any other relocation.
fn high(kind: u32, place: u64, addend: i64, target: &Target, context: &Context) -> Result<Option<i64>, String> {
    let value = match kind {
        R_RISCV_PCREL_HI20 => {
            defined(target)?;
            if context.pie && target.absolute {
                return Err("a PC-relative reference to an absolute symbol in a position-independent image".into());
            }
            (target.address as i64).wrapping_add(addend)
        }
        R_RISCV_GOT_HI20 | R_RISCV_TLS_GOT_HI20 => {
            if addend != 0 {
                return Err("a GOT load with an addend needs a full link".into());
            }
            target.got.ok_or("a GOT load has no slot")? as i64
        }
        // A shared library hands `__tls_get_addr` the pair the loader fills.
        R_RISCV_TLS_GD_HI20 if context.shared => {
            if addend != 0 {
                return Err("a thread-local pair with an addend needs a full link".into());
            }
            target.got.ok_or("a thread-local access has no pair")? as i64
        }
        _ => return Ok(None),
    };
    split(value.wrapping_sub(place as i64)).map(Some)
}

/// What the relocations of a section whose first byte loads at `base`
/// take from one another: each high part's value for the low parts that
/// name it, and each `SET_ULEB128`'s for the `SUB_ULEB128` of its field.
pub fn paired(base: u64, relocations: &mut dyn Iterator<Item = Resolved>, context: &Context) -> Result<Paired, String> {
    let mut paired = Paired::default();
    for relocation in relocations {
        let ((kind, offset, addend), target) = relocation?;
        let place = base.wrapping_add(offset);
        if let Some(value) = high(kind, place, addend, &target, context)? {
            paired.highs.insert(place, value);
        } else if kind == R_RISCV_SET_ULEB128 {
            defined(&target)?;
            paired.sets.insert(place, target.address.wrapping_add(addend as u64));
        }
    }
    Ok(paired)
}

/// Apply one relocation to `section`, whose first byte loads at `base`.
/// Returns the dynamic relocation its field needs, if any.
pub fn apply(
    section: &mut [u8],
    base: u64,
    (kind, offset, addend): Relocation,
    target: &Target,
    context: &Context,
    paired: &Paired,
) -> Result<Option<Dynamic>, String> {
    let at = usize::try_from(offset).map_err(|_| "bad relocation offset")?;
    let place = base.wrapping_add(offset);
    let p = place as i64;
    let value = (target.address as i64).wrapping_add(addend);
    // Where a call or jump from the function's own object lands.
    let entry = target.body.unwrap_or(target.address) as i64;
    match kind {
        // `RELAX` and `TPREL_ADD` mark what a link may relax.
        R_RISCV_NONE | R_RISCV_RELAX | R_RISCV_TPREL_ADD => {}
        // Padding the patch did not trim (`bald_elf_replace_object::trim`)
        // stands only where what follows it is aligned as it is.
        R_RISCV_ALIGN => {
            let align =
                padding_alignment(addend, offset, section.len() as u64).ok_or("alignment padding is malformed")?;
            if place.wrapping_add(addend as u64) & (align - 1) != 0 {
                return Err("alignment padding a patch did not trim would misalign what follows it".into());
            }
        }
        R_RISCV_64 => {
            let field = field(section, at, 8)?;
            if target.weak_undefined {
                field.copy_from_slice(&addend.to_le_bytes());
                return Ok(None);
            }
            if let Some(index) = target.import {
                if !context.pie {
                    return Err("an absolute reference to an import needs a copy relocation".into());
                }
                field.copy_from_slice(&addend.to_le_bytes());
                return Ok(Some(Dynamic::Symbolic(index, addend)));
            }
            field.copy_from_slice(&value.to_le_bytes());
            return Ok((context.pie && !target.absolute).then_some(Dynamic::Relative(value)));
        }
        R_RISCV_32 => {
            defined(target)?;
            if context.pie && !target.absolute {
                return Err("a narrow absolute relocation in a position-independent image".into());
            }
            write32(section, at, value as u32)?;
        }
        R_RISCV_32_PCREL => {
            defined(target)?;
            if context.pie && target.absolute {
                return Err("a PC-relative reference to an absolute symbol in a position-independent image".into());
            }
            let distance = i32::try_from(value.wrapping_sub(p)).map_err(|_| "a PC-relative word is out of range")?;
            write32(section, at, distance as u32)?;
        }
        R_RISCV_BRANCH | R_RISCV_RVC_BRANCH | R_RISCV_JAL | R_RISCV_RVC_JUMP => {
            // To an import or a weak name nothing defines, a link's
            // choices differ: a procedure linkage entry, or none.
            defined(target)?;
            let distance = entry.wrapping_add(addend).wrapping_sub(p);
            let (bits, narrow) = match kind {
                R_RISCV_BRANCH => (12, false),
                R_RISCV_JAL => (20, false),
                R_RISCV_RVC_BRANCH => (8, true),
                _ => (11, true),
            };
            if !fits_branch(distance, bits) {
                return Err("a branch is out of range".into());
            }
            if narrow {
                let instruction = read16(section, at)?;
                let set = if kind == R_RISCV_RVC_BRANCH { set_rvc_branch } else { set_rvc_jump };
                write16(section, at, set(instruction, distance))?;
            } else {
                let instruction = read32(section, at)?;
                let set = if kind == R_RISCV_BRANCH { set_branch } else { set_jal };
                write32(section, at, set(instruction, distance))?;
            }
        }
        // An `auipc` and a `jalr` under one relocation. An import's
        // address is its procedure linkage entry's, or a stub's.
        R_RISCV_CALL | R_RISCV_CALL_PLT => {
            let weak = target.weak_undefined;
            let distance = if weak && context.lld { addend } else { entry.wrapping_add(addend).wrapping_sub(p) };
            let (first, second) = (read32(section, at)?, read32(section, at.wrapping_add(4))?);
            if weak && !context.pie && distance.wrapping_add(p) == 0 && split(distance).is_err() {
                // Out of the `auipc`'s reach, a call to a weak name
                // nothing defines is GNU ld's `jalr rd, 0(zero)`.
                write32(section, at, patch_hi20(first, 0))?;
                write32(section, at + 4, patch_lo12_i(second, 0) & !(0x1f << 15))?;
            } else {
                let distance = split(distance)?;
                write32(section, at, patch_hi20(first, distance))?;
                write32(section, at + 4, patch_lo12_i(second, distance))?;
            }
        }
        R_RISCV_PCREL_HI20 | R_RISCV_GOT_HI20 | R_RISCV_TLS_GOT_HI20 | R_RISCV_TLS_GD_HI20 => {
            let value =
                high(kind, place, addend, target, context)?.ok_or("a general-dynamic access needs a full link")?;
            let instruction = read32(section, at)?;
            write32(section, at, patch_hi20(instruction, value))?;
        }
        // A low part names its high part's instruction, whose value it
        // takes: of itself it does not say what the pair addresses.
        R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S => {
            let label = target.address.wrapping_add(if context.lld { addend as u64 } else { 0 });
            let high = paired.highs.get(&label).ok_or("a PC-relative low part names no high part of its section")?;
            low(section, at, kind == R_RISCV_PCREL_LO12_I, high.wrapping_add(addend))?;
        }
        R_RISCV_HI20 | R_RISCV_LO12_I | R_RISCV_LO12_S => {
            if target.import.is_some() {
                return Err("a direct reference to an import needs a full link".into());
            }
            if context.pie && !target.absolute {
                return Err("an absolute address in a position-independent image".into());
            }
            absolute(section, at, kind == R_RISCV_HI20, kind == R_RISCV_LO12_I, split(value)?)?;
        }
        // Local-exec: the offset from the thread pointer, which is the
        // image's own to know.
        R_RISCV_TPREL_HI20 | R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S => {
            if target.import.is_some() || target.weak_undefined {
                return Err("a thread-local access to a shared library's variable needs a full link".into());
            }
            let pointer = context.thread_pointer.ok_or("a thread-local access in an image without TLS")?;
            let offset = split(value.wrapping_sub(pointer as i64))?;
            absolute(section, at, kind == R_RISCV_TPREL_HI20, kind == R_RISCV_TPREL_LO12_I, offset)?;
        }
        R_RISCV_ADD8 | R_RISCV_SUB8 | R_RISCV_SET8 | R_RISCV_SET6 | R_RISCV_SUB6 => {
            defined(target)?;
            let field = field(section, at, 1)?;
            let (now, value) = (field[0], value as u8);
            field[0] = match kind {
                R_RISCV_ADD8 => now.wrapping_add(value),
                R_RISCV_SUB8 => now.wrapping_sub(value),
                R_RISCV_SET8 => value,
                R_RISCV_SET6 => (now & 0xc0) | (value & 0x3f),
                _ => (now & 0xc0) | (now.wrapping_sub(value) & 0x3f),
            };
        }
        R_RISCV_ADD16 | R_RISCV_SUB16 | R_RISCV_SET16 => {
            defined(target)?;
            let field = field(section, at, 2)?;
            let (now, value) = (u16::from_le_bytes([field[0], field[1]]), value as u16);
            let out = match kind {
                R_RISCV_ADD16 => now.wrapping_add(value),
                R_RISCV_SUB16 => now.wrapping_sub(value),
                _ => value,
            };
            field.copy_from_slice(&out.to_le_bytes());
        }
        R_RISCV_ADD32 | R_RISCV_SUB32 | R_RISCV_SET32 => {
            defined(target)?;
            // SET/SUB pairs form label differences modulo the word width.
            let (now, value) = (read32(section, at)?, value as u32);
            let out = match kind {
                R_RISCV_ADD32 => now.wrapping_add(value),
                R_RISCV_SUB32 => now.wrapping_sub(value),
                _ => value,
            };
            write32(section, at, out)?;
        }
        R_RISCV_ADD64 | R_RISCV_SUB64 => {
            defined(target)?;
            let field = field(section, at, 8)?;
            let mut now = [0; 8];
            now.copy_from_slice(field);
            let (now, value) = (u64::from_le_bytes(now), value as u64);
            let out = if kind == R_RISCV_ADD64 { now.wrapping_add(value) } else { now.wrapping_sub(value) };
            field.copy_from_slice(&out.to_le_bytes());
        }
        // A difference of two labels in the bytes the assembler left for
        // it: the first relocation sets one, the second subtracts the other.
        R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128 => {
            defined(target)?;
            let mut end = at;
            let now = read_uleb128(section, &mut end).map_err(|_| "a ULEB128 field is malformed")?;
            let field = &mut section[at..end];
            if kind == R_RISCV_SET_ULEB128 {
                // An address seldom fits: the difference will.
                let _ = write_uleb128_fixed(field, value as u64);
            } else {
                let from = paired.sets.get(&place).copied().unwrap_or(now);
                if !write_uleb128_fixed(field, from.wrapping_sub(value as u64)) {
                    return Err("a ULEB128 difference does not fit its field".into());
                }
            }
        }
        kind if is_general_dynamic(kind) => {
            return Err("a general-dynamic thread-local access needs a full link".into());
        }
        other => return Err(format!("relocation type {other} is not re-placed")),
    }
    Ok(None)
}

/// Write the low twelve bits of `value` to a load or `addi`, or a store.
fn low(section: &mut [u8], at: usize, immediate: bool, value: i64) -> Result<(), String> {
    let instruction = read32(section, at)?;
    let patch = if immediate { patch_lo12_i } else { patch_lo12_s };
    write32(section, at, patch(instruction, value))
}

/// Write a part of `value` to a `lui`, or to the instruction that adds
/// its low twelve bits.
fn absolute(section: &mut [u8], at: usize, high: bool, immediate: bool, value: i64) -> Result<(), String> {
    if !high {
        return low(section, at, immediate, value);
    }
    let instruction = read32(section, at)?;
    write32(section, at, patch_hi20(instruction, value))
}

#[cfg(test)]
mod tests;
