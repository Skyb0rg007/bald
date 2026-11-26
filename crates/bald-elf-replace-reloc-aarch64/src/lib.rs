//! Apply a re-placed object's AArch64 relocations, as a full link would:
//! the arithmetic is the full link's own (`bald_output_apply_aarch64`).
//! Unsupported forms decline the patch rather than approximate one.

pub mod code;

use bald_aarch64_encoding::NOP;
use bald_elf_replace_reloc::{Context, Dynamic, Target, ThreadUse};
use bald_elf_types::{
    R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_ADD_ABS_LO12_NC, R_AARCH64_ADR_GOT_PAGE,
    R_AARCH64_ADR_PREL_LO21, R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_ADR_PREL_PG_HI21_NC, R_AARCH64_CALL26,
    R_AARCH64_CONDBR19, R_AARCH64_JUMP26, R_AARCH64_LD_PREL_LO19, R_AARCH64_LD64_GOT_LO12_NC,
    R_AARCH64_LDST8_ABS_LO12_NC, R_AARCH64_LDST16_ABS_LO12_NC, R_AARCH64_LDST32_ABS_LO12_NC,
    R_AARCH64_LDST64_ABS_LO12_NC, R_AARCH64_LDST128_ABS_LO12_NC, R_AARCH64_MOVW_SABS_G2, R_AARCH64_MOVW_UABS_G0,
    R_AARCH64_NONE, R_AARCH64_PREL16, R_AARCH64_PREL32, R_AARCH64_PREL64, R_AARCH64_TLSDESC_ADD_LO12,
    R_AARCH64_TLSDESC_ADR_PAGE21, R_AARCH64_TLSDESC_CALL, R_AARCH64_TLSDESC_LD64_LO12, R_AARCH64_TLSGD_ADR_PREL21,
    R_AARCH64_TLSGD_MOVW_G0_NC, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC,
    R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC, R_AARCH64_TLSLE_LDST128_TPREL_LO12, R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC,
    R_AARCH64_TLSLE_MOVW_TPREL_G2, R_AARCH64_TSTBR14,
};
use bald_output_apply_aarch64::{ApplyInput, apply_with_mode};

/// `R_AARCH64_TLSDESC_LD_PREL19`, the first of the descriptor forms, whose
/// last is `R_AARCH64_TLSDESC_CALL`.
const TLSDESC_FIRST: u32 = 560;

/// A `bl` or `b`: a reference to an import goes through a stub.
pub fn is_call(kind: u32) -> bool {
    matches!(kind, R_AARCH64_CALL26 | R_AARCH64_JUMP26)
}

/// An `adrp`/`ldr` load of a symbol's address from its GOT slot. A patch
/// keeps the load: whether a full link relaxes it shows only in its layout.
pub fn is_got_load(kind: u32) -> bool {
    matches!(kind, R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC)
}

/// An initial-exec access: the offset from the thread pointer, read from a
/// GOT slot where the loader decides it.
pub fn is_initial_exec(kind: u32) -> bool {
    matches!(kind, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 | R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC)
}

/// A general-dynamic access, by a descriptor or by `__tls_get_addr`.
pub fn is_general_dynamic(kind: u32) -> bool {
    matches!(kind, R_AARCH64_TLSGD_ADR_PREL21..=R_AARCH64_TLSGD_MOVW_G0_NC | TLSDESC_FIRST..=R_AARCH64_TLSDESC_CALL)
}

/// How a relocation of type `kind` in a shared library reaches a
/// thread-local: by a descriptor, whose two words are the pair a patch
/// reads, or by an offset the loader puts in a slot. An access by
/// `__tls_get_addr` is not followed.
pub fn thread_use(kind: u32) -> Option<ThreadUse> {
    match kind {
        TLSDESC_FIRST..=R_AARCH64_TLSDESC_CALL => Some(ThreadUse::GeneralDynamic),
        kind if is_initial_exec(kind) => Some(ThreadUse::InitialExec),
        kind if is_local_exec(kind) => Some(ThreadUse::LocalExec),
        _ => None,
    }
}

fn is_local_exec(kind: u32) -> bool {
    matches!(
        kind,
        R_AARCH64_TLSLE_MOVW_TPREL_G2
            ..=R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC
                | R_AARCH64_TLSLE_LDST128_TPREL_LO12
                | R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC
    )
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

fn word(section: &mut [u8], at: usize) -> Result<&mut [u8], String> {
    at.checked_add(4)
        .and_then(|end| section.get_mut(at..end))
        .ok_or_else(|| "a relocation is outside its section".into())
}

/// The one register an initial-exec `adrp xN` / `ldr xN, [xN, #lo12]` pair
/// at `at` (the `adrp` when `page`, else the `ldr`) uses, as the full link
/// requires before writing `movz xN` / `movk xN`. Either word may already be
/// the `movz`/`movk` its own relocation wrote.
fn initial_exec_register(section: &[u8], at: usize, page: bool) -> Result<u32, String> {
    const DECLINED: &str = "an initial-exec access not written as one register's adrp/ldr pair needs a full link";
    let start = if page { Some(at) } else { at.checked_sub(4) };
    let pair = start.and_then(|start| section.get(start..start.checked_add(8)?)).ok_or(DECLINED)?;
    let first = u32::from_le_bytes([pair[0], pair[1], pair[2], pair[3]]);
    let second = u32::from_le_bytes([pair[4], pair[5], pair[6], pair[7]]);
    let register = first & 31;
    let first_ok = first & 0x9f00_0000 == 0x9000_0000 || first & 0xffe0_0000 == 0xd2a0_0000;
    let second_ok =
        (second & 0xffc0_0000 == 0xf940_0000 && (second >> 5) & 31 == register) || second & 0xffe0_0000 == 0xf280_0000;
    (first_ok && second_ok && second & 31 == register && register != 31).then_some(register).ok_or(DECLINED.into())
}

/// Apply one relocation to `section`, whose first byte loads at `base`.
/// Returns the dynamic relocation its field needs, if any.
pub fn apply(
    section: &mut [u8],
    base: u64,
    (kind, offset, addend): (u32, u64, i64),
    target: &Target,
    context: &Context,
) -> Result<Option<Dynamic>, String> {
    let at = usize::try_from(offset).map_err(|_| "bad relocation offset")?;
    let place = base.wrapping_add(offset) as i64;
    let s = target.address as i64;
    let thread_pointer = || context.thread_pointer.ok_or("a thread-local access in an image without TLS");
    // A shared library's descriptor sequence is kept, pointed at its pair.
    let kept = context.shared
        && matches!(
            kind,
            R_AARCH64_TLSDESC_ADR_PAGE21
                | R_AARCH64_TLSDESC_LD64_LO12
                | R_AARCH64_TLSDESC_ADD_LO12
                | R_AARCH64_TLSDESC_CALL
        );
    let run = |section: &mut [u8], addend: i64, thread_pointer: u64, got_slot: Option<u64>| {
        let input = ApplyInput {
            offset: at,
            rtype: kind,
            symbol: s,
            addend,
            place,
            thread_pointer: thread_pointer as i64,
            shared: kept,
            got_slot,
            got_addr: 0,
        };
        apply_with_mode::<false>(section, input, context.lld, &|reason| anyhow::anyhow!("{reason}"))
            .map_err(|error| format!("an AArch64 relocation of type {kind} is not applied: {error}"))
    };
    match kind {
        R_AARCH64_NONE => Ok(None),
        R_AARCH64_ABS64 => {
            let field = at.checked_add(8).and_then(|end| section.get_mut(at..end));
            let field = field.ok_or("a relocation is outside its section")?;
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
            let value = s.wrapping_add(addend);
            field.copy_from_slice(&value.to_le_bytes());
            Ok((context.pie && !target.absolute).then_some(Dynamic::Relative(value)))
        }
        R_AARCH64_ABS32 | R_AARCH64_ABS16 | R_AARCH64_MOVW_UABS_G0..=R_AARCH64_MOVW_SABS_G2 => {
            defined(target)?;
            if context.pie && !target.absolute {
                return Err("a narrow absolute relocation in a position-independent image".into());
            }
            run(section, addend, 0, None).map(|()| None)
        }
        R_AARCH64_PREL64
        | R_AARCH64_PREL32
        | R_AARCH64_PREL16
        | R_AARCH64_ADR_PREL_LO21
        | R_AARCH64_LD_PREL_LO19
        | R_AARCH64_CONDBR19
        | R_AARCH64_TSTBR14
        | R_AARCH64_ADR_PREL_PG_HI21
        | R_AARCH64_ADR_PREL_PG_HI21_NC
        | R_AARCH64_ADD_ABS_LO12_NC
        | R_AARCH64_LDST8_ABS_LO12_NC
        | R_AARCH64_LDST16_ABS_LO12_NC
        | R_AARCH64_LDST32_ABS_LO12_NC
        | R_AARCH64_LDST64_ABS_LO12_NC
        | R_AARCH64_LDST128_ABS_LO12_NC => {
            defined(target)?;
            if context.pie && target.absolute {
                return Err("a PC-relative reference to an absolute symbol in a position-independent image".into());
            }
            run(section, addend, 0, None).map(|()| None)
        }
        R_AARCH64_CALL26 | R_AARCH64_JUMP26 => {
            // A branch to a weak name nothing defines goes nowhere, as the
            // full link writes it.
            if target.weak_undefined {
                word(section, at)?.copy_from_slice(&NOP.to_le_bytes());
                return Ok(None);
            }
            // Out of reach, a full link routes the branch through a veneer.
            run(section, addend, 0, None).map(|()| None)
        }
        R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC => {
            if addend != 0 {
                return Err("a GOT load with an addend needs a full link".into());
            }
            let slot = target.got.ok_or("a GOT load has no slot")?;
            run(section, 0, 0, Some(slot)).map(|()| None)
        }
        // A shared library's variable has no fixed offset: an initial-exec
        // access reads the one the loader puts in a GOT slot.
        R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 | R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC if target.got.is_some() => {
            if addend != 0 {
                return Err("a thread-local GOT load with an addend needs a full link".into());
            }
            run(section, 0, 0, target.got).map(|()| None)
        }
        // And a descriptor names the pair the loader fills for the variable.
        _ if kept => {
            if addend != 0 {
                return Err("a thread-local descriptor with an addend needs a full link".into());
            }
            let pair = target.got.ok_or("a thread-local descriptor has no pair")?;
            run(section, 0, 0, Some(pair)).map(|()| None)
        }
        kind if context.shared && thread_use(kind).is_some() && target.got.is_none() => {
            Err("a shared library's thread-local access has no slot".into())
        }
        kind if (is_initial_exec(kind) || is_local_exec(kind) || is_general_dynamic(kind))
            && (target.import.is_some() || target.weak_undefined || target.got.is_some()) =>
        {
            Err("a thread-local access to a shared library's variable needs a full link".into())
        }
        // An executable's own thread-locals are at fixed offsets from the
        // thread pointer: an initial-exec load becomes the offset itself,
        // in the register each instruction names, as a full link writes it.
        R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 | R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC => {
            let offset = s.wrapping_sub(thread_pointer()? as i64).wrapping_add(addend);
            let offset = u32::try_from(offset).map_err(|_| "a thread-local offset is out of range")?;
            let register = initial_exec_register(section, at, kind == R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21)?;
            let field = word(section, at)?;
            let instruction = if kind == R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 {
                // movz xN, #(offset >> 16), lsl #16
                0xd2a0_0000 | ((offset >> 16) << 5)
            } else {
                // movk xN, #(offset & 0xffff)
                0xf280_0000 | ((offset & 0xffff) << 5)
            };
            field.copy_from_slice(&(instruction | register).to_le_bytes());
            Ok(None)
        }
        kind if is_local_exec(kind) => run(section, addend, thread_pointer()?, None).map(|()| None),
        // A descriptor sequence becomes local-exec too: without a slot the
        // full link's arithmetic writes `movz`, `movk` and two `nop`s.
        R_AARCH64_TLSDESC_ADR_PAGE21
        | R_AARCH64_TLSDESC_LD64_LO12
        | R_AARCH64_TLSDESC_ADD_LO12
        | R_AARCH64_TLSDESC_CALL => run(section, addend, thread_pointer()?, None).map(|()| None),
        other => Err(format!("relocation type {other} is not re-placed")),
    }
}

#[cfg(test)]
mod tests;
