//! Apply a re-placed object's x86-64 relocations, as a full link would.
//! Unsupported forms decline the patch rather than approximate one.

use bald_elf_types::{
    R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_NONE,
    R_X86_64_PC32, R_X86_64_PC64, R_X86_64_PLT32, R_X86_64_REX_GOTPCRELX, R_X86_64_SIZE32,
    R_X86_64_SIZE64,
};
use bald_x86_got_relax::{GotUse, classify_gotpcrel};

/// What a relocation's symbol resolves to in the patched image.
#[derive(Clone, Copy, Debug, Default)]
pub struct Target {
    /// The address direct references use: the definition, or for an
    /// import the stub that jumps to it.
    pub address: u64,
    pub size: u64,
    /// SHN_ABS: independent of the image load base.
    pub absolute: bool,
    /// The GOT slot a load of it reads, when it needs one.
    pub got: Option<u64>,
    /// An import's `.dynsym` index.
    pub import: Option<u32>,
    /// An undefined weak reference: zero, and never relaxed.
    pub weak_undefined: bool,
    /// A defined name whose GOT loads may become direct references.
    pub relaxable: bool,
}

/// A dynamic relocation the applied value needs at load time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dynamic {
    /// The image base plus this value.
    Relative(i64),
    /// The import with this `.dynsym` index, plus the addend.
    Symbolic(u32, i64),
}

pub struct Context {
    pub pie: bool,
    /// The link relaxes GOT loads of names it defines (`--relax`).
    pub relax: bool,
}

/// Whether this relocation reads a GOT slot once relaxation is decided.
pub fn needs_got(
    kind: u32,
    section: &[u8],
    offset: u64,
    addend: i64,
    target: &Target,
    executable: bool,
    context: &Context,
) -> bool {
    is_got_load(kind)
        && relaxed(kind, section, offset, addend, target, executable, context) == GotUse::Slot
}

fn is_got_load(kind: u32) -> bool {
    matches!(
        kind,
        R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX
    )
}

fn relaxed(
    kind: u32,
    section: &[u8],
    offset: u64,
    addend: i64,
    target: &Target,
    executable: bool,
    context: &Context,
) -> GotUse {
    if !context.relax
        || !target.relaxable
        || target.import.is_some()
        || target.weak_undefined
        || context.pie && target.absolute
    {
        return GotUse::Slot;
    }
    let form = classify_gotpcrel(kind, section, offset, addend, executable);
    if form == GotUse::RelaxAluToImmediate
        && bald_x86_got_relax::gotpcrel_reach(
            form,
            context.pie,
            target.absolute,
            (target.address as i64, addend, 0),
            0,
        ) != bald_x86_got_relax::GotReach::Immediate
    {
        GotUse::Slot
    } else {
        form
    }
}

fn write32(section: &mut [u8], at: usize, value: u32) -> Result<(), String> {
    section
        .get_mut(at..at + 4)
        .ok_or("a relocation is outside its section")?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn write64(section: &mut [u8], at: usize, value: u64) -> Result<(), String> {
    section
        .get_mut(at..at + 8)
        .ok_or("a relocation is outside its section")?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn pc32(value: i64) -> Result<u32, String> {
    i32::try_from(value)
        .map(|v| v as u32)
        .map_err(|_| "a PC-relative relocation is out of range".into())
}

/// Apply one relocation to `section`, whose first byte loads at `base`.
/// Returns the dynamic relocation its field needs, if any.
pub fn apply(
    section: &mut [u8],
    base: u64,
    executable: bool,
    (kind, offset, addend): (u32, u64, i64),
    target: &Target,
    context: &Context,
) -> Result<Option<Dynamic>, String> {
    let at = usize::try_from(offset).map_err(|_| "bad relocation offset")?;
    let place = base.wrapping_add(offset) as i64;
    let s = target.address as i64;
    let sap = s.wrapping_add(addend).wrapping_sub(place);
    match kind {
        R_X86_64_NONE => Ok(None),
        R_X86_64_64 => {
            if target.weak_undefined {
                write64(section, at, addend as u64)?;
                return Ok(None);
            }
            if let Some(index) = target.import {
                if !context.pie {
                    return Err("an absolute reference to an import needs a copy relocation".into());
                }
                write64(section, at, addend as u64)?;
                return Ok(Some(Dynamic::Symbolic(index, addend)));
            }
            let value = s.wrapping_add(addend);
            write64(section, at, value as u64)?;
            Ok((context.pie && !target.absolute).then_some(Dynamic::Relative(value)))
        }
        R_X86_64_PC32 | R_X86_64_PLT32 => {
            if target.weak_undefined && kind == R_X86_64_PC32 && context.pie {
                return Err("a PC-relative reference to an undefined weak name".into());
            }
            write32(section, at, pc32(sap)?)?;
            Ok(None)
        }
        R_X86_64_PC64 => {
            if target.import.is_some() {
                return Err("a non-call PC-relative import reference needs a full link".into());
            }
            write64(section, at, sap as u64)?;
            Ok(None)
        }
        R_X86_64_32 | R_X86_64_32S => {
            if target.import.is_some() {
                return Err("an absolute import reference needs a canonical PLT address".into());
            }
            if context.pie && !target.absolute {
                return Err("a 32-bit absolute relocation in a position-independent image".into());
            }
            let value = s.wrapping_add(addend);
            let fits = if kind == R_X86_64_32 {
                u32::try_from(value).is_ok()
            } else {
                i32::try_from(value).is_ok()
            };
            if !fits {
                return Err("a 32-bit absolute relocation is out of range".into());
            }
            write32(section, at, value as u32)?;
            Ok(None)
        }
        R_X86_64_SIZE32 => {
            write32(section, at, target.size.wrapping_add(addend as u64) as u32)?;
            Ok(None)
        }
        R_X86_64_SIZE64 => {
            write64(section, at, target.size.wrapping_add(addend as u64))?;
            Ok(None)
        }
        R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX => {
            match relaxed(kind, section, offset, addend, target, executable, context) {
                GotUse::RelaxMovToLea | GotUse::RelaxMov32ToLea => {
                    *section.get_mut(at - 2).ok_or("bad GOT load")? = 0x8d;
                    write32(section, at, pc32(sap)?)?;
                }
                GotUse::RelaxAluToImmediate => {
                    bald_x86_got_relax::rewrite_immediate(
                        section,
                        at,
                        GotUse::RelaxAluToImmediate,
                        false,
                    );
                    write32(section, at, s as u32)?;
                }
                GotUse::RelaxCallToDirect => {
                    // `addr32 call`, as GNU ld writes it.
                    section
                        .get_mut(at - 2..at)
                        .ok_or("bad GOT call")?
                        .copy_from_slice(&[0x67, 0xe8]);
                    write32(section, at, pc32(sap)?)?;
                }
                GotUse::RelaxJumpToDirect => {
                    *section.get_mut(at - 2).ok_or("bad GOT jump")? = 0xe9;
                    write32(section, at - 1, pc32(sap.wrapping_add(1))?)?;
                    *section.get_mut(at + 3).ok_or("bad GOT jump")? = 0x90;
                }
                GotUse::Slot => {
                    let slot = target.got.ok_or("a GOT load has no slot")? as i64;
                    write32(
                        section,
                        at,
                        pc32(slot.wrapping_add(addend).wrapping_sub(place))?,
                    )?;
                }
            }
            Ok(None)
        }
        other => Err(format!("relocation type {other} is not re-placed")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn got_calls_relax_to_direct_calls() {
        // call *f@GOTPCREL(%rip)
        let mut code = vec![0xff, 0x15, 0, 0, 0, 0];
        let target = Target {
            address: 0x2000,
            relaxable: true,
            ..Target::default()
        };
        let context = Context {
            pie: true,
            relax: true,
        };
        let applied = apply(
            &mut code,
            0x1000,
            true,
            (R_X86_64_GOTPCREL, 2, -4),
            &target,
            &context,
        );
        assert_eq!(applied, Ok(None));
        let rel = 0x2000i64 - 4 - 0x1002;
        assert_eq!(code[..2], [0x67, 0xe8]);
        assert_eq!(
            i32::from_le_bytes(code[2..].try_into().unwrap()),
            rel as i32
        );
    }

    #[test]
    fn absolute_pointers_in_a_pie_need_relative_relocations() {
        let mut data = vec![0; 8];
        let target = Target {
            address: 0x3000,
            ..Target::default()
        };
        let context = Context {
            pie: true,
            relax: true,
        };
        let applied = apply(
            &mut data,
            0x5000,
            false,
            (R_X86_64_64, 0, 8),
            &target,
            &context,
        );
        assert_eq!(applied, Ok(Some(Dynamic::Relative(0x3008))));
    }
}
