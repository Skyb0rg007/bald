//! Apply a re-placed object's x86-64 relocations, as a full link would.
//! Unsupported forms decline the patch rather than approximate one.

use bald_elf_types::{
    R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_DTPOFF32, R_X86_64_DTPOFF64, R_X86_64_GOTPCREL,
    R_X86_64_GOTPCRELX, R_X86_64_GOTTPOFF, R_X86_64_NONE, R_X86_64_PC32, R_X86_64_PC64, R_X86_64_PLT32,
    R_X86_64_REX_GOTPCRELX, R_X86_64_SIZE32, R_X86_64_SIZE64, R_X86_64_TLSGD, R_X86_64_TLSLD, R_X86_64_TPOFF32,
    R_X86_64_TPOFF64,
};
use bald_x86_got_relax::{GotUse, classify_gotpcrel_for};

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
    /// Its selected definition is hidden/internal or was localized in the image.
    pub gnu_hidden: bool,
    /// A former global that the image holds LOCAL; sensitivity needs call provenance.
    pub gnu_localized: bool,
    /// For a function of the object's own that moved: its body, where a
    /// call from that object goes without the jump left at `address`. Only
    /// RISC-V's far jump needs a register, which a caller in the function's
    /// own object may know the function to leave alone.
    pub body: Option<u64>,
}

/// A relocation (its type, offset and addend) with what its symbol
/// resolves to, or why it does not.
pub type Resolved = Result<((u32, u64, i64), Target), String>;

/// What a relocation takes from another relocation of its section, on the
/// machines that pair them (RISC-V).
#[derive(Default)]
pub struct Paired {
    /// The value each high part computed, by the address of its
    /// instruction: a low part names that instruction, not the target.
    pub highs: rustc_hash::FxHashMap<u64, i64>,
    /// The value each `SET_ULEB128` sets, by the address of its field, for
    /// the `SUB_ULEB128` there.
    pub sets: rustc_hash::FxHashMap<u64, u64>,
}

/// A dynamic relocation the applied value needs at load time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dynamic {
    /// The image base plus this value.
    Relative(i64),
    /// The import with this `.dynsym` index, plus the addend.
    Symbolic(u32, i64),
}

/// How a shared library's code reaches a thread-local (`bald_elf_replace_arch::Machine::thread_use`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ThreadUse {
    /// By an offset from the thread pointer the code holds: no library's.
    LocalExec,
    /// Through a pair of slots the loader fills with the variable's module
    /// and its offset there.
    GeneralDynamic,
    /// Through a slot the loader fills with its offset from the thread
    /// pointer.
    InitialExec,
    /// Through the pair that holds the library's own module, for the
    /// variables the library alone names.
    LocalDynamic,
}

pub struct Context {
    pub pie: bool,
    /// The image is a shared library: its code reaches thread-locals
    /// through the slots its link made, which a patch keeps it reading.
    pub shared: bool,
    /// The link relaxes GOT loads of names it defines (`--relax`).
    pub relax: bool,
    pub lld: bool,
    /// The thread pointer's address by the thread-local template, if the
    /// image has one: past its aligned end on x86-64.
    pub thread_pointer: Option<u64>,
}

/// A thread-local access's offset from the thread pointer.
fn tpoff(context: &Context, value: i64) -> Result<i64, String> {
    let end = context.thread_pointer.ok_or("a thread-local access in an image without TLS")?;
    Ok(value.wrapping_sub(end as i64))
}

fn tpoff32(value: i64) -> Result<u32, String> {
    i32::try_from(value).map(|v| v as u32).map_err(|_| "a thread-local offset is out of range".into())
}

/// Rewrite `bytes[at - before..]` to `with`, if it held `was` there.
fn rewrite(section: &mut [u8], at: usize, before: usize, was: &[u8], with: &[u8]) -> Result<(), String> {
    let start = at.checked_sub(before).ok_or("a TLS access is outside its section")?;
    let field = section.get_mut(start..start + with.len()).ok_or("a TLS access is outside its section")?;
    if !field.starts_with(was) {
        return Err("a thread-local access has an unknown code sequence".into());
    }
    field.copy_from_slice(with);
    Ok(())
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
    is_got_load(kind) && relaxed(kind, section, offset, addend, target, executable, context) == GotUse::Slot
}

fn is_got_load(kind: u32) -> bool {
    matches!(kind, R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX)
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
    let form = classify_gotpcrel_for(kind, section, offset, addend, executable, context.lld);
    if matches!(form, GotUse::RelaxAluToImmediate | GotUse::RelaxAlu32ToImmediate)
        && bald_x86_got_relax::gotpcrel_reach(form, context.pie, target.absolute, (target.address as i64, addend, 0), 0)
            != bald_x86_got_relax::GotReach::Immediate
    {
        GotUse::Slot
    } else {
        form
    }
}

fn write32(section: &mut [u8], at: usize, value: u32) -> Result<(), String> {
    section.get_mut(at..at + 4).ok_or("a relocation is outside its section")?.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn write64(section: &mut [u8], at: usize, value: u64) -> Result<(), String> {
    section.get_mut(at..at + 8).ok_or("a relocation is outside its section")?.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn pc32(value: i64) -> Result<u32, String> {
    i32::try_from(value).map(|v| v as u32).map_err(|_| "a PC-relative relocation is out of range".into())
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
            let fits = if kind == R_X86_64_32 { u32::try_from(value).is_ok() } else { i32::try_from(value).is_ok() };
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
                form @ (GotUse::RelaxMovToLea | GotUse::RelaxMov32ToLea) => {
                    if bald_x86_got_relax::gotpcrel_reach(
                        form,
                        context.pie,
                        target.absolute || !context.lld,
                        (s, addend, place),
                        0,
                    ) == bald_x86_got_relax::GotReach::Immediate
                    {
                        bald_x86_got_relax::rewrite_immediate(section, at, form, kind);
                        write32(section, at, s as u32)?;
                    } else {
                        *section.get_mut(at - 2).ok_or("bad GOT load")? = 0x8d;
                        write32(section, at, pc32(sap)?)?;
                    }
                }
                form @ (GotUse::RelaxAluToImmediate | GotUse::RelaxAlu32ToImmediate) => {
                    bald_x86_got_relax::rewrite_immediate(section, at, form, kind);
                    write32(section, at, s as u32)?;
                }
                GotUse::RelaxCallToDirect => {
                    // `addr32 call`, as GNU ld writes it.
                    section.get_mut(at - 2..at).ok_or("bad GOT call")?.copy_from_slice(&[0x67, 0xe8]);
                    write32(section, at, pc32(sap)?)?;
                }
                GotUse::RelaxJumpToDirect => {
                    *section.get_mut(at - 2).ok_or("bad GOT jump")? = 0xe9;
                    write32(section, at - 1, pc32(sap.wrapping_add(1))?)?;
                    *section.get_mut(at + 3).ok_or("bad GOT jump")? = 0x90;
                }
                GotUse::Slot => {
                    let slot = target.got.ok_or("a GOT load has no slot")? as i64;
                    write32(section, at, pc32(slot.wrapping_add(addend).wrapping_sub(place))?)?;
                }
            }
            Ok(None)
        }
        // An executable's thread-locals are at fixed offsets from the
        // thread pointer: every access becomes local-exec, as a full link
        // relaxes it.
        // A shared library's variable has no fixed offset: an initial-exec
        // access reads the one the loader puts in a GOT slot. A
        // general-dynamic one keeps its `__tls_get_addr` call in a full
        // link, with the import and the library that takes: a full link's.
        // So is a thread-local the image exports, in a GNU link.
        R_X86_64_GOTTPOFF if target.import.is_some() || target.got.is_some() => {
            let slot = target.got.ok_or("a thread-local import has no slot")? as i64;
            write32(section, at, pc32(slot.wrapping_add(addend).wrapping_sub(place))?)?;
            Ok(None)
        }
        // A shared library's own general- and local-dynamic accesses keep
        // their calls too, and read the pair of slots its link made for
        // the variable, or for the library: the caller gives the pair only
        // there, and the block's start for the thread pointer, which the
        // offsets of a local-dynamic access are from.
        R_X86_64_TLSGD | R_X86_64_TLSLD if target.got.is_some() => {
            let pair = target.got.ok_or("a thread-local access has no slots")? as i64;
            write32(section, at, pc32(pair.wrapping_add(addend).wrapping_sub(place))?)?;
            Ok(None)
        }
        R_X86_64_TPOFF32 | R_X86_64_TPOFF64 | R_X86_64_DTPOFF32 | R_X86_64_DTPOFF64 | R_X86_64_GOTTPOFF
        | R_X86_64_TLSGD | R_X86_64_TLSLD
            if target.import.is_some() || target.weak_undefined =>
        {
            Err("a thread-local access to a shared library's variable needs a full link".into())
        }
        // Outside code a full link writes `x@dtpoff` from the TLS block's
        // start, which the patch is not given; in code it rewrites the
        // local-dynamic sequence to read the thread pointer instead.
        R_X86_64_DTPOFF32 | R_X86_64_DTPOFF64 if !executable => {
            Err("a thread-local offset in data needs a full link".into())
        }
        R_X86_64_TPOFF32 | R_X86_64_DTPOFF32 => {
            write32(section, at, tpoff32(tpoff(context, s.wrapping_add(addend))?)?)?;
            Ok(None)
        }
        R_X86_64_TPOFF64 | R_X86_64_DTPOFF64 => {
            write64(section, at, tpoff(context, s.wrapping_add(addend))? as u64)?;
            Ok(None)
        }
        R_X86_64_GOTTPOFF => {
            // mov x@gottpoff(%rip),%reg or add x@gottpoff(%rip),%reg: the
            // offset as an immediate.
            let start = at.checked_sub(3).ok_or("a TLS access is outside its section")?;
            let [rex, opcode, modrm] = *section.get(start..at).ok_or("a TLS access is outside its section")? else {
                return Err("a TLS access is outside its section".into());
            };
            if rex & 0xf0 != 0x40 || modrm & 0xc7 != 0x05 {
                return Err("a thread-local access has an unknown code sequence".into());
            }
            let reg = (modrm >> 3) & 7;
            let rex = 0x40 | (rex & 0x08) | ((rex >> 2) & 1);
            let opcode = match opcode {
                0x8b => 0xc7,
                0x03 => 0x81,
                _ => return Err("a thread-local access has an unknown code sequence".into()),
            };
            section[start..at].copy_from_slice(&[rex, opcode, 0xc0 | reg]);
            let value = tpoff(context, s.wrapping_add(addend).wrapping_add(4))?;
            write32(section, at, tpoff32(value)?)?;
            Ok(None)
        }
        R_X86_64_TLSGD => {
            // Its __tls_get_addr call is not applied: see
            // `Object::applied_relocations_of`.
            let value = tpoff32(tpoff(context, s.wrapping_add(addend).wrapping_add(4))?)?;
            let mut local_exec = vec![0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0x48, 0x8d, 0x80];
            local_exec.extend_from_slice(&value.to_le_bytes());
            // data16 lea x@tlsgd(%rip),%rdi; data16 data16 rex.W call
            let gd = section.get(at + 4..at + 8) == Some(&[0x66, 0x66, 0x48, 0xe8][..]);
            if !gd {
                return Err("a thread-local access has an unknown code sequence".into());
            }
            rewrite(section, at, 4, &[0x66, 0x48, 0x8d, 0x3d], &local_exec)?;
            Ok(None)
        }
        R_X86_64_TLSLD => {
            if section.get(at + 4) != Some(&0xe8) {
                return Err("a thread-local access has an unknown code sequence".into());
            }
            // mov %fs:0,%rax, padded to the lea and call it replaces.
            let local_exec = [0x66, 0x66, 0x66, 0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0];
            rewrite(section, at, 3, &[0x48, 0x8d, 0x3d], &local_exec)?;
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
        let target = Target { address: 0x2000, relaxable: true, ..Target::default() };
        let context = Context { thread_pointer: None, pie: true, shared: false, relax: true, lld: false };
        let applied = apply(&mut code, 0x1000, true, (R_X86_64_GOTPCREL, 2, -4), &target, &context);
        assert_eq!(applied, Ok(None));
        let rel = 0x2000i64 - 4 - 0x1002;
        assert_eq!(code[..2], [0x67, 0xe8]);
        assert_eq!(i32::from_le_bytes(code[2..].try_into().unwrap()), rel as i32);
    }

    #[test]
    fn absolute_pointers_in_a_pie_need_relative_relocations() {
        let mut data = vec![0; 8];
        let target = Target { address: 0x3000, ..Target::default() };
        let context = Context { thread_pointer: None, pie: true, shared: false, relax: true, lld: false };
        let applied = apply(&mut data, 0x5000, false, (R_X86_64_64, 0, 8), &target, &context);
        assert_eq!(applied, Ok(Some(Dynamic::Relative(0x3008))));
    }
}
