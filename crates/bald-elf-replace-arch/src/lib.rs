//! What a re-placing patch does differently on each machine it supports:
//! the relocation types it reads and writes, the stubs and branches it
//! adds, and where the thread pointer is.

use bald_elf_replace_reloc::{Context, Dynamic, Target};
use bald_elf_replace_reloc_aarch64::code;
use bald_elf_types::{
    EM_AARCH64, EM_X86_64, R_AARCH64_ABS64, R_AARCH64_COPY, R_AARCH64_GLOB_DAT, R_AARCH64_IRELATIVE,
    R_AARCH64_JUMP_SLOT, R_AARCH64_RELATIVE, R_AARCH64_TLS_TPREL64, R_X86_64_64, R_X86_64_COPY, R_X86_64_GLOB_DAT,
    R_X86_64_GOTTPOFF, R_X86_64_IRELATIVE, R_X86_64_JUMP_SLOT, R_X86_64_PC32, R_X86_64_PLT32, R_X86_64_RELATIVE,
    R_X86_64_TLSGD, R_X86_64_TPOFF64,
};

/// AArch64's thread control block, which the thread pointer names: the
/// executable's thread-local block follows it.
const AARCH64_TCB: u64 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    X86_64,
    Aarch64,
}

/// The dynamic relocation types of a machine.
#[derive(Clone, Copy, Debug)]
pub struct Kinds {
    /// The image base plus the addend.
    pub relative: u32,
    /// A symbol's address plus the addend.
    pub symbolic: u32,
    /// A GOT slot the loader fills with a symbol's address.
    pub glob_dat: u32,
    /// The same, for a procedure linkage entry.
    pub jump_slot: u32,
    /// A thread-local symbol's offset from the thread pointer.
    pub thread_offset: u32,
    /// The value a resolver at the addend returns.
    pub irelative: u32,
    pub copy: u32,
}

impl Machine {
    /// The machine of an ELF header's `e_machine`, if a patch supports it.
    pub fn of(machine: u16) -> Option<Self> {
        match machine {
            EM_X86_64 => Some(Machine::X86_64),
            EM_AARCH64 => Some(Machine::Aarch64),
            _ => None,
        }
    }

    pub fn kinds(self) -> Kinds {
        match self {
            Machine::X86_64 => Kinds {
                relative: R_X86_64_RELATIVE,
                symbolic: R_X86_64_64,
                glob_dat: R_X86_64_GLOB_DAT,
                jump_slot: R_X86_64_JUMP_SLOT,
                thread_offset: R_X86_64_TPOFF64,
                irelative: R_X86_64_IRELATIVE,
                copy: R_X86_64_COPY,
            },
            Machine::Aarch64 => Kinds {
                relative: R_AARCH64_RELATIVE,
                symbolic: R_AARCH64_ABS64,
                glob_dat: R_AARCH64_GLOB_DAT,
                jump_slot: R_AARCH64_JUMP_SLOT,
                thread_offset: R_AARCH64_TLS_TPREL64,
                irelative: R_AARCH64_IRELATIVE,
                copy: R_AARCH64_COPY,
            },
        }
    }

    /// The byte freed code and the gaps between re-placed code are filled
    /// with: no instruction made of it runs.
    pub fn trap(self) -> u8 {
        match self {
            Machine::X86_64 => 0xcc,
            // `udf #0`
            Machine::Aarch64 => 0,
        }
    }

    /// The thread pointer of a thread-local template at `start`, `size`
    /// bytes aligned to `align`: past the template's aligned end on x86-64
    /// (variant II), and its control block before the template on AArch64
    /// (variant I), where GNU ld and LLD (`lld`) round differently.
    pub fn thread_pointer(self, lld: bool, start: u64, size: u64, align: u64) -> u64 {
        let align = align.max(1);
        match self {
            Machine::X86_64 => start + size.next_multiple_of(align),
            Machine::Aarch64 if lld => {
                let base = start.wrapping_sub(AARCH64_TCB);
                base.wrapping_sub(base & (align - 1))
            }
            Machine::Aarch64 => start.wrapping_sub(AARCH64_TCB.next_multiple_of(align)),
        }
    }

    /// The size of a stub for direct calls to an import.
    pub fn stub_size(self) -> u64 {
        match self {
            Machine::X86_64 => 8,
            Machine::Aarch64 => code::STUB_SIZE,
        }
    }

    /// A stub at `at` that jumps through the GOT slot at `slot`.
    pub fn stub(self, at: u64, slot: u64) -> Result<Vec<u8>, String> {
        match self {
            Machine::X86_64 => {
                // jmp *slot(%rip)
                let rel = i32::try_from(slot as i64 - (at as i64 + 6)).map_err(|_| "a stub is out of range")?;
                let mut stub = vec![0xff, 0x25];
                stub.extend_from_slice(&rel.to_le_bytes());
                stub.extend_from_slice(&[0xcc, 0xcc]);
                Ok(stub)
            }
            Machine::Aarch64 => code::stub(at, slot),
        }
    }

    /// The size of the jump a moved function leaves at its old address, in
    /// an image whose indirect branches need landing pads if `guarded`.
    pub fn thunk_size(self, guarded: bool) -> u64 {
        match self {
            Machine::X86_64 if guarded => 9,
            Machine::X86_64 => 5,
            Machine::Aarch64 => code::thunk_size(guarded),
        }
    }

    /// The jump at `at` to a function's body at `to`.
    pub fn thunk(self, guarded: bool, at: u64, to: u64) -> Result<Vec<u8>, String> {
        match self {
            Machine::X86_64 => {
                // endbr64, where indirect branches are tracked; jmp rel32
                let prefix = if guarded { 4 } else { 0 };
                let rel = i32::try_from(to as i64 - (at as i64 + prefix + 5)).map_err(|_| "a thunk is out of range")?;
                let mut thunk = if guarded { vec![0xf3, 0x0f, 0x1e, 0xfa] } else { Vec::new() };
                thunk.push(0xe9);
                thunk.extend_from_slice(&rel.to_le_bytes());
                Ok(thunk)
            }
            Machine::Aarch64 => code::thunk(guarded, at, to),
        }
    }

    /// Fail where a full link would rewrite the relocated code `bytes` at
    /// `address` in a way a patch does not.
    pub fn check_code(self, bytes: &[u8], address: u64) -> Result<(), String> {
        match self {
            Machine::X86_64 => Ok(()),
            Machine::Aarch64 => code::check(bytes, address),
        }
    }

    /// Whether the relocation of type `kind` at `offset` of `section` is a
    /// call or jump, which reaches an import through a stub. Fails for a
    /// reference to an import that is neither that nor a load of its
    /// address.
    pub fn calls(self, kind: u32, executable: bool, section: &[u8], offset: u64) -> Result<bool, String> {
        match self {
            Machine::X86_64 => {
                let opcode = || offset.checked_sub(1).and_then(|at| section.get(at as usize));
                if kind == R_X86_64_PC32 && (!executable || !opcode().is_some_and(|byte| matches!(*byte, 0xe8 | 0xe9)))
                {
                    return Err("a non-call PC-relative import reference needs a full link".into());
                }
                Ok(matches!(kind, R_X86_64_PLT32 | R_X86_64_PC32))
            }
            Machine::Aarch64 => Ok(bald_elf_replace_reloc_aarch64::is_call(kind)),
        }
    }

    /// Whether `kind` reads a thread-local's offset from a GOT slot.
    pub fn initial_exec(self, kind: u32) -> bool {
        match self {
            Machine::X86_64 => kind == R_X86_64_GOTTPOFF,
            Machine::Aarch64 => bald_elf_replace_reloc_aarch64::is_initial_exec(kind),
        }
    }

    /// Whether `kind` is a general-dynamic access to a thread-local.
    pub fn general_dynamic(self, kind: u32) -> bool {
        match self {
            Machine::X86_64 => kind == R_X86_64_TLSGD,
            Machine::Aarch64 => bald_elf_replace_reloc_aarch64::is_general_dynamic(kind),
        }
    }

    /// Whether a GNU link reads a thread-local the image exports through a
    /// slot the loader fills. An AArch64 link binds the image's own
    /// thread-locals itself, exported or not.
    pub fn exported_thread_slots(self) -> bool {
        self == Machine::X86_64
    }

    /// Whether this relocation reads a GOT slot once relaxation is decided.
    #[allow(clippy::too_many_arguments)]
    pub fn needs_got(
        self,
        kind: u32,
        section: &[u8],
        offset: u64,
        addend: i64,
        target: &Target,
        executable: bool,
        context: &Context,
    ) -> bool {
        match self {
            Machine::X86_64 => {
                bald_elf_replace_reloc::needs_got(kind, section, offset, addend, target, executable, context)
            }
            Machine::Aarch64 => bald_elf_replace_reloc_aarch64::is_got_load(kind),
        }
    }

    /// Apply one relocation to `section`, whose first byte loads at `base`.
    /// Returns the dynamic relocation its field needs, if any.
    pub fn apply(
        self,
        section: &mut [u8],
        base: u64,
        executable: bool,
        relocation: (u32, u64, i64),
        target: &Target,
        context: &Context,
    ) -> Result<Option<Dynamic>, String> {
        match self {
            Machine::X86_64 => bald_elf_replace_reloc::apply(section, base, executable, relocation, target, context),
            Machine::Aarch64 => bald_elf_replace_reloc_aarch64::apply(section, base, relocation, target, context),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Machine;

    #[test]
    fn the_thread_pointer_follows_an_x86_64_template_and_precedes_an_aarch64_one() {
        assert_eq!(Machine::X86_64.thread_pointer(false, 0x1000, 0xc4, 64), 0x1100);
        // A 16-byte control block, padded to the template's alignment.
        assert_eq!(Machine::Aarch64.thread_pointer(false, 0x11290, 0xc, 4), 0x11280);
        assert_eq!(Machine::Aarch64.thread_pointer(false, 0x11280, 0x40, 64), 0x11240);
        // LLD aligns the control block's place instead.
        assert_eq!(Machine::Aarch64.thread_pointer(true, 0x11298, 0x40, 64), 0x11280);
    }

    #[test]
    fn x86_64_stubs_and_thunks_are_the_jumps_they_were() {
        assert_eq!(Machine::X86_64.stub(0x1000, 0x3000).unwrap(), [0xff, 0x25, 0xfa, 0x1f, 0, 0, 0xcc, 0xcc]);
        assert_eq!(Machine::X86_64.thunk(false, 0x1000, 0x2000).unwrap(), [0xe9, 0xfb, 0x0f, 0, 0]);
        assert_eq!(
            Machine::X86_64.thunk(true, 0x1000, 0x2000).unwrap(),
            [0xf3, 0x0f, 0x1e, 0xfa, 0xe9, 0xf7, 0x0f, 0, 0]
        );
    }
}
