//! What a re-placing patch does differently on each machine it supports:
//! the relocation types it reads and writes, the stubs and branches it
//! adds, and where the thread pointer is.

use bald_elf_replace_reloc::{Context, Dynamic, Paired, Resolved, Target};
use bald_elf_replace_reloc_aarch64::code;
use bald_elf_replace_reloc_riscv64::code as riscv;
use bald_elf_types::{
    EM_AARCH64, EM_RISCV, EM_X86_64, R_AARCH64_ABS64, R_AARCH64_ADR_GOT_PAGE, R_AARCH64_CALL26, R_AARCH64_COPY,
    R_AARCH64_GLOB_DAT, R_AARCH64_IRELATIVE, R_AARCH64_JUMP_SLOT, R_AARCH64_JUMP26, R_AARCH64_LD64_GOT_LO12_NC,
    R_AARCH64_RELATIVE, R_AARCH64_TLS_TPREL64, R_RISCV_64, R_RISCV_COPY, R_RISCV_IRELATIVE, R_RISCV_JUMP_SLOT,
    R_RISCV_RELATIVE, R_RISCV_TLS_TPREL64, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_COPY, R_X86_64_GLOB_DAT,
    R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_GOTTPOFF, R_X86_64_IRELATIVE, R_X86_64_JUMP_SLOT, R_X86_64_PC32,
    R_X86_64_PC64, R_X86_64_PLT32, R_X86_64_RELATIVE, R_X86_64_REX_GOTPCRELX, R_X86_64_TLSGD, R_X86_64_TLSLD,
    R_X86_64_TPOFF32, R_X86_64_TPOFF64,
};

/// How a shared library's code reaches a thread-local (`Machine::thread_use`).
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

/// AArch64's thread control block, which the thread pointer names: the
/// executable's thread-local block follows it.
const AARCH64_TCB: u64 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    X86_64,
    Aarch64,
    Riscv64,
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
            EM_RISCV => Some(Machine::Riscv64),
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
            // RISC-V has no type of its own for a GOT slot: the loader
            // fills one as it fills any pointer to a symbol.
            Machine::Riscv64 => Kinds {
                relative: R_RISCV_RELATIVE,
                symbolic: R_RISCV_64,
                glob_dat: R_RISCV_64,
                jump_slot: R_RISCV_JUMP_SLOT,
                thread_offset: R_RISCV_TLS_TPREL64,
                irelative: R_RISCV_IRELATIVE,
                copy: R_RISCV_COPY,
            },
        }
    }

    /// The byte freed code and the gaps between re-placed code are filled
    /// with: no instruction made of it runs.
    pub fn trap(self) -> u8 {
        match self {
            Machine::X86_64 => 0xcc,
            // `udf #0`; on RISC-V, the instruction defined to be illegal
            Machine::Aarch64 | Machine::Riscv64 => 0,
        }
    }

    /// The thread pointer of a thread-local template at `start`, `size`
    /// bytes aligned to `align`: past the template's aligned end on x86-64
    /// (variant II), and its control block before the template on AArch64
    /// (variant I), where GNU ld and LLD (`lld`) round differently. On
    /// RISC-V it is the template's start: no control block is between.
    pub fn thread_pointer(self, lld: bool, start: u64, size: u64, align: u64) -> u64 {
        let align = align.max(1);
        match self {
            Machine::X86_64 => start + size.next_multiple_of(align),
            Machine::Aarch64 if lld => {
                let base = start.wrapping_sub(AARCH64_TCB);
                base.wrapping_sub(base & (align - 1))
            }
            Machine::Aarch64 => start.wrapping_sub(AARCH64_TCB.next_multiple_of(align)),
            Machine::Riscv64 if lld => start & !(align - 1),
            Machine::Riscv64 => start,
        }
    }

    /// The size of a stub for direct calls to an import.
    pub fn stub_size(self) -> u64 {
        match self {
            Machine::X86_64 => 8,
            Machine::Aarch64 => code::STUB_SIZE,
            Machine::Riscv64 => riscv::STUB_SIZE,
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
            Machine::Riscv64 => riscv::stub(at, slot),
        }
    }

    /// The size of the jump a moved function leaves at its old address, in
    /// an image whose indirect branches need landing pads if `guarded`.
    pub fn thunk_size(self, guarded: bool) -> u64 {
        match self {
            Machine::X86_64 if guarded => 9,
            Machine::X86_64 => 5,
            Machine::Aarch64 => code::thunk_size(guarded),
            Machine::Riscv64 => riscv::THUNK_SIZE,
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
            Machine::Riscv64 => riscv::thunk(at, to),
        }
    }

    /// Fail where a full link would rewrite the relocated code `bytes` at
    /// `address` in a way a patch does not.
    pub fn check_code(self, bytes: &[u8], address: u64) -> Result<(), String> {
        match self {
            Machine::X86_64 | Machine::Riscv64 => Ok(()),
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
            Machine::Riscv64 => Ok(bald_elf_replace_reloc_riscv64::is_call(kind)),
        }
    }

    /// Whether `kind` reads a thread-local's offset from a GOT slot.
    pub fn initial_exec(self, kind: u32) -> bool {
        match self {
            Machine::X86_64 => kind == R_X86_64_GOTTPOFF,
            Machine::Aarch64 => bald_elf_replace_reloc_aarch64::is_initial_exec(kind),
            Machine::Riscv64 => bald_elf_replace_reloc_riscv64::is_initial_exec(kind),
        }
    }

    /// Whether an initial-exec access to a thread-local the image defines
    /// still reads a slot, which holds the offset: x86-64 and AArch64
    /// links write the offset into the code instead.
    pub fn initial_exec_slots(self) -> bool {
        self == Machine::Riscv64
    }

    /// Relocation families that make GNU PIE hidden targets local in `.symtab`.
    pub fn gnu_localizing_call(self, kind: u32) -> bool {
        match self {
            Machine::X86_64 => matches!(kind, R_X86_64_PLT32 | bald_elf_types::R_X86_64_PLTOFF64),
            Machine::Aarch64 => {
                bald_elf_replace_reloc_aarch64::is_call(kind) || kind == bald_elf_types::R_AARCH64_PLT32
            }
            Machine::Riscv64 => bald_elf_replace_reloc_riscv64::is_call(kind) || kind == bald_elf_types::R_RISCV_PLT32,
        }
    }

    /// Whether a relocation may name no symbol and read no address: RISC-V
    /// marks alignment padding with one.
    pub fn marks_padding(self) -> bool {
        self == Machine::Riscv64
    }

    /// Whether a moved function's own object calls its body, not the jump
    /// at its old address: where that jump may change a register.
    pub fn calls_bodies(self) -> bool {
        self == Machine::Riscv64
    }

    /// Whether a GNU link of an executable that is not position-independent
    /// gives every function it imports a procedure linkage entry that is
    /// the function's address for the whole program, a called one's too:
    /// the import's dynamic symbol says where.
    pub fn publishes_entries(self, lld: bool, pie: bool) -> bool {
        self == Machine::Riscv64 && !lld && !pie
    }

    /// Whether a slot the loader binds on a function's first call serves
    /// that function's own procedure linkage entry alone, which the
    /// loader tells by where the entry is.
    pub fn lazy_slots_are_private(self) -> bool {
        self == Machine::Riscv64
    }

    /// The GOT slot the image's procedure linkage entry `entry` at `at`
    /// jumps through, where a call may use the entry as it is.
    pub fn entry_slot(self, entry: &[u8; 16], at: u64) -> Option<u64> {
        match self {
            Machine::X86_64 => {
                // In a lazy table for tracked indirect branches, jumping
                // through the slot alone loses the entry's index.
                let jump = if entry.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa, 0x41, 0xbb]) {
                    10
                } else if entry.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25]) {
                    4
                } else if entry.starts_with(&[0xff, 0x25]) {
                    0
                } else {
                    return None;
                };
                if entry.get(jump..jump + 2) != Some(&[0xff, 0x25]) {
                    return None;
                }
                let displacement = i32::from_le_bytes(entry[jump + 2..jump + 6].try_into().ok()?) as i64;
                Some(at.wrapping_add((jump + 6) as u64).wrapping_add(displacement as u64))
            }
            // An entry leaves its slot's address in x16, as a patch's own
            // stub does: a call needs none of the image's.
            Machine::Aarch64 => None,
            Machine::Riscv64 => riscv::entry_slot(entry, at),
        }
    }

    /// Whether a relocation of type `kind`, in a section that is not
    /// writable if `fixed`, reads a variable's address without the GOT:
    /// a link copies a shared library's variable into the image for one.
    pub fn reads_directly(self, kind: u32, fixed: bool) -> bool {
        match self {
            // The types of one machine are numbers the other does not use.
            Machine::X86_64 | Machine::Aarch64 => {
                matches!(kind, R_X86_64_PC32 | R_X86_64_32 | R_X86_64_32S | R_X86_64_PC64)
                    || kind == R_X86_64_64 && fixed
            }
            Machine::Riscv64 => bald_elf_replace_reloc_riscv64::reads_directly(kind, fixed),
        }
    }

    /// Whether a relocation of type `kind` is a load through the GOT or a
    /// call: what the loader binds for a weak name nothing defines.
    pub fn loader_bound(self, kind: u32) -> bool {
        match self {
            Machine::X86_64 | Machine::Aarch64 => {
                matches!(kind, R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX | R_X86_64_PLT32)
                    || matches!(
                        kind,
                        R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC | R_AARCH64_CALL26 | R_AARCH64_JUMP26
                    )
            }
            Machine::Riscv64 => {
                bald_elf_replace_reloc_riscv64::is_got_load(kind) || bald_elf_replace_reloc_riscv64::is_call(kind)
            }
        }
    }

    /// Whether a relocation of type `kind` takes its symbol's address as
    /// data: a word that holds it, or a load of it through the GOT.
    pub fn takes_address(self, kind: u32) -> bool {
        match self {
            Machine::X86_64 => matches!(
                kind,
                bald_elf_types::R_X86_64_64 | R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX
            ),
            Machine::Aarch64 => {
                matches!(kind, R_AARCH64_ABS64 | R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC)
            }
            Machine::Riscv64 => kind == R_RISCV_64 || bald_elf_replace_reloc_riscv64::is_got_load(kind),
        }
    }

    /// Whether a GNU link of a dynamic image exports the definition that a
    /// relocation of type `kind` reaches through a GOT slot, as its RISC-V
    /// links do.
    pub fn exports_loaded(self, kind: u32) -> bool {
        self == Machine::Riscv64 && bald_elf_replace_reloc_riscv64::takes_slot(kind)
    }

    /// Whether `kind` is a general-dynamic access to a thread-local.
    pub fn general_dynamic(self, kind: u32) -> bool {
        match self {
            Machine::X86_64 => kind == R_X86_64_TLSGD,
            Machine::Aarch64 => bald_elf_replace_reloc_aarch64::is_general_dynamic(kind),
            Machine::Riscv64 => bald_elf_replace_reloc_riscv64::is_general_dynamic(kind),
        }
    }

    /// How a relocation of type `kind` in a shared library reaches a
    /// thread-local, where a patch of one follows it: on x86-64. Its
    /// `DTPOFF` types, a variable's offset in the library's own block, take
    /// no slot.
    pub fn thread_use(self, kind: u32) -> Option<ThreadUse> {
        match (self, kind) {
            (Machine::X86_64, R_X86_64_TLSGD) => Some(ThreadUse::GeneralDynamic),
            (Machine::X86_64, R_X86_64_GOTTPOFF) => Some(ThreadUse::InitialExec),
            (Machine::X86_64, R_X86_64_TLSLD) => Some(ThreadUse::LocalDynamic),
            (Machine::X86_64, R_X86_64_TPOFF32 | R_X86_64_TPOFF64) => Some(ThreadUse::LocalExec),
            _ => None,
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
            Machine::Riscv64 => bald_elf_replace_reloc_riscv64::is_got_load(kind),
        }
    }

    /// What the relocations of a section whose first byte loads at `base`
    /// take from one another, each given with its symbol's target: on
    /// RISC-V, a low part reads the value of the high part it names.
    pub fn paired(
        self,
        base: u64,
        relocations: &mut dyn Iterator<Item = Resolved>,
        context: &Context,
    ) -> Result<Paired, String> {
        match self {
            Machine::X86_64 | Machine::Aarch64 => Ok(Paired::default()),
            Machine::Riscv64 => bald_elf_replace_reloc_riscv64::paired(base, relocations, context),
        }
    }

    /// Apply one relocation to `section`, whose first byte loads at `base`.
    /// `paired` is what [`Machine::paired`] found of the section. Returns
    /// the dynamic relocation its field needs, if any.
    #[allow(clippy::too_many_arguments)]
    pub fn apply(
        self,
        section: &mut [u8],
        base: u64,
        executable: bool,
        relocation: (u32, u64, i64),
        target: &Target,
        context: &Context,
        paired: &Paired,
    ) -> Result<Option<Dynamic>, String> {
        match self {
            Machine::X86_64 => bald_elf_replace_reloc::apply(section, base, executable, relocation, target, context),
            Machine::Aarch64 => bald_elf_replace_reloc_aarch64::apply(section, base, relocation, target, context),
            Machine::Riscv64 => {
                bald_elf_replace_reloc_riscv64::apply(section, base, relocation, target, context, paired)
            }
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
        // RISC-V's is the template itself, which LLD takes to be aligned.
        assert_eq!(Machine::Riscv64.thread_pointer(false, 0x11298, 0x40, 64), 0x11298);
        assert_eq!(Machine::Riscv64.thread_pointer(true, 0x11298, 0x40, 64), 0x11280);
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
