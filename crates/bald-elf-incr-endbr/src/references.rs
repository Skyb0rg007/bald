//! Exact landing-pad reference state in the authoritative native code tree.
use bald_elf_types::{Arch, R_AARCH64_CALL26, R_AARCH64_JUMP26, R_X86_64_PLT32};
#[expect(clippy::wildcard_enum_match_arm)]
pub fn direct(arch: Arch, rtype: u32, executable: bool, source: &[u8], offset: u64) -> bool {
    executable
        && match arch {
            Arch::X86_64 => {
                rtype == R_X86_64_PLT32
                    && usize::try_from(offset).is_ok_and(|offset| {
                        bald_output_apply_util::x86_branch_field(source, offset)
                    })
            }
            _ => matches!(rtype, R_AARCH64_CALL26 | R_AARCH64_JUMP26),
        }
}
