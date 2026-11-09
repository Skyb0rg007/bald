//! Output section flag aggregation for ordinary contributors.
use bald_elf_types::{SHF_ALLOC, SHF_COMPRESSED, SHF_EXECINSTR, SHF_MERGE, SHF_TLS, SHF_WRITE};
use bald_layout_merge_types::OutputSection;
#[inline]
pub fn add(osec: &mut OutputSection, flags: u64, entsize: u64, machine: u16, relocatable: bool, lld: bool) {
    // BFD copies private flags from the first contributor, including
    // empty sections; size is not a valid first-contributor test.
    let private = 0xfff0_0000;
    let preserve_private = relocatable && !lld;
    if preserve_private && !osec.inputs.any() {
        osec.flags = (osec.flags & !private) | (flags & private);
    }
    osec.inputs.add_ordinary();
    osec.flags |= flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR | SHF_TLS);
    if lld {
        osec.flags |= flags & 0x0ff0_0000; // LLD preserves every OS-specific input flag.
    }
    if machine == bald_elf_types::EM_X86_64 && !preserve_private {
        osec.flags |= flags & 0x1000_0000;
    }
    if relocatable || flags & SHF_MERGE != 0 || osec.entsize != 0 {
        let merge = SHF_MERGE | bald_elf_types::SHF_STRINGS;
        let differs = osec.flags & merge != flags & merge || (flags & SHF_MERGE != 0 && osec.entsize != entsize);
        if osec.size == 0 {
            (osec.flags, osec.entsize) = (osec.flags & !merge, 0);
        }
        osec.flags |= flags
            & if relocatable { !SHF_COMPRESSED & if preserve_private { !private } else { u64::MAX } } else { merge };
        osec.entsize = osec.entsize.max(entsize);
        if osec.size != 0 && differs {
            (osec.flags, osec.entsize) = (osec.flags & !merge, 0);
        }
    }
}
