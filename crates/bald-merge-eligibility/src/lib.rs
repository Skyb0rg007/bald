use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_MERGE, SHF_STRINGS, SHF_TLS, SHF_WRITE};

/// Is this a section whose contents we deduplicate at fragment granularity?
/// Anything unusual falls back to plain copying — never wrong, just larger.
#[inline]
pub fn is_mergeable(shdr: &Shdr, data: &[u8], has_relocs: bool) -> bool {
    let f = shdr.sh_flags;
    // Non-alloc mergeable sections count too (`.debug_str`, `.comment`): a
    // non-alloc output section has base address 0, so `map_addr` yields the
    // in-section offset a `DW_FORM_strp` relocation needs.
    if f & SHF_MERGE == 0 || f & (SHF_WRITE | SHF_TLS) != 0 {
        return false;
    }
    // A mergeable section may legitimately carry relocations: GCC puts
    // function-pointer constant pools in SHF_MERGE `.rodata.cst8` (e.g. the
    // std::function invoker/manager thunks), where each 8-byte entry is filled
    // by an R_X86_64_64 against .text. Content-merging would collapse entries
    // with identical zero bytes but different relocations, so treat them as
    // ordinary sections, as other linkers do.
    if has_relocs {
        return false;
    }
    let entsize = shdr.sh_entsize;
    if entsize == 0 || entsize > u32::MAX as u64 || data.is_empty() || data.len() > u32::MAX as usize {
        return false;
    }
    // The fragment layout below uses power-of-two alignment arithmetic.
    // Malformed sections fall back to the ordinary path, which reports the
    // existing alignment error instead of entering the merge fast path.
    if !shdr.sh_addralign.max(1).is_power_of_two() {
        return false;
    }
    if f & SHF_STRINGS != 0 {
        data.len().is_multiple_of(entsize as usize) && data[data.len() - entsize as usize..].iter().all(|&b| b == 0)
    } else {
        (data.len() as u64).is_multiple_of(entsize)
    }
}
