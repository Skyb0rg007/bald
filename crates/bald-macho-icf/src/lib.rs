//! Identical code folding for Mach-O (`--icf`).
//!
//! Two things have to happen that the ELF backend gets for free.
//!
//! ATOMS. `-ffunction-sections` gives ELF one section per function, so ICF
//! there folds whole input sections. Clang emits Mach-O differently: every
//! function of a translation unit shares one `__text`, with the boundaries
//! implied by the symbols and the `MH_SUBSECTIONS_VIA_SYMBOLS` flag promising
//! each one is independently relocatable. Folding whole `__text` sections
//! would therefore fold almost nothing, so `split_atoms` first cuts each code
//! section into one synthetic section per symbol — after which the linker's
//! existing per-section layout, placement and relocation machinery folds
//! atoms without knowing anything changed.
//!
//! EQUALITY. bald's ELF ICF hashes relocation-masked content, because ELF
//! RELA keeps the addend in the relocation and the field bytes are zero.
//! Mach-O is REL: the addend lives in the field. That turns out to make the
//! comparison SIMPLER, not harder — the bytes of two equivalent atoms are
//! identical (a `bl` to be filled in later is the same opcode with the same
//! zeroed immediate wherever it appears), so this compares the full content
//! exactly and puts all the subtlety where it belongs: in deciding when two
//! relocations point at "the same" thing.
//!
//! What makes this a fixpoint rather than a hash is mutual reference: two
//! functions that call each other are equivalent only if their callees are,
//! so classes are refined until they stop splitting.
//!
//! `safe` folds nothing here. That mode means "provably address-insignificant",
//! which on ELF is clang's `SHT_LLVM_ADDRSIG` table; Mach-O objects carry no
//! equivalent, and the existing rule for an object without the table is to
//! contribute no folds. `all` may legally change the result of comparing two
//! function pointers, which is the documented contract of the flag everywhere.
//!
//! `Deduplicate` is ld64's default at `-O1` and above. It folds only atoms
//! whose every name is an auto-hidden weak definition, which the compiler
//! marks as having no observable address, so pointer comparisons keep
//! their meaning.

use bald_macho_atoms::{Folds, IcfMode};
use bald_macho_input::MachoObject;
use bald_macho_names::ObjectNames;
pub fn compute(objects: &[MachoObject], mode: IcfMode, object_names: &ObjectNames) -> Folds {
    if !mode.folds_code() {
        return Folds::default();
    }
    let only_unobservable = mode == IcfMode::Deduplicate;
    let Some(candidates) =
        bald_macho_icf_candidates::build(objects, object_names, only_unobservable)
    else {
        return Folds::default();
    };
    bald_macho_icf_refine::fold(objects, candidates)
}
