//! Identical code folding for Mach-O (`--icf`).
//!
//! ATOMS. Clang puts every function of a translation unit in one `__text`,
//! with `MH_SUBSECTIONS_VIA_SYMBOLS` promising each symbol-delimited piece is
//! independently relocatable, so `split_atoms` first cuts code sections into
//! one synthetic section per symbol and ICF folds those.
//!
//! EQUALITY. Mach-O is REL: the addend lives in the field, so equivalent
//! atoms have identical bytes and the content is compared exactly. The
//! subtlety is in deciding when two relocations point at "the same" thing;
//! mutually referencing atoms make that a fixpoint, so classes are refined
//! until they stop splitting.
//!
//! `safe` folds nothing: Mach-O objects carry no `SHT_LLVM_ADDRSIG`
//! equivalent to prove address insignificance. `all` may change the result
//! of comparing two function pointers, the flag's documented contract.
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
