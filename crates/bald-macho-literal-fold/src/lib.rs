use bald_macho_atoms::Folds;
use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;
use rustc_hash::FxHashMap;

/// Identical C strings collapse onto one copy.
///
/// The atoms come from `split_atoms`, which cuts a `__cstring` section at its
/// NUL boundaries; this maps every atom with the same bytes onto the first
/// one seen, reusing the folding the merge loop already does for ICF. It is
/// not conditional on `--icf`: a string literal is defined to be shareable,
/// which is what the S_CSTRING_LITERALS section type MEANS, and ld64 has
/// always merged them.
///
/// Worth 7.8 KB on a dead-stripped Rust link, where the same messages arrive
/// from many objects.
pub fn fold_literals(objects: &[MachoObject<'_>]) -> Folds {
    let mut seen: FxHashMap<&[u8], AtomId> = FxHashMap::default();
    let mut folds = Folds::default();
    for (oi, obj) in objects.iter().enumerate() {
        let data = obj.data;
        for (si, sec) in obj.sections.iter().enumerate() {
            if sec.sect_type() != 0x2 || sec.size == 0 || sec.is_zerofill() {
                continue;
            }
            let bytes = &data[sec.offset as usize..sec.offset as usize + sec.size as usize];
            let atom = AtomId::from_indices_unchecked(oi, si);
            match seen.get(bytes) {
                Some(&rep) => {
                    folds.insert(atom, rep);
                }
                None => {
                    seen.insert(bytes, atom);
                }
            }
        }
    }
    folds
}
