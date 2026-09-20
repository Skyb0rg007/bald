use bald_coff::CoffObject;
use bald_pe_comdat::Comdat;
use bald_pe_section_gc::gc;
use bald_pe_write_types::InputSectionRef;
use rustc_hash::FxHashMap;
pub fn fold<'a>(
    objects: &'a [CoffObject<'a>],
    roles: &[Vec<Option<Comdat<'a>>>],
    kept: &[Vec<bool>],
    shared_definitions: Option<gc::Definitions<'a>>,
    unique: Option<&[Vec<bool>]>,
    phase: &mut dyn FnMut(&str),
) -> FxHashMap<InputSectionRef, InputSectionRef> {
    let Some(mut candidates) = bald_pe_icf_candidates::build(objects, roles, kept, unique, phase)
    else {
        return FxHashMap::default();
    };
    let targets = bald_pe_icf_targets::resolve(
        objects,
        roles,
        kept,
        shared_definitions,
        &mut candidates,
        phase,
    );
    bald_pe_icf_refine::fold(&candidates.nodes, &targets, candidates.classes, phase)
}
