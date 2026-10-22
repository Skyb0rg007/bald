//! Section-class undefined symbols name the start of a grouped input section.
use bald_coff::CoffObject;
use bald_pe_write_plan::Def;
use bald_pe_write_prepare::Prepared;

fn group(name: &[u8]) -> &[u8] {
    &name[..name.iter().position(|&c| c == b'$').unwrap_or(name.len())]
}

#[cold]
pub(super) fn resolve(name: &[u8], objects: &[CoffObject<'_>], p: &Prepared<'_>) -> Option<Def> {
    let name = group(name);
    // Placements already include grouping, sorting, and /MERGE offsets. The
    // destination's start would be wrong when earlier data precedes the group.
    objects
        .iter()
        .enumerate()
        .flat_map(|(oi, object)| {
            object
                .sections
                .iter()
                .enumerate()
                .filter_map(move |(si, _)| {
                    let placement = p.placements[oi][si];
                    let output = &p.outsecs[placement.out.index()];
                    (!placement.dropped
                        && output.size != 0
                        && group(object.section_name_at(si)) == name)
                        .then(|| Def::synthetic(output.rva + placement.off, placement.out))
                })
        })
        .min_by_key(|definition| definition.rva)
        .or_else(|| {
            let &out = p.out_index.get(name)?;
            let section = &p.outsecs[out.index()];
            (section.size != 0).then(|| Def::synthetic(section.rva, out))
        })
}
