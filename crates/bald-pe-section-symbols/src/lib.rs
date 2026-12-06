//! Section-class undefined symbols name the start of a grouped input section.
#![forbid(clippy::pub_use)]
use bald_coff::CoffObject;
use bald_pe_write_plan::Def;
use bald_pe_write_prepare::Prepared;

#[cold]
pub fn resolve(name: &[u8], objects: &[CoffObject<'_>], p: &Prepared<'_>) -> Option<Def> {
    let name = bald_pe_write_plan::canonical(name);
    // Undefined section-class declarations name the group, independently of
    // their suffix. Defined zero-sized symbols retain ordinary placement rules.
    objects
        .iter()
        .enumerate()
        .flat_map(|(oi, object)| {
            object.sections.iter().enumerate().filter_map(move |(si, _)| {
                let placement = p.placements[oi][si];
                if placement.dropped || bald_pe_write_plan::canonical(object.section_name_at(si)) != name {
                    return None;
                }
                let output = &p.outsecs[placement.out.index()];
                let start = output.rva + placement.off;
                Some((start, placement.out))
            })
        })
        .min_by_key(|&(start, _)| start)
        .map(|(start, out)| Def::synthetic(start, out))
        .or_else(|| {
            let &out = p.out_index.get(name)?;
            let section = &p.outsecs[out.index()];
            (section.size != 0).then(|| Def::synthetic(section.rva, out))
        })
}
