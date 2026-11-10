//! Exact same-output destinations; other destinations keep the conservative
//! image-span reservation until final RVAs resolve them.
use crate::{Site, Target};
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use bald_pe_section_plan::SectionPlan;
use bald_pe_write_reloc::arm64_branch_offset_fits;
use rustc_hash::FxHashMap;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Location {
    object: usize,
    section: usize,
    value: u32,
}

#[derive(Clone, Copy)]
enum Definition {
    Missing,
    Input(Location),
    Ambiguous,
}

pub(super) fn targets(
    objects: &[CoffObject<'_>],
    sections: &SectionPlan<'_>,
    sites: &[Site<'_>],
) -> Vec<Option<Location>> {
    let mut wanted = FxHashMap::default();
    // A replacement script may override an input definition with an
    // assignment. Do not claim an exact external destination in that case.
    if sections.script_outputs.is_empty() {
        for site in sites {
            if let Target::Name(name, _) = site.target {
                wanted.insert(name, Definition::Missing);
            }
        }
    }
    if !wanted.is_empty() {
        for (oi, object) in objects.iter().enumerate() {
            for symbol in &object.symbols {
                if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                    continue;
                }
                let Some(definition) = wanted.get_mut(object.symbol_name(symbol)) else {
                    continue;
                };
                let candidate = if symbol.section_number > 0 {
                    let section = symbol.section_number as usize - 1;
                    let Some(placement) = sections.placements[oi].get(section) else {
                        continue;
                    };
                    if placement.dropped || placement.local_only {
                        continue;
                    }
                    Definition::Input(Location { object: oi, section, value: symbol.value })
                } else if symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE {
                    // Absolute definitions and explicit command assignments
                    // need the final symbol-election policy.
                    Definition::Ambiguous
                } else {
                    continue;
                };
                *definition = match (*definition, candidate) {
                    (Definition::Missing, candidate) => candidate,
                    (Definition::Input(prior), Definition::Input(next)) if prior == next => Definition::Input(prior),
                    _ => Definition::Ambiguous,
                };
            }
        }
    }
    sites
        .iter()
        .map(|site| match site.target {
            Target::Name(name, _) => match wanted.get(name) {
                Some(Definition::Input(location)) => Some(*location),
                _ => None,
            },
            Target::Local(object, symbol, _) => {
                let symbol = objects[object].symbols.get(symbol)?;
                let section = usize::try_from(symbol.section_number).ok()?.checked_sub(1)?;
                let placement = sections.placements[object].get(section)?;
                (!placement.dropped).then_some(Location { object, section, value: symbol.value })
            }
            Target::Absolute(..) | Target::Unique(_) => None,
        })
        .collect()
}

pub(super) fn reaches_with_margin(
    site: &Site<'_>,
    target: Option<Location>,
    sections: &SectionPlan<'_>,
    margin: u64,
) -> bool {
    let Some(target) = target else {
        return false;
    };
    let source = sections.placements[site.object][site.section];
    let destination = sections.placements[target.object][target.section];
    if source.out != destination.out {
        return false;
    }
    let delta = i128::from(destination.off) + i128::from(target.value) + i128::from(site.addend())
        - i128::from(source.off)
        - i128::from(site.offset);
    i64::try_from(delta).is_ok_and(|delta| {
        arm64_branch_offset_fits(delta, site.bits)
            && i128::from(delta) >= -i128::from((1u64 << (site.bits - 1)).saturating_sub(margin))
            && i128::from(delta) < i128::from((1u64 << (site.bits - 1)).saturating_sub(margin))
    })
}

pub(super) fn reaches(site: &Site<'_>, target: Option<Location>, sections: &SectionPlan<'_>) -> bool {
    reaches_with_margin(site, target, sections, 0)
}
