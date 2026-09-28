use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_MEM_EXECUTE, align_of_characteristics,
};
use bald_pe_section_plan::Discovered;
use bald_pe_write_plan::{OutSec, Placement, canonical};
use bald_pe_write_types::{InputSectionRef, OutputSectionId};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

fn output_section(name: &[u8]) -> OutSec {
    OutSec {
        name: name.to_vec(),
        chars: 0,
        align: 1,
        size: 0,
        rva: 0,
        file_off: 0,
        has_raw: false,
    }
}

pub fn discover<'a>(
    objects: &'a [CoffObject<'a>],
    comdat_kept: &[Vec<bool>],
    folds: &FxHashMap<InputSectionRef, InputSectionRef>,
    guard_cf: bool,
) -> Discovered<'a> {
    // Classify contributions per object in parallel, then merge the handful of
    // output-section names per object in object order.
    let discovered: Vec<_> = objects
        .par_iter()
        .enumerate()
        .map(|(oi, o)| {
            let mut outsecs: Vec<OutSec> = Vec::new();
            let mut out_index: FxHashMap<&'a [u8], OutputSectionId> = FxHashMap::default();
            let mut names = Vec::new();
            let mut contributions = Vec::new();
            let mut pl = vec![Placement::default(); o.sections.len()];
            for (si, sh) in o.sections.iter().enumerate() {
                if o.is_droppable_section(si) || !comdat_kept[oi][si] {
                    pl[si].dropped = true;
                    continue;
                }
                let cn = canonical(o.section_name_at(si));
                let idx = match out_index.get(cn) {
                    Some(&idx) => idx,
                    None => {
                        outsecs.push(output_section(cn));
                        let output = OutputSectionId::from_usize_unchecked(outsecs.len() - 1);
                        out_index.insert(cn, output);
                        names.push(cn);
                        output
                    }
                };
                let os = &mut outsecs[idx.index()];
                // Memory permissions plus code/initialized/uninitialized content.
                os.chars |= sh.characteristics
                    & (0xFF00_0000
                        | IMAGE_SCN_CNT_CODE
                        | IMAGE_SCN_CNT_INITIALIZED_DATA
                        | IMAGE_SCN_CNT_UNINITIALIZED_DATA);
                let a = align_of_characteristics(sh.characteristics).max(
                    if guard_cf && sh.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
                        16
                    } else {
                        1
                    },
                );
                os.align = os.align.max(a);
                pl[si] = Placement {
                    out: idx,
                    off: 0,
                    dropped: false,
                    folded: false,
                };
                let input = InputSectionRef::from_indices_unchecked(oi, si);
                if !folds.contains_key(&input) {
                    contributions.push((input, idx, u64::from_be_bytes(sh.name)));
                }
            }
            (outsecs, names, pl, contributions)
        })
        .collect();
    let mut outsecs: Vec<OutSec> = Vec::new();
    let mut out_index: FxHashMap<&'a [u8], OutputSectionId> = FxHashMap::default();
    let mut remaps = Vec::with_capacity(discovered.len());
    for (sections, names, _, _) in &discovered {
        let mut remap = Vec::with_capacity(names.len());
        for (section, &name) in sections.iter().zip(names) {
            let index = *out_index.entry(name).or_insert_with(|| {
                let index = OutputSectionId::from_usize_unchecked(outsecs.len());
                outsecs.push(output_section(name));
                index
            });
            let output = &mut outsecs[index.index()];
            output.chars |= section.chars;
            output.align = output.align.max(section.align);
            remap.push(index);
        }
        remaps.push(remap);
    }
    let remapped: Vec<_> = discovered
        .into_par_iter()
        .zip(remaps)
        .map(|((_, _, mut pl, mut contributions), remap)| {
            for placement in &mut pl {
                if !placement.dropped {
                    placement.out = remap[placement.out.index()];
                }
            }
            for (_, out, _) in &mut contributions {
                *out = remap[out.index()];
            }
            (pl, contributions)
        })
        .collect();
    let mut placements = Vec::with_capacity(objects.len());
    let mut contributions = Vec::with_capacity(remapped.iter().map(|(_, c)| c.len()).sum());
    for (pl, local) in remapped {
        placements.push(pl);
        contributions.extend(local);
    }

    Discovered {
        outsecs,
        out_index,
        placements,
        contributions,
    }
}
