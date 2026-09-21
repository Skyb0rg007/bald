use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    align_of_characteristics,
};
use bald_pe_section_plan::Discovered;
use bald_pe_write_plan::{OutSec, Placement, canonical, is_droppable};
use bald_pe_write_types::{InputSectionRef, OutputSectionId};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
pub fn discover<'a>(
    objects: &'a [CoffObject<'a>],
    comdat_kept: &[Vec<bool>],
    folds: &FxHashMap<InputSectionRef, InputSectionRef>,
    guard_cf: bool,
) -> Discovered<'a> {
    // --- 1. Assign every input section to an output section, tracking each
    // contribution's offset so symbol RVAs and relocation sites can be found.
    let mut outsecs: Vec<OutSec> = Vec::new();
    // Section/symbol names are borrowed from the objects (which outlive this
    // function), so the lookup maps key on those slices directly rather than
    // owning a copy of every key.
    let mut out_index: FxHashMap<&'a [u8], OutputSectionId> = FxHashMap::default();
    // placements[obj][sec] = where input section landed.
    let mut placements: Vec<Vec<Placement>> = Vec::with_capacity(objects.len());
    // Classify contributions locally. Only the handful of output-section
    // names per object need an ordered merge; the full section walk and
    // placement initialization remain on independent workers.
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
                if is_droppable(o, si) || !comdat_kept[oi][si] {
                    pl[si].dropped = true;
                    continue;
                }
                // Every COMDAT/`.text$xx` section canonicalizes to one of a handful
                // of output sections, so this is almost always a lookup. Borrow the
                // canonical name to probe the map; only allocate an owned key on the
                // first occurrence of each output section.
                let cn = canonical(o.section_name_at(si));
                let idx = match out_index.get(cn) {
                    Some(&idx) => idx,
                    None => {
                        outsecs.push(OutSec {
                            name: cn.to_vec(),
                            chars: sh.characteristics & 0xFF00_0000, // memory perms only
                            align: 1,
                            size: 0,
                            rva: 0,
                            file_off: 0,
                            has_raw: false,
                        });
                        let output = OutputSectionId::from_usize_unchecked(outsecs.len() - 1);
                        out_index.insert(cn, output);
                        names.push(cn);
                        output
                    }
                };
                let os = &mut outsecs[idx.index()];
                os.chars |= sh.characteristics & 0xFF00_0000;
                // Content flags: code / initialized / uninitialized.
                os.chars |= sh.characteristics
                    & (IMAGE_SCN_CNT_CODE
                        | IMAGE_SCN_CNT_INITIALIZED_DATA
                        | IMAGE_SCN_CNT_UNINITIALIZED_DATA);
                let a = align_of_characteristics(sh.characteristics).max(
                    if guard_cf && sh.characteristics & bald_coff_types::IMAGE_SCN_MEM_EXECUTE != 0
                    {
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
                if folds.contains_key(&InputSectionRef::from_indices_unchecked(oi, si)) {
                    continue;
                }
                contributions.push((
                    InputSectionRef::from_indices_unchecked(oi, si),
                    idx,
                    u64::from_be_bytes(sh.name),
                ));
            }
            (outsecs, names, pl, contributions)
        })
        .collect();
    let mut remaps = Vec::with_capacity(discovered.len());
    for (sections, names, _, _) in &discovered {
        let mut remap = Vec::with_capacity(names.len());
        for (section, &name) in sections.iter().zip(names) {
            let index = *out_index.entry(name).or_insert_with(|| {
                let index = OutputSectionId::from_usize_unchecked(outsecs.len());
                outsecs.push(OutSec {
                    name: name.to_vec(),
                    chars: 0,
                    align: 1,
                    size: 0,
                    rva: 0,
                    file_off: 0,
                    has_raw: false,
                });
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
