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

/// How contributions are grouped into output sections.
#[derive(Clone, Copy, Default)]
pub struct DiscoveryOptions {
    /// `/GUARD:CF`: code sections align to 16 bytes.
    pub guard_cf: bool,
    /// lld-link: only GCC's `name.suffix` spellings join `name`, as lld's
    /// getOutputSectionName() takes them; GNU ld's script also moves
    /// `.gcc_except_table` into `.text` and `.data2` into `.data`.
    pub lld_link: bool,
    /// A GNU-style link or lld-link's MinGW mode (`-lldmingw`): COMDAT
    /// selection merges `SAME_SIZE` with `ANY`, as lld's MinGW mode does.
    pub mingw: bool,
    /// LLD's MinGW output names end at the first dot after the leading one.
    pub mingw_names: bool,
    /// `/FORCE:MULTIPLE` or GNU `--allow-multiple-definition`: COMDAT
    /// duplicates selection rejects keep the first copy.
    pub force_multiple: bool,
    /// `/FORCE:MULTIPLE`: report each one, where GNU ld keeps them silently.
    pub warn_multiple: bool,
}

pub fn discover<'a>(
    objects: &'a [CoffObject<'a>],
    comdat_kept: &[Vec<bool>],
    selected: Option<&[Vec<bool>]>,
    folds: &FxHashMap<InputSectionRef, InputSectionRef>,
    DiscoveryOptions {
        guard_cf,
        lld_link,
        mingw_names,
        ..
    }: DiscoveryOptions,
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
                let droppable = o.is_droppable_section(si) && !o.is_kept_dwarf(si);
                if droppable || !comdat_kept[oi][si] {
                    pl[si].dropped = true;
                    pl[si].collected = !droppable && selected.is_some_and(|s| s[oi][si]);
                    continue;
                }
                let name = o.section_name_at(si);
                let (cn, mut key) = if mingw_names {
                    let end = name
                        .iter()
                        .enumerate()
                        .find_map(|(i, &c)| (c == b'$' || (c == b'.' && i != 0)).then_some(i))
                        .unwrap_or(name.len());
                    (&name[..end], bald_pe_section_order::name_key(name))
                } else {
                    gnu_placement(name, lld_link)
                        .unwrap_or((canonical(name), bald_pe_section_order::name_key(name)))
                };
                // crtend's `.eh_frame` opens with the table's zero
                // terminator: last, wherever its object falls among archive
                // members (GNU ld keeps the command line's order).
                if cn == b".eh_frame" && o.section_data(sh).starts_with(&[0, 0, 0, 0]) {
                    key = u64::MAX;
                }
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
                    collected: false,
                    folded: false,
                };
                let input = InputSectionRef::from_indices_unchecked(oi, si);
                if !folds.contains_key(&input) {
                    contributions.push((input, idx, key));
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

/// GNU ld's default PE script places sections GCC names in the ELF style:
/// the output section, and a sort key for the contribution (a name key, or
/// one of the two below). `None` leaves the COFF `$` grouping to decide.
fn gnu_placement(name: &[u8], lld_link: bool) -> Option<(&'static [u8], u64)> {
    // Every `.eh_frame*` in input order: crtbegin's opens the table and
    // crtend's zero terminates it, the per-function fragments between. No
    // name's key starts with a zero byte.
    const INPUT_ORDER: u64 = 1;
    // After the rest of `.text`, as the script ends it.
    const LAST: u64 = u64::MAX;
    let key = || bald_pe_section_order::name_key(name);
    let prefixed = |prefix: &[u8]| name.starts_with(prefix);
    if lld_link
        && (prefixed(b".gcc_except_table") || matches!(name, b".gcc_exc" | b".data2" | b".jcr"))
    {
        return None;
    }
    Some(if prefixed(b".text.") || prefixed(b".gnu.linkonce.t.") {
        (b".text", key())
    } else if prefixed(b".gcc_except_table") || name == b".gcc_exc" {
        (b".text", LAST)
    } else if name == b".ctor" || prefixed(b".ctors.") {
        (b".ctors", key())
    } else if name == b".dtor" || prefixed(b".dtors.") {
        (b".dtors", key())
    } else if prefixed(b".eh_frame") {
        (b".eh_frame", INPUT_ORDER)
    } else if prefixed(b".pdata.") {
        (b".pdata", key())
    } else if prefixed(b".xdata.") {
        (b".xdata", key())
    } else if name == b".data2" || name == b".jcr" {
        (b".data", key())
    } else {
        return None;
    })
}
