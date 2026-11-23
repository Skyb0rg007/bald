use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_ALIGN_MASK, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE, IMAGE_SCN_TYPE_NO_PAD};
use bald_icf_partition::partition;
use bald_pe_comdat::Comdat;
use bald_pe_icf_types::{Candidates, Node};
use bald_pe_write_types::InputSectionRef;
use rayon::iter::{IndexedParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _};
use rustc_hash::FxHasher;
use std::hash::{Hash, Hasher};
mod retained;
/// Whether this selected contribution can participate in ICF candidate analysis.
pub fn eligible(object: &CoffObject<'_>, si: usize, role: &Option<Comdat<'_>>) -> bool {
    let chars = object.sections[si].characteristics;
    !(role.is_none() || object.is_droppable_section(si) || chars & IMAGE_SCN_MEM_WRITE != 0)
}

/// Code, unwind metadata and vtables fold regardless of address significance in ICF All.
pub fn ignores_significance(object: &CoffObject<'_>, si: usize, role: &Option<Comdat<'_>>) -> bool {
    object.sections[si].characteristics & IMAGE_SCN_MEM_EXECUTE != 0
        || matches!(object.section_name_at(si), b".pdata" | b".xdata")
        || matches!(role, Some(Comdat::Leader { key, .. }) if key.starts_with(b"??_7") || key.starts_with(b"_ZTV"))
}

pub fn build_reusing<'a>(
    objects: &'a [CoffObject<'a>],
    roles: &[Vec<Option<Comdat<'a>>>],
    kept: &[Vec<bool>],
    unique: Option<&[Vec<bool>]>,
    phase: &mut dyn FnMut(&str),
    reuse: Option<&bald_relink_reuse::Session>,
) -> Option<Candidates<'a>> {
    let mut ids: Vec<Vec<u32>> = objects.iter().map(|o| vec![u32::MAX; o.sections.len()]).collect();
    let mut nodes = Vec::new();
    let mut target_count = 0usize;
    let mut alignment_and = u32::MAX;
    let mut alignment_or = 0;
    // Each object's candidates in parallel (every section of every object,
    // serially, cost Godot 17 ms); ids and target ranges follow input order.
    let candidates: Vec<Vec<usize>> = (objects.par_iter().enumerate())
        .map(|(oi, object)| {
            (0..object.sections.len())
                .filter(|&si| {
                    kept[oi][si] && unique.is_none_or(|unique| !unique[oi][si]) && eligible(object, si, &roles[oi][si])
                })
                .collect()
        })
        .collect();
    for (oi, (object, sections)) in objects.iter().zip(candidates).enumerate() {
        for si in sections {
            let alignment = object.sections[si].characteristics & (IMAGE_SCN_ALIGN_MASK | IMAGE_SCN_TYPE_NO_PAD);
            alignment_and &= alignment;
            alignment_or |= alignment;
            ids[oi][si] = u32::try_from(nodes.len()).expect("too many PE ICF candidates");
            let target_end = target_count.checked_add(object.relocs(si).len()).expect("too many PE ICF relocations");
            nodes.push(Node {
                input: InputSectionRef::from_indices_unchecked(oi, si),
                targets: target_count..target_end,
                children: Vec::new(),
            });
            target_count = target_end;
        }
    }
    if nodes.len() < 2 {
        return None;
    }
    let base = |i: usize| {
        let input = nodes[i].input;
        let object = &objects[input.object().index()];
        let si = input.section().index();
        let header = &object.sections[si];
        (
            object.header.machine,
            object.section_name_at(si),
            header.characteristics & !(IMAGE_SCN_ALIGN_MASK | IMAGE_SCN_TYPE_NO_PAD),
            header.virtual_size,
            header.size_of_raw_data,
            object.section_data(header),
        )
    };
    let relocs = |i: usize| {
        let input = nodes[i].input;
        objects[input.object().index()].relocs(input.section().index()).map(|r| (r.virtual_address, r.rtype))
    };
    // Hashed in parallel, as partition hashed them before the retained seeds:
    // serially, this was Godot's slowest ICF step (34 ms became 215 ms).
    let seeds: Vec<u64> = nodes
        .par_iter()
        .map(|node| {
            let input = node.input;
            let object = &objects[input.object().index()];
            retained::seed(reuse, object, input.section().index(), || {
                let i = ids[input.object().index()][input.section().index()] as usize;
                let mut h = FxHasher::default();
                base(i).hash(&mut h);
                for r in relocs(i) {
                    r.hash(&mut h);
                }
                h.finish()
            })
        })
        .collect();
    let (classes, class_count) =
        partition(nodes.len(), |i| seeds[i], |a, b| base(a) == base(b) && relocs(a).eq(relocs(b)));
    phase("pe-icf-base");
    if class_count == nodes.len() {
        return None;
    }
    Some(Candidates { ids, nodes, classes, uniform_alignment: alignment_and == alignment_or })
}
