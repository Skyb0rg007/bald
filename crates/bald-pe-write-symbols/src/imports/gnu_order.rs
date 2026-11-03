//! GNU SORT(*) includes synthesized short-import archive members.
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_pe_import::{Idata, Needed};
use bald_pe_section_plan::SectionPlan;
use rustc_hash::{FxHashMap, FxHashSet};

pub(super) fn library_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    if a.starts_with('\0') || b.starts_with('\0') {
        bald_input_file_name::decode(a).cmp(&bald_input_file_name::decode(b))
    } else {
        a.cmp(b)
    }
}

enum Descriptor {
    Native(usize, usize),
    Short(usize),
}

pub(super) fn arrange(
    objects: &[CoffObject<'_>],
    sections: &mut SectionPlan<'_>,
    needed: &[Needed],
    available: &FxHashMap<&[u8], &ShortImport>,
    idata: &mut Idata,
) {
    let traditional = sections.traditional_import.as_ref().unwrap();
    let mut entries = Vec::new();
    let mut slots = Vec::new();
    for (oi, object) in objects.iter().enumerate() {
        for (si, header) in object.sections.iter().enumerate() {
            let placement = sections.placements[oi][si];
            if placement.dropped
                || placement.out != traditional.out
                || object.section_name_at(si) != b".idata$2"
                || header.size_of_raw_data != 20
            {
                continue;
            }
            let key = object
                .origin
                .source(&object.name)
                .with_native_parts(|archive, member| (archive.to_vec(), member.unwrap_or_default().to_vec()));
            entries.push((key, Descriptor::Native(oi, si)));
            slots.push(placement.off);
        }
    }
    let mut seen = FxHashSet::default();
    let mut short_count = 0;
    for import in needed {
        if !seen.insert(import.dll.to_ascii_lowercase()) {
            continue;
        }
        let index = short_count;
        short_count += 1;
        slots.push(idata.dir_off + index as u64 * 20);
        entries.push((
            {
                let import = available[import.symbol.as_slice()];
                (bald_input_file_name::decode(&import.library).into_owned(), import.dll.to_vec())
            },
            Descriptor::Short(index),
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    slots.sort_unstable();
    for ((_, descriptor), slot) in entries.into_iter().zip(slots) {
        match descriptor {
            Descriptor::Native(oi, si) => sections.placements[oi][si].off = slot,
            Descriptor::Short(index) => idata.set_descriptor_offset(index, slot),
        }
    }
}
