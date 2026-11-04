//! GNU SORT(*) includes synthesized short-import archive members.
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_pe_import::{Idata, Needed};
use bald_pe_section_plan::SectionPlan;
use rustc_hash::{FxHashMap, FxHashSet};

fn library_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    if a.starts_with('\0') || b.starts_with('\0') {
        bald_input_file_name::decode(a).cmp(&bald_input_file_name::decode(b))
    } else {
        a.cmp(b)
    }
}

/// Borrow the selected provider once; comparisons need no symbol lookup.
#[derive(Clone, Copy)]
pub(super) struct Key<'a>(pub &'a ShortImport);
impl Ord for Key<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        provider_cmp(self.0, other.0)
            .then_with(|| self.0.dll.cmp(&other.0.dll))
            .then_with(|| self.0.member.cmp(&other.0.member))
    }
}
impl PartialOrd for Key<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Key<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for Key<'_> {}

fn provider(import: &ShortImport) -> std::borrow::Cow<'_, [u8]> {
    if import.direct_dll {
        std::borrow::Cow::Borrowed(import.dll.as_slice())
    } else {
        bald_input_file_name::decode(&import.library)
    }
}
fn name_bytes(bytes: &[u8], direct: bool) -> impl Iterator<Item = u8> + '_ {
    bytes
        .iter()
        .copied()
        .map(move |byte| if direct && !byte.is_ascii_alphanumeric() { b'_' } else { byte })
        .chain(if direct { b"_d000000.o".as_slice() } else { b"" }.iter().copied())
}
fn provider_cmp(a: &ShortImport, b: &ShortImport) -> std::cmp::Ordering {
    if !a.direct_dll && !b.direct_dll {
        return library_cmp(&a.library, &b.library);
    }
    // GNU's implied import descriptor is a standalone <sanitized-dll>_d000000.o,
    // rather than a member whose archive identity is the physical DLL path.
    name_bytes(&provider(a), a.direct_dll).cmp(name_bytes(&provider(b), b.direct_dll))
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
                (name_bytes(&provider(import), import.direct_dll).collect(), import.dll.to_vec())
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
