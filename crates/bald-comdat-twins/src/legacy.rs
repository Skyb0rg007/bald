//! Debug references across legacy linkonce / single-member COMDAT elections.
use bald_input_types::{FileRef, InputSectionId};
use rustc_hash::FxHashMap;

pub fn extend<'a>(
    files: &[FileRef<'a>],
    wanted: &impl Fn(FileRef<'a>, usize) -> bool,
    dropped: &impl Fn(usize, usize) -> bool,
    twins: &mut FxHashMap<InputSectionId, InputSectionId>,
) {
    // Use the same signature keys as COMDAT election, including the global
    // definition that identifies a legacy section. Similar names alone are
    // insufficient proof that unrelated code is a surviving copy.
    let mut copies = Vec::new();
    for (fi, &obj) in files.iter().enumerate() {
        for group in obj.comdat_groups {
            if let [section] = group.members
                && section.index() < obj.sections.len()
                && wanted(obj, section.index())
            {
                copies.push((
                    (group.confirm, group.sig_len),
                    InputSectionId::from_usize_unchecked(fi, section.index()),
                    obj.section_geometry(section.index()).0,
                    false,
                ));
            }
        }
        if !obj.section_features.has_linkonce() {
            continue;
        }
        for (gi, meta) in obj.gsym_meta_all().iter().enumerate() {
            let si = obj.first_global + gi;
            let Some(section) = obj.sym_real_section(si) else {
                continue;
            };
            let name = obj.section_name(&obj.sections[section.index()]);
            let Some(rest) = name.strip_prefix(b".gnu.linkonce.") else {
                continue;
            };
            let Some(dot) = rest.iter().position(|&b| b == b'.') else {
                continue;
            };
            if obj.sym_name(&obj.symbols[si]) == &rest[dot + 1..] && wanted(obj, section.index()) {
                copies.push((
                    (meta.c, meta.len),
                    InputSectionId::from_usize_unchecked(fi, section.index()),
                    obj.section_geometry(section.index()).0,
                    true,
                ));
            }
        }
    }
    let kept: FxHashMap<_, _> = copies
        .iter()
        .filter(|(_, section, _, _)| !dropped(section.file().index(), section.section().index()))
        .map(|&(key, section, size, legacy)| ((key, size), (section, legacy)))
        .collect();
    for (key, section, size, legacy) in copies {
        if dropped(section.file().index(), section.section().index())
            && let Some(&(target, target_legacy)) = kept.get(&(key, size))
            && (legacy || target_legacy)
        {
            twins.entry(section).or_insert(target);
        }
    }
}
