//! The kept twin of a discarded COMDAT group member.
//!
//! GNU ld resolves a debug section's reference into a member of a discarded
//! group against the same-named member of the copy of that group it kept,
//! when both are the same size (`_bfd_elf_check_kept_section`). gcc's
//! `.debug_macro` groups (`wm4.*`) depend on it: a unit's
//! `DW_MACRO_import` names an offset in the shared header's macros, and
//! only the kept copy is still in the output.

use bald_input_types::{FileId, FileRef, InputSectionId, SectionId};
use rustc_hash::FxHashMap;
pub mod index;
mod legacy;

/// The members a non-allocated (debug) section's reference to a discarded
/// copy may follow to their kept twin, the `wanted` of the twin map relocation
/// application shares: PROGBITS debug sections, and for GNU ld (not `lld`)
/// allocated code and data too (`PRETEND`), except thread-local sections,
/// whose DTP-relative references take a discarded variable as tombstoned.
pub fn debug_twin_candidate(lld: bool, sh_type: u32, sh_flags: u64) -> bool {
    use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHT_PROGBITS};
    sh_type == SHT_PROGBITS && (sh_flags & SHF_ALLOC == 0 || !lld && sh_flags & SHF_TLS == 0)
}

/// Each discarded member that `wanted` selects, mapped to the member of the
/// group's surviving copy with the same name and size. Groups are the same
/// group when their signatures are, the identity COMDAT election uses, and
/// the first copy in file order is the one that survived; `dropped` says
/// which sections the link discarded.
pub fn twins<'link>(
    lld: bool,
    files: &[FileRef<'link>],
    wanted: impl Fn(FileRef<'link>, usize) -> bool + Sync,
    dropped: impl Fn(usize, usize) -> bool + Sync,
) -> FxHashMap<InputSectionId, InputSectionId> {
    let mut found = FxHashMap::default();
    if files
        .iter()
        .all(|obj| obj.comdat_groups.is_empty() && !obj.section_features.has_linkonce())
    {
        return found;
    }
    // Few groups hold a wanted member. The scan is sequential: it runs
    // lazily from inside parallel relocation jobs, which must not wait on
    // the pool.
    let candidates: Vec<Vec<usize>> = files
        .iter()
        .map(|&obj| {
            (0..obj.comdat_groups.len())
                .filter(|&gi| {
                    obj.comdat_groups[gi]
                        .members
                        .iter()
                        .any(|m| m.index() < obj.sections.len() && wanted(obj, m.index()))
                })
                .collect()
        })
        .collect();
    let mut kept: FxHashMap<(u64, u32), (usize, &'link [SectionId])> = FxHashMap::default();
    for (fi, groups) in candidates.iter().enumerate() {
        let obj = files[fi];
        for &gi in groups {
            let group = &obj.comdat_groups[gi];
            let &mut (kf, kept_members) = kept
                .entry((group.confirm, group.sig_len))
                .or_insert((fi, group.members));
            if kf == fi {
                continue;
            }
            let survivor = files[kf];
            for &member in group.members {
                let m = member.index();
                if m >= obj.sections.len() || !wanted(obj, m) || !dropped(fi, m) {
                    continue;
                }
                let name = obj.section_name(&obj.sections[m]);
                let size = obj.section_geometry(m).0;
                let twin = kept_members.iter().find(|k| {
                    let k = k.index();
                    k < survivor.sections.len()
                        && !dropped(kf, k)
                        && survivor.section_name(&survivor.sections[k]) == name
                        && survivor.section_geometry(k).0 == size
                });
                if let Some(&twin) = twin {
                    found.insert(
                        InputSectionId::new(FileId::from_usize_unchecked(fi), member),
                        InputSectionId::new(FileId::from_usize_unchecked(kf), twin),
                    );
                }
            }
        }
    }
    if files.iter().any(|obj| obj.section_features.has_linkonce()) {
        legacy::extend(files, &wanted, &dropped, &mut found);
    }
    if !lld {
        found.retain(|a, b| {
            matching_symbols(
                files[a.file().index()],
                a.section().index(),
                files[b.file().index()],
                b.section().index(),
            )
        });
    }
    found
}

pub mod placed;

/// BFD follows discarded copies only when their defined symbol names agree.
pub fn matching_symbols(a: FileRef<'_>, ai: usize, b: FileRef<'_>, bi: usize) -> bool {
    fn names(file: FileRef<'_>, section: usize) -> Vec<&[u8]> {
        let mut names: Vec<_> = file
            .symbols
            .iter()
            .enumerate()
            .filter(|(i, sym)| {
                sym.sym_type() != bald_elf_types::STT_SECTION
                    && file
                        .sym_real_section(*i)
                        .is_some_and(|s| s.index() == section)
            })
            .map(|(_, sym)| file.sym_name(sym))
            .collect();
        names.sort_unstable();
        names
    }
    names(a, ai) == names(b, bi)
}
