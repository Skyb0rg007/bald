//! Frontend contracts for input-section metadata and output merging.
#![forbid(clippy::pub_use)]
use anyhow::{Result, bail};
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHT_NOBITS, SHT_NOTE, SHT_PROGBITS, SHT_X86_64_UNWIND};
use bald_input_types::{FileRef, ObjectFile};
use bald_script_sections::{Place, Sections};
use rustc_hash::FxHashMap;

/// Build IDs describe the output that generated them. Only GNU partial
/// links retain input IDs, even when a script explicitly claims the section.
#[inline(always)]
pub fn discard_build_id(object: &ObjectFile<'_>, index: usize, gnu_partial: bool) -> bool {
    !gnu_partial
        && object.sections[index].sh_type == SHT_NOTE
        && object.section_name(&object.sections[index]) == b".note.gnu.build-id"
}

/// LLD refuses incompatible TLS flags/types instead of silently merging them.
/// GNU's permissive merging remains independent of this validation.
pub fn validate_lld(
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    script: Option<&Sections>,
    relocatable: bool,
    keep_text_prefix: bool,
    merge_sections: bool,
) -> Result<()> {
    // Plain PROGBITS/NOBITS contributors are mutually compatible. Keep
    // ordinary links out of the indexed validation path entirely.
    use rayon::prelude::*;
    if !files.par_iter().any(|file| {
        file.sections.iter().any(|section| {
            section.sh_flags & (SHF_TLS | bald_elf_types::SHF_MERGE | bald_elf_types::SHF_LINK_ORDER) != 0
                || section.sh_type >= 0x6000_0000 && !bald_layout_bin_names::name_irrelevant_type(section.sh_type)
        })
    }) {
        return Ok(());
    }
    if compatible(files, discarded, script, relocatable, keep_text_prefix, merge_sections) {
        return Ok(());
    }
    let mut seen = FxHashMap::default();
    for (fi, file) in files.iter().enumerate() {
        for (si, section) in file.sections.iter().enumerate() {
            if section.sh_type >= 0x8000_0000 && section.sh_flags & SHF_ALLOC != 0 {
                bail!("{}: unknown section type {:#x}", file.name, { section.sh_type });
            }
            if discarded[fi].as_ref().is_some_and(|mask| mask[si])
                || bald_layout_bin_names::name_irrelevant_type(section.sh_type)
            {
                continue;
            }
            let name = file.section_name(section);
            if merge_sections
                && section.sh_size != 0
                && section.sh_entsize != 0
                && section.sh_flags & (bald_elf_types::SHF_MERGE | bald_elf_types::SHF_WRITE)
                    == bald_elf_types::SHF_MERGE | bald_elf_types::SHF_WRITE
            {
                bail!(
                    "{}: ({}): writable SHF_MERGE section is not supported",
                    file.name,
                    String::from_utf8_lossy(name)
                );
            }
            if !relocatable
                && section.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0
                && let Some(target) = file.sections.get(section.sh_link as usize)
                && (merge_sections
                    && target.sh_size != 0
                    && target.sh_entsize != 0
                    && target.sh_flags & bald_elf_types::SHF_MERGE != 0
                    || bald_layout_bin_names::is_eh_frame_section(file.section_name(target)))
            {
                bail!(
                    "a section {} with SHF_LINK_ORDER should not refer a non-regular section: {}:({})",
                    String::from_utf8_lossy(name),
                    file.name,
                    String::from_utf8_lossy(file.section_name(target))
                );
            }
            let place = script.and_then(|script| script.place(file.origin.source(file.name), name, section.sh_flags));
            let name = match place {
                Some(Place::Discard) => continue,
                Some(Place::Into { name, .. }) => name,
                None if !relocatable => {
                    bald_layout_bin_names::orphan_output_name(file.name, name, keep_text_prefix, true)
                }
                None => name,
            };
            if let Some(&(flags, kind)) = seen.get(name) {
                if (flags ^ section.sh_flags) & SHF_TLS != 0 {
                    bail!("{}: incompatible section flags for {}", file.name, String::from_utf8_lossy(name));
                }
                if kind != section.sh_type && !(can_merge(kind) && can_merge(section.sh_type)) {
                    bail!("{}: section type mismatch for {}", file.name, String::from_utf8_lossy(name));
                }
            } else {
                seen.insert(name, (section.sh_flags, section.sh_type));
            }
        }
    }
    Ok(())
}

/// Each output name's (TLS flag, type class): every contributor must agree.
type OutputKinds<'a> = FxHashMap<&'a [u8], (u64, u64)>;

/// A section type's compatibility class: mergeable types form one class,
/// any other type only matches itself.
fn class(kind: u32) -> u64 {
    if can_merge(kind) { 1 << 32 } else { u64::from(kind) }
}

/// Record `name`'s kind, or `false` when it disagrees with the recorded one.
fn add<'a>(names: &mut OutputKinds<'a>, name: &'a [u8], kind: (u64, u64)) -> bool {
    match names.entry(name) {
        std::collections::hash_map::Entry::Occupied(entry) => *entry.get() == kind,
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(kind);
            true
        }
    }
}

/// Whether `validate_lld` finds nothing to reject, decided in parallel.
/// A pair is compatible with a name's first contributor exactly when both
/// share its TLS flag and type class, an equivalence, so workers fold
/// files in any order and agree when merged. The serial walk runs only
/// when something fails, to report the same first error.
fn compatible(
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    script: Option<&Sections>,
    relocatable: bool,
    keep_text_prefix: bool,
    merge_sections: bool,
) -> bool {
    use rayon::prelude::*;
    (files.par_iter().enumerate())
        .try_fold(OutputKinds::default, |mut names, (fi, file)| {
            // Parse-time classes skip most headers unread: metadata sections
            // are exactly the unnamed class, and a section that is neither
            // allocated nor kept cannot fail any check below.
            let classes = (file.sec_class.len() == file.sections.len()).then_some(file.sec_class);
            let mask = discarded[fi].as_deref();
            for (si, section) in file.sections.iter().enumerate() {
                if let Some(class) = classes.map(|classes| classes[si])
                    && (!class.named() || !class.alloc() && mask.is_some_and(|mask| mask[si]))
                {
                    continue;
                }
                if section.sh_type >= 0x8000_0000 && section.sh_flags & SHF_ALLOC != 0 {
                    return None;
                }
                if discarded[fi].as_ref().is_some_and(|mask| mask[si])
                    || bald_layout_bin_names::name_irrelevant_type(section.sh_type)
                {
                    continue;
                }
                let name = file.section_name(section);
                let writable_merge = bald_elf_types::SHF_MERGE | bald_elf_types::SHF_WRITE;
                if merge_sections
                    && section.sh_size != 0
                    && section.sh_entsize != 0
                    && section.sh_flags & writable_merge == writable_merge
                {
                    return None;
                }
                if !relocatable
                    && section.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0
                    && let Some(target) = file.sections.get(section.sh_link as usize)
                    && (merge_sections
                        && target.sh_size != 0
                        && target.sh_entsize != 0
                        && target.sh_flags & bald_elf_types::SHF_MERGE != 0
                        || bald_layout_bin_names::is_eh_frame_section(file.section_name(target)))
                {
                    return None;
                }
                let place =
                    script.and_then(|script| script.place(file.origin.source(file.name), name, section.sh_flags));
                let name = match place {
                    Some(Place::Discard) => continue,
                    Some(Place::Into { name, .. }) => name,
                    None if !relocatable => {
                        bald_layout_bin_names::orphan_output_name(file.name, name, keep_text_prefix, true)
                    }
                    None => name,
                };
                if !add(&mut names, name, (section.sh_flags & SHF_TLS, class(section.sh_type))) {
                    return None;
                }
            }
            Some(names)
        })
        .try_reduce(OutputKinds::default, |mut left, right| {
            for (name, kind) in right {
                if !add(&mut left, name, kind) {
                    return None;
                }
            }
            Some(left)
        })
        .is_some()
}

/// A zero-length ARM code section contributes no EHABI coverage.
#[inline(always)]
pub fn empty_arm_exidx(obj: &ObjectFile<'_>, index: usize) -> bool {
    let section = &obj.sections[index];
    section.sh_type == 0x7000_0001
        && obj.e_machine == bald_elf_types::EM_ARM
        && obj.sections.get(section.sh_link as usize).is_some_and(|code| code.sh_size == 0)
}

/// An LLD image base bounds every allocated section in the built-in layout.
pub fn validate_image_base(
    sections: &[bald_layout_merge_types::OutputSection],
    order: &[bald_layout_merge_types::OutputSectionId],
    base: u64,
) -> Result<()> {
    for section in order.iter().map(|id| &sections[*id]) {
        if section.flags & SHF_ALLOC != 0 && section.size != 0 && section.addr < base {
            bail!(
                "section '{}' address ({:#x}) is smaller than image base ({base:#x}); specify --image-base",
                String::from_utf8_lossy(&section.name),
                section.addr
            );
        }
    }
    Ok(())
}

fn can_merge(kind: u32) -> bool {
    matches!(
        kind,
        SHT_PROGBITS
            | SHT_NOBITS
            | SHT_NOTE
            | SHT_X86_64_UNWIND
            | bald_elf_types::SHT_INIT_ARRAY
            | bald_elf_types::SHT_FINI_ARRAY
            | bald_elf_types::SHT_PREINIT_ARRAY
    )
}
