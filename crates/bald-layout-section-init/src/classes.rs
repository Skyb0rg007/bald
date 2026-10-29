//! Section-class dummy headers retain their own surviving members' attributes.
use bald_elf_types::{
    SHF_COMPRESSED, SHF_EXCLUDE, SHF_GROUP, SHF_INFO_LINK, SHF_LINK_ORDER, SHF_MERGE,
};
use bald_input_types::{FileRef, InputSectionId};
use bald_script_class_state::{Class, Header};
use bald_script_sections::{InputSpec, InputSpecId, Sections};

fn add(class: &Class<InputSpec>, files: &[FileRef<'_>], section: InputSectionId, align: u64) {
    let input = &files[section.file().index()].sections[section.section().index()];
    class.add_header(Header {
        flags: input.sh_flags
            & !(SHF_COMPRESSED | SHF_EXCLUDE | SHF_GROUP | SHF_INFO_LINK | SHF_LINK_ORDER),
        sh_type: input.sh_type,
        align: align.max(1),
    });
}

pub fn collect(
    script: &Sections,
    files: &[FileRef<'_>],
    inputs: impl Iterator<Item = (InputSpecId, InputSectionId, u64)>,
) {
    let Some(classes) = script.classes.as_deref() else {
        return;
    };
    let mut ranks = Vec::new();
    for class in classes.values() {
        class.clear_header();
        ranks.extend(class.inputs.iter().map(|input| (input.rank, class)));
    }
    ranks.sort_unstable_by_key(|&(rank, _)| rank);
    for (rank, section, align) in inputs {
        if let Ok(index) = ranks.binary_search_by_key(&rank, |&(rank, _)| rank) {
            add(ranks[index].1, files, section, align);
        }
    }
    // Merge fragments have their own layout stream rather than contributions.
    // Class membership still follows the same first matching script selector.
    for (file_index, file) in files.iter().enumerate() {
        for (section, input) in file.sections.iter().enumerate() {
            if input.sh_flags & (SHF_MERGE | SHF_EXCLUDE) != SHF_MERGE {
                continue;
            }
            if let Some(bald_script_sections::Place::Into { rank, .. }) = script.place(
                file.origin.source(file.name),
                file.section_name(input),
                input.sh_flags,
            ) && let Ok(index) = ranks.binary_search_by_key(&rank, |&(rank, _)| rank)
            {
                add(
                    ranks[index].1,
                    files,
                    InputSectionId::from_usize_unchecked(file_index, section),
                    input.sh_addralign,
                );
            }
        }
    }
}

pub fn header(script: &Sections, output: &[u8]) -> Option<Header> {
    let mut result: Option<Header> = None;
    for class in script
        .classes
        .as_deref()?
        .values()
        .filter(|class| class.outputs.iter().any(|name| name.as_bytes() == output))
    {
        if let Some(header) = class.header() {
            match result.as_mut() {
                Some(current) => current.merge(header),
                None => result = Some(header),
            }
        }
    }
    result
}
