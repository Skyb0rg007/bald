//! Lazy lookup of a discarded input section's surviving output placement.
use bald_elf_types::SHF_GROUP;
use bald_input_types::{FileId, FileRef, InputSectionId, SectionId};
use bald_layout_placement::{DROPPED, Placement};
use rustc_hash::FxHashMap;

#[derive(Default)]
pub struct Survivors<'link> {
    twins: Option<FxHashMap<InputSectionId, InputSectionId>>,
    names: Option<FxHashMap<&'link [u8], (u32, u64)>>,
}
impl<'link> Survivors<'link> {
    pub fn find(
        &mut self,
        files: &[FileRef<'link>],
        placements: &[&mut [Placement]],
        fi: usize,
        target: SectionId,
    ) -> Option<(u32, u64)> {
        let object = files[fi];
        let section = &object.sections[target.index()];
        if section.sh_flags & SHF_GROUP != 0
            || object.section_name(section).starts_with(b".gnu.linkonce.")
        {
            let twins = self.twins.get_or_insert_with(|| {
                crate::twins(
                    false,
                    files,
                    |_, _| true,
                    |file, section| {
                        placements[file]
                            .get(section)
                            .is_none_or(|p| p.out_sec == DROPPED)
                    },
                )
            });
            let twin = twins.get(&InputSectionId::new(
                FileId::from_usize_unchecked(fi),
                target,
            ))?;
            let p = placements[twin.file().index()][twin.section().index()];
            return Some((p.out_sec.output_section()?.get(), p.offset));
        }
        let names = self.names.get_or_insert_with(|| {
            let mut names = FxHashMap::default();
            for (file, object) in files.iter().enumerate() {
                for (section, p) in placements[file].iter().enumerate() {
                    if let Some(output) = p.out_sec.output_section() {
                        names
                            .entry(object.section_name(&object.sections[section]))
                            .or_insert((output.get(), p.offset));
                    }
                }
            }
            names
        });
        names.get(object.section_name(section)).copied()
    }
}
