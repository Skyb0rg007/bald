//! Capture final static data placements and their structural fingerprint.
use bald_input_cache_state::CacheRecorder;
use bald_input_cache_types::SectionCopyRecord;
use bald_input_types::{FileRef, InputSectionId, SectionId};
use bald_layout_types::Layout;
use bald_relink_lazy_layout::{Capture, Pending};

#[inline]
pub fn capture<'a>(
    cache: CacheRecorder<'a>,
    files: &[FileRef<'a>],
    layout: &Layout<'a>,
    image: &[u8],
    final_image: bool,
) {
    if final_image
        && layout.metadata.build_id.is_none()
        && let Some(capture) = cache.read().cold_layout()
    {
        record(capture, files, layout, image);
    }
}
#[cold]
fn record<'a>(capture: &Capture<'a>, files: &[FileRef<'a>], layout: &Layout<'a>, image: &[u8]) {
    if !bald_relink_lazy_layout::shape::static_image(image) {
        return;
    }
    for (index, object) in files.iter().enumerate() {
        let Some(view) = bald_elf64_view::Elf64View::parse(object.data).ok() else {
            continue;
        };
        let Some(placements) = layout.sections.placements.get(index) else {
            continue;
        };
        let mut jobs = Vec::new();
        for (section, p) in placements.iter().enumerate() {
            let Some(output) = p.out_sec.output_section() else {
                continue;
            };
            let Some(source) = view.section(section) else {
                continue;
            };
            let Some(name) = view.section_name(source) else {
                continue;
            };
            if !(name == b".data" || name.starts_with(b".data."))
                || source.section_type() != bald_elf_types::SHT_PROGBITS
                || source.flags() & (bald_elf_types::SHF_WRITE | bald_elf_types::SHF_ALLOC)
                    != bald_elf_types::SHF_WRITE | bald_elf_types::SHF_ALLOC
                || source.flags()
                    & (bald_elf_types::SHF_EXECINSTR
                        | bald_elf_types::SHF_MERGE
                        | bald_elf_types::SHF_TLS
                        | bald_elf_types::SHF_COMPRESSED)
                    != 0
                || source.size() == 0
                || layout
                    .relocations
                    .deletions
                    .total(InputSectionId::from_usize_unchecked(index, section))
                    != 0
            {
                continue;
            }
            let out = &layout.sections.outsecs[output];
            if let Some(offset) = out.offset.get().checked_add(p.offset) {
                jobs.push(SectionCopyRecord::new(
                    SectionId::from_usize_unchecked(section),
                    offset,
                    source.size(),
                ));
            }
        }
        if !jobs.is_empty() {
            capture.record(Pending {
                path: object.name,
                data: object.data,
                jobs,
            });
        }
    }
}
