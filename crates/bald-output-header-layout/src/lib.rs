//! Read-only ELF header view of a completed layout.
use bald_layout_types::Layout;
use bald_output_patch::{DynamicHeaderSections, ElfHeaderLayout, RelroSegment};
pub fn of<'a>(layout: &'a Layout<'_>) -> ElfHeaderLayout<'a> {
    ElfHeaderLayout {
        arch: layout.target.arch,
        gnu_osabi: layout.target.gnu_osabi,
        pie: layout.image.pie,
        gnu_pie_executable: layout.image.pie && !layout.dynamic.shared && !layout.target.lld,
        entry_addr: layout.image.entry_addr,
        e_flags: layout.target.e_flags,
        phnum: layout.image.phnum,
        spare_program_headers: layout.image.spare_program_headers,
        script_phdrs: layout.script.script_phdrs.as_deref(),
        dynamic: layout
            .dynamic
            .info
            .as_ref()
            .map(|dynamic| DynamicHeaderSections {
                interp: layout.synthetic.interp_phdr,
                dynamic: Some(dynamic.layout.dynamic_sec),
            })
            .or_else(|| {
                layout
                    .synthetic
                    .interp_phdr
                    .map(|interp| DynamicHeaderSections {
                        interp: Some(interp),
                        dynamic: None,
                    })
            }),
        base: layout.image.base,
        outsecs: &layout.sections.outsecs,
        segments: &layout.image.segments,
        load_align: layout.image.load_align,
        relro: (layout.dynamic.relro_size > 0).then_some(RelroSegment {
            offset: layout.dynamic.relro_offset,
            addr: layout.dynamic.relro_addr,
            size: layout.dynamic.relro_size,
        }),
        gnu_property_sec: layout
            .metadata
            .gnu_property
            .as_ref()
            .map(|metadata| metadata.section)
            .filter(|section| {
                layout.sections.order.contains(section)
                    && layout.sections.outsecs[section.index()].flags & bald_elf_types::SHF_ALLOC
                        != 0
            }),
        note_segments: &layout.image.note_segs,
        eh_hdr_sec: layout.synthetic.eh_hdr_sec,
        sframe_sec: layout.metadata.sframe.as_ref().map(|sframe| sframe.section),
        tls: layout.synthetic.tls,
        stack_exec: layout.image.stack_exec,
        gnu_stack: layout.image.gnu_stack,
    }
}
