//! Read-only ELF header view of a completed layout.
use bald_layout_types::Layout;
use bald_output_patch::{DynamicHeaderSections, ElfHeaderLayout, RelroSegment};
pub fn of<'a>(layout: &'a Layout<'_>) -> ElfHeaderLayout<'a> {
    ElfHeaderLayout {
        paged: layout.image.paged,
        arch: layout.target.arch,
        output_machine: layout.target.output_machine,
        osabi: layout.target.osabi,
        lld: layout.target.lld,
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
                dynamic: (layout.sections.outsecs[dynamic.layout.dynamic_sec].size > 0)
                    .then_some(dynamic.layout.dynamic_sec),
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
        phdr: layout.image.phdr,
        relro: (layout.dynamic.relro_size > 0).then_some(RelroSegment {
            offset: layout.dynamic.relro_offset,
            addr: layout.dynamic.relro_addr,
            size: layout.dynamic.relro_size,
        }),
        gnu_property_sec: layout.metadata.gnu_property.as_ref().and_then(|_| {
            layout.sections.order.iter().copied().find(|section| {
                let output = &layout.sections.outsecs[*section];
                output.name.as_ref() == b".note.gnu.property"
                    && output.flags & bald_elf_types::SHF_ALLOC != 0
            })
        }),
        note_segments: &layout.image.note_segs,
        eh_hdr_sec: layout.synthetic.eh_hdr_sec,
        sframe_sec: layout.metadata.sframe.as_ref().map(|sframe| sframe.section),
        tls: layout.synthetic.tls,
        stack_exec: layout.image.stack_exec,
        s390_pgste: layout.image.s390_pgste,
        gnu_stack: layout.image.gnu_stack,
    }
}
