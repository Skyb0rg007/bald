//! Semantic atom graph proof; ICF also depends on contents.
use bald_macho_input::MachoObject;
use bald_macho_types::CPU_TYPE_ARM64;
use bald_relink_reuse::Key;
pub fn key(objects: &[MachoObject<'_>], policy: &[u8], contents: bool) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"macho-atom-graph-v5");
    key.bytes(policy);
    key.word(u64::from(contents));
    key.word(objects.len() as u64);
    for object in objects {
        let arm64 = object.cputype == CPU_TYPE_ARM64;
        key.bytes(object.name.as_bytes());
        key.word(object.cputype as u64);
        key.word(object.cpusubtype as u64);
        key.word(object.flags as u64);
        key.bytes(bytemuck::cast_slice(&object.symbols));
        for (index, symbol) in object.symbols.iter().enumerate() {
            key.bytes(object.sym_name(symbol));
            key.word(object.sym_sect[index].index() as u64);
        }
        key.word(object.sections.len() as u64);
        for section in &object.sections {
            key.bytes(section.segname.as_bytes());
            key.bytes(section.sectname.as_bytes());
            key.word(section.addr);
            key.word(section.size);
            key.word(section.align_pow2 as u64);
            key.word(section.alignment_offset);
            key.word(section.flags as u64);
            key.bytes(bytemuck::cast_slice(&section.relocs));
            if contents || matches!(section.sectname.as_str(), "__eh_frame" | "__compact_unwind") {
                key.bytes(object.section_bytes(section));
            } else if !section.relocs.is_empty() {
                // Mach-O stores pointer addends in the body. A body edit
                // may change the extra literal atom reached by an otherwise
                // identical relocation. Prove those edges without hashing
                // unrelated instruction/data bytes into the GC key.
                for index in 0..section.relocs.len() {
                    if bald_macho_reloc_target::liveness::has_implicit_addend(
                        arm64,
                        section.relocs[index].r_type(),
                    ) && let Some(target) = bald_macho_reloc_target::liveness::additional_target(
                        object, section, index, 0,
                    ) {
                        key.word(index as u64);
                        key.word(target.index() as u64);
                    }
                }
                key.word(u64::MAX);
            }
        }
    }
    key.finish()
}
