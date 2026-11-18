//! Absolute words aimed at thread-local storage that need no dynamic record.
use bald_input_types::{FileRef, SectionRelocationId};
use bald_resolve_types::{Definition, Resolution};

/// Drop `file`'s absolute words whose target is a non-interposable TLS
/// symbol: their offsets are written statically, with no dynamic relocation.
pub fn retain(
    files: &[FileRef],
    resolution: &Resolution,
    global_flags: &[u8],
    file: usize,
    sites: &mut Vec<SectionRelocationId>,
) {
    let object = files[file];
    sites.retain(|site| {
        let relocation = object.relas_for(site.section().index()).unwrap().at(site.relocation().index());
        // i386 IE names the GOT slot's address, not the TLS offset held in
        // that slot. Its address field still needs the image's load bias.
        if object.e_machine == bald_elf_types::EM_386 && relocation.rtype() == bald_elf_types::R_386_TLS_IE {
            return true;
        }
        let symbol = relocation.sym() as usize;
        let tls = if symbol < object.first_global {
            object.symbols[symbol].sym_type() == bald_elf_types::STT_TLS
        } else {
            let global = resolution.file_globals[file][symbol - object.first_global];
            let resolved = &resolution.globals[global.index()];
            // Resolution marks every global with an STT_TLS definition; the
            // rest (nearly every absolute word) need neither scattered read.
            resolved.tls & bald_resolve_types::TLS_REFERENCE != 0
                && global_flags[global.index()] & bald_reloc_scan::GF_INTERPOSABLE == 0
                && matches!(resolved.def, Definition::Section(origin)
                    if files[origin.file.index()].symbols[origin.sym.index()].sym_type() == bald_elf_types::STT_TLS)
        };
        !tls
    });
}
