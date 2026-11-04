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
        let symbol = object.relas_for(site.section().index()).unwrap().at(site.relocation().index()).sym() as usize;
        let tls = if symbol < object.first_global {
            object.symbols[symbol].sym_type() == bald_elf_types::STT_TLS
        } else {
            let global = resolution.file_globals[file][symbol - object.first_global];
            global_flags[global.index()] & bald_reloc_scan::GF_INTERPOSABLE == 0
                && matches!(resolution.globals[global.index()].def, Definition::Section(origin)
                    if files[origin.file.index()].symbols[origin.sym.index()].sym_type() == bald_elf_types::STT_TLS)
        };
        !tls
    });
}
