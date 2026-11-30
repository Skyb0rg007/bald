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
    let arch = bald_elf_types::Arch::from_machine(object.e_machine);
    sites.retain(|site| {
        let relocation = object.relas_for(site.section().index()).unwrap().at(site.relocation().index());
        // Absolute IE operands name the GOT slot and still need load bias.
        if arch.is_some_and(|arch| bald_reloc::got_address_site(arch, relocation.rtype())) {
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
