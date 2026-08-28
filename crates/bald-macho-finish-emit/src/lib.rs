//! Emit Mach-O symbol/linkedit tables, load commands, UUID, signature, and file.

use anyhow::Result;
use bald_macho::INDIRECT_SYMBOL_LOCAL;
use bald_macho_commands::{
    CommandHeader, CommandInputs, CommandLinkedit, CommandSegments, write_header_and_commands,
};
use bald_macho_core::{Arch, Def, MachoOpts, OutSec, Placement, SegOut, align_u32, align_up};
use bald_macho_finish_dyld::DyldBlobs;
use bald_macho_input::{MachoDylib, MachoObject};
use bald_macho_link_util::{find_uuid_field, image_digest, write_executable};
use bald_macho_map::{MapInputs, render_map};
use bald_macho_names::{NameId, NameTable, ObjectNames};
use bald_macho_write::{BuiltSymtab, SymtabInputs, build_symtab};
use rustc_hash::FxHashMap;
use std::path::Path;

pub struct EmitContext<'a> {
    pub output: &'a Path,
    pub options: &'a MachoOpts<'a>,
    pub objects: &'a [MachoObject<'a>],
    pub dylibs: &'a [MachoDylib],
    pub placements: &'a [Vec<Option<Placement>>],
    pub names: &'a NameTable,
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
}

pub struct EmitSymbols<'a> {
    pub dyld: DyldBlobs,
    pub common: &'a [(NameId, u64, u8)],
    pub local_got_names: &'a [NameId],
    pub tlvp_names: &'a [NameId],
    pub tlvp_imports: &'a [(usize, NameId)],
    pub stub_names: &'a [NameId],
    pub got_names: &'a [NameId],
    pub tlvp_section: Option<usize>,
    pub stubs_section: Option<usize>,
    pub got_section: Option<usize>,
}

pub struct EmitImage {
    pub output: Vec<u8>,
    pub sections: Vec<OutSec>,
    pub text_sections: Vec<usize>,
    pub data_sections: Vec<usize>,
    pub section_order: Vec<usize>,
    pub data_segments: Vec<SegOut>,
    pub entry_addr: u64,
    pub text_filesize: u64,
    pub text_vmsize: u64,
    pub data_vmaddr: u64,
    pub data_vmsize: u64,
    pub linkedit_fileoff: u64,
}

pub struct EmitConfig {
    pub arch: Arch,
    pub dylib: bool,
    pub dynamic_executable: bool,
    pub base: u64,
    pub page: u64,
    pub chained: bool,
    pub install_name: String,
    pub sizeofcmds: u32,
    pub bundle: bool,
    pub weak_dylibs: Vec<bool>,
}

pub struct EmitInput<'a> {
    pub context: EmitContext<'a>,
    pub symbols: EmitSymbols<'a>,
    pub image: EmitImage,
    pub config: EmitConfig,
}

pub fn emit(input: EmitInput<'_>, phase: &mut dyn FnMut(&str)) -> Result<()> {
    let EmitInput {
        context:
            EmitContext {
                output,
                options,
                objects,
                dylibs,
                placements,
                names,
                object_names,
                globals,
            },
        symbols:
            EmitSymbols {
                dyld,
                common,
                local_got_names,
                tlvp_names,
                tlvp_imports,
                stub_names,
                got_names,
                tlvp_section,
                stubs_section,
                got_section,
            },
        image:
            EmitImage {
                output: mut image,
                mut sections,
                text_sections,
                data_sections,
                section_order,
                data_segments,
                entry_addr,
                text_filesize,
                text_vmsize,
                data_vmaddr,
                data_vmsize,
                linkedit_fileoff,
            },
        config:
            EmitConfig {
                arch,
                dylib,
                dynamic_executable,
                base,
                page,
                chained,
                install_name,
                sizeofcmds,
                bundle,
                weak_dylibs,
            },
    } = input;
    let DyldBlobs {
        rebase,
        bind,
        export,
        chained: chained_fixups,
        function_starts,
        import_symbols,
        import_ordinals,
    } = dyld;

    let BuiltSymtab {
        nlists,
        strtab,
        import_index,
        nlocal,
        ndef,
    } = build_symtab(&SymtabInputs {
        out_secs: &sections,
        sec_order: &section_order,
        placements,
        objects,
        names,
        object_names,
        common_syms: common,
        import_syms: &import_symbols,
        import_ordinal: &import_ordinals,
        globals,
        dylib,
        base,
        discard_locals: options.discard_locals,
        debug_map: !options.strip_debug,
        exported: options.exported_symbols,
        unexported: options.unexported_symbols,
        aliases: options.aliases,
    });

    if let Some(path) = options.map_file {
        let map = render_map(&MapInputs {
            output,
            arch,
            objects,
            dylibs,
            out_secs: &sections,
            sec_order: &section_order,
            placements,
            names,
            common_syms: common,
        });
        std::fs::write(path, map).map_err(|error| {
            anyhow::anyhow!("cannot write map file {}: {error}", path.display())
        })?;
    }
    phase("macho-symtab");

    let indirect = build_indirect_symbols(IndirectInputs {
        import_index: &import_index,
        stub_names,
        got_names,
        local_got_names,
        tlvp_names,
        tlvp_imports,
        stubs_section,
        got_section,
        tlvp_section,
    });
    assign_indirect_starts(
        &mut sections,
        stubs_section,
        got_section,
        tlvp_section,
        stub_names.len(),
        got_names.len() + local_got_names.len(),
    );

    let symbol_bytes: &[u8] = bytemuck::cast_slice(&nlists);
    let indirect_bytes: &[u8] = bytemuck::cast_slice(&indirect);
    let payload = LinkeditPayload {
        rebase: &rebase,
        bind: &bind,
        chained: &chained_fixups,
        export: &export,
        function_starts: &function_starts,
        symtab: symbol_bytes,
        indirect: indirect_bytes,
        strtab: &strtab,
    };
    let layout = LinkeditLayout::new(linkedit_fileoff, &payload, output);
    image.resize(layout.file_end as usize, 0);
    layout.write(&mut image, &payload);

    let linkedit_vmaddr = data_vmaddr + data_vmsize;
    let commands = CommandInputs {
        header: CommandHeader {
            flat_namespace: options.flat_namespace,
            compatibility_version: options.compatibility_version,
            current_version: options.current_version,
            platform_version: options.platform_version,
            dylib,
            dynamic_exe: dynamic_executable,
            install_name: &install_name,
            bundle,
            weak_dylibs,
            dylib_names: dylibs
                .iter()
                .map(|dylib| dylib.install_name.clone())
                .collect(),
            dylib_versions: dylibs
                .iter()
                .map(|dylib| (dylib.compatibility_version, dylib.current_version))
                .collect(),
            rpaths: options.rpaths.to_vec(),
            chained,
            cputype: arch.cputype(),
            cpusubtype: arch.cpusubtype(),
            arch,
        },
        segments: CommandSegments {
            sizeofcmds,
            text_vmsize,
            text_filesize,
            data_segs: data_segments,
            linkedit_fileoff,
            linkedit_vmaddr,
            linkedit_vmsize: align_up(layout.linkedit_size, page),
            linkedit_size: layout.linkedit_size,
            entry_addr,
            base,
            page,
        },
        linkedit: CommandLinkedit {
            rebase_off: layout.rebase,
            rebase_size: rebase.len() as u32,
            bind_off: layout.bind,
            bind_size: bind.len() as u32,
            export_off: layout.export,
            export_size: export.len() as u32,
            chained_off: layout.chained,
            chained_size: chained_fixups.len() as u32,
            func_starts_off: layout.function_starts,
            func_starts_size: function_starts.len() as u32,
            symoff: layout.symtab,
            nsyms: nlists.len() as u32,
            nlocal,
            ndef,
            nundef: import_symbols.len() as u32,
            indirect_off: layout.indirect,
            nindirect: indirect.len() as u32,
            stroff: layout.strtab,
            strsize: strtab.len() as u32,
            code_sig_off: layout.code_signature,
            code_sig_size: layout.code_signature_size,
        },
    };
    write_header_and_commands(
        &mut image,
        &commands,
        &sections,
        &text_sections,
        &data_sections,
    );
    write_uuid(&mut image, layout.code_signature);
    phase("macho-commands");

    let signature = bald_macho_sign::build(
        &layout.signature_identifier,
        &image[..layout.code_signature as usize],
        layout.code_signature as u64,
        0,
        text_filesize,
        !dylib,
    );
    image[layout.code_signature as usize..][..signature.len()].copy_from_slice(&signature);
    phase("macho-sign");
    write_executable(output, &image)?;
    phase("macho-write");
    Ok(())
}

struct IndirectInputs<'a> {
    import_index: &'a FxHashMap<NameId, u32>,
    stub_names: &'a [NameId],
    got_names: &'a [NameId],
    local_got_names: &'a [NameId],
    tlvp_names: &'a [NameId],
    tlvp_imports: &'a [(usize, NameId)],
    stubs_section: Option<usize>,
    got_section: Option<usize>,
    tlvp_section: Option<usize>,
}

fn build_indirect_symbols(input: IndirectInputs<'_>) -> Vec<u32> {
    let IndirectInputs {
        import_index,
        stub_names,
        got_names,
        local_got_names,
        tlvp_names,
        tlvp_imports,
        stubs_section,
        got_section,
        tlvp_section,
    } = input;
    let mut indirect = Vec::new();
    if stubs_section.is_some() {
        indirect.extend(stub_names.iter().map(|name| import_index[name]));
    }
    if got_section.is_some() {
        indirect.extend(got_names.iter().map(|name| import_index[name]));
        indirect.extend(std::iter::repeat_n(
            INDIRECT_SYMBOL_LOCAL,
            local_got_names.len(),
        ));
    }
    if tlvp_section.is_some() {
        let imported: FxHashMap<usize, NameId> = tlvp_imports
            .iter()
            .map(|(index, name)| (*index, *name))
            .collect();
        for index in 0..tlvp_names.len() {
            match imported.get(&index).and_then(|name| import_index.get(name)) {
                Some(&symbol) => indirect.push(symbol),
                None => indirect.push(INDIRECT_SYMBOL_LOCAL),
            }
        }
    }
    indirect
}

fn assign_indirect_starts(
    sections: &mut [OutSec],
    stubs: Option<usize>,
    got: Option<usize>,
    tlvp: Option<usize>,
    stub_count: usize,
    got_count: usize,
) {
    let mut cursor = 0u32;
    if let Some(section) = stubs {
        sections[section].reserved1 = cursor;
        cursor += stub_count as u32;
    }
    if let Some(section) = got {
        sections[section].reserved1 = cursor;
        cursor += got_count as u32;
    }
    if let Some(section) = tlvp {
        sections[section].reserved1 = cursor;
    }
}

struct LinkeditLayout {
    rebase: u32,
    bind: u32,
    chained: u32,
    export: u32,
    function_starts: u32,
    symtab: u32,
    indirect: u32,
    strtab: u32,
    code_signature: u32,
    code_signature_size: u32,
    linkedit_size: u64,
    file_end: u64,
    signature_identifier: String,
}

struct LinkeditPayload<'a> {
    rebase: &'a [u8],
    bind: &'a [u8],
    chained: &'a [u8],
    export: &'a [u8],
    function_starts: &'a [u8],
    symtab: &'a [u8],
    indirect: &'a [u8],
    strtab: &'a [u8],
}

impl LinkeditLayout {
    fn new(fileoff: u64, payload: &LinkeditPayload<'_>, output: &Path) -> Self {
        let LinkeditPayload {
            rebase,
            bind,
            chained,
            export,
            function_starts,
            symtab,
            indirect,
            strtab,
        } = payload;
        let rebase_offset = fileoff as u32;
        let bind_offset = rebase_offset + rebase.len() as u32;
        let chained_offset = bind_offset + bind.len() as u32;
        let export_offset = chained_offset + chained.len() as u32;
        let function_starts_offset = export_offset + export.len() as u32;
        let symtab_offset = function_starts_offset + function_starts.len() as u32;
        let indirect_offset = symtab_offset + symtab.len() as u32;
        let strtab_offset = indirect_offset + indirect.len() as u32;
        let signature_identifier = output
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("a.out")
            .to_string();
        let code_signature = align_u32(strtab_offset + strtab.len() as u32, 16);
        let slots = bald_macho_sign::n_code_slots(code_signature as u64);
        let code_signature_size =
            bald_macho_sign::signature_size(&signature_identifier, slots) as u32;
        let file_end = code_signature as u64 + code_signature_size as u64;
        Self {
            rebase: rebase_offset,
            bind: bind_offset,
            chained: chained_offset,
            export: export_offset,
            function_starts: function_starts_offset,
            symtab: symtab_offset,
            indirect: indirect_offset,
            strtab: strtab_offset,
            code_signature,
            code_signature_size,
            linkedit_size: file_end - fileoff,
            file_end,
            signature_identifier,
        }
    }

    fn write(&self, output: &mut [u8], payload: &LinkeditPayload<'_>) {
        let LinkeditPayload {
            rebase,
            bind,
            chained,
            export,
            function_starts,
            symtab,
            indirect,
            strtab,
        } = payload;
        for (offset, bytes) in [
            (self.rebase, rebase),
            (self.bind, bind),
            (self.chained, chained),
            (self.export, export),
            (self.function_starts, function_starts),
            (self.symtab, symtab),
            (self.indirect, indirect),
            (self.strtab, strtab),
        ] {
            output[offset as usize..][..bytes.len()].copy_from_slice(bytes);
        }
    }
}

fn write_uuid(output: &mut [u8], code_signature: u32) {
    let Some(offset) = find_uuid_field(output) else {
        return;
    };
    let digest = image_digest(&output[..code_signature as usize]);
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&digest[..16]);
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    output[offset..offset + 16].copy_from_slice(&uuid);
}
