//! The Mach-O link driver: lays out segments/sections, gathers
//! imports, rebases, and bind records, and writes executables and dylibs.

mod addresses;
mod image;

use anyhow::Result;
use rustc_hash::FxHashMap;
use std::path::Path;

use bald_macho_commands::out_sec_number;
use bald_macho_discover::{Discovery, DiscoveryInputs, discover};
use bald_macho_finish::{
    FinishConfig, FinishContext, FinishFixups, FinishImage, FinishInput, finish,
};
use bald_macho_input::{MachoDylib, MachoObject};
use bald_macho_layout::{ImageLayout, LayoutRequest, layout as layout_image};
use bald_macho_prepare::{Prepared, prepare};

use bald_macho_core::{
    Arch, Def, Imports, MachoOpts, OutSec, Placement, align_up, write_objc_stub, write_stub,
    write32,
};
use bald_macho_reloc_target::final_addr;

use addresses::AddressRequest;
use bald_macho_link_synthetics::SyntheticRequest;
use image::{BuiltImage, ImageRequest};

pub fn link(
    output: &Path,
    opts: &MachoOpts,
    objects: Vec<MachoObject>,
    dylibs: Vec<MachoDylib>,
    weak_dylibs: &[bool],
    phase: &mut dyn FnMut(&str),
) -> Result<()> {
    let Prepared {
        arch,
        page,
        stub_size,
        bundle,
        dylib,
        dynamic_exe,
        base,
        has_dyld,
        weak_dylib,
        import_ordinal,
        flat_ok,
        objects,
        dylibs,
        folds,
        live,
        mut out_secs,
        placements,
        globals: owned_globals,
        commons: owned_commons,
        alias_common_targets: owned_alias_common_targets,
        weak_imports,
    } = prepare(opts, objects, dylibs, weak_dylibs, phase)?;
    let mut globals: FxHashMap<&[u8], Def> = owned_globals
        .iter()
        .map(|(name, &definition)| (name.as_slice(), definition))
        .collect();
    let commons: FxHashMap<&[u8], (u64, u32)> = owned_commons
        .iter()
        .map(|(name, &shape)| (name.as_slice(), shape))
        .collect();
    let alias_common_targets: FxHashMap<&[u8], &[u8]> = owned_alias_common_targets
        .iter()
        .map(|(alias, target)| (alias.as_slice(), target.as_slice()))
        .collect();
    let Discovery {
        stub_names,
        objc_stub_names,
        got_names,
        import_all,
        local_got_names,
        local_got_def,
        pers_names,
        pers_idx,
        cu_entry_count,
        cu_lsda_count,
        tlvp_names,
        tlvp_local,
    } = discover(DiscoveryInputs {
        arch,
        has_dyld,
        objects: &objects,
        live: live.as_deref(),
        globals: &globals,
        commons: &commons,
        import_ordinal: &import_ordinal,
        flat_ok,
    });
    let synthetic = bald_macho_link_synthetics::add(SyntheticRequest {
        opts,
        out_secs: &mut out_secs,
        tlvp_names: &tlvp_names,
        objc_stub_names: &objc_stub_names,
        stub_names: &stub_names,
        got_names: &got_names,
        local_got_names: &local_got_names,
        commons: &commons,
        stub_size,
        cu_entry_count,
        cu_lsda_count,
        personality_count: pers_names.len(),
    });
    let ImageLayout {
        text_out,
        data_out,
        install_name,
        sizeofcmds,
        arm64e,
        chained,
        text_vmsize,
        text_filesize,
        data_vmaddr,
        data_vmsize,
        data_fileoff,
        data_segs,
        linkedit_fileoff,
    } = layout_image(LayoutRequest {
        output,
        opts,
        objects: &objects,
        dylibs: &dylibs,
        out_secs: &mut out_secs,
        arch,
        page,
        base,
        dylib,
        bundle,
        dynamic_exe,
        has_dyld,
    });
    let addresses = addresses::resolve(AddressRequest {
        opts,
        dylib,
        out_secs: &out_secs,
        placements: &placements,
        objects: &objects,
        text_out: &text_out,
        data_out: &data_out,
        synthetic: &synthetic,
        stub_names: &stub_names,
        objc_stub_names: &objc_stub_names,
        got_names: &got_names,
        local_got_names: &local_got_names,
        tlvp_names: &tlvp_names,
        stub_size,
        import_all,
        alias_common_targets,
        globals: &mut globals,
    })?;
    let BuiltImage {
        output: image,
        out_secs,
        imports,
        common_symbols,
        section_order,
        entry,
        local_got_rebases,
        tlvp_rebases,
        tlvp_imports,
    } = image::build(ImageRequest {
        arch,
        page,
        base,
        opts,
        objects: &objects,
        placements: &placements,
        globals: &globals,
        import_ordinal: &import_ordinal,
        flat_ok,
        synthetic: &synthetic,
        stub_names: &stub_names,
        objc_stub_names: &objc_stub_names,
        got_names: &got_names,
        local_got_names: &local_got_names,
        local_got_def: &local_got_def,
        tlvp_names: &tlvp_names,
        tlvp_local: &tlvp_local,
        stub_size,
        linkedit_fileoff,
        out_secs,
        addresses,
    })?;
    phase("macho-layout");
    finish(FinishInput {
        context: FinishContext {
            output,
            opts,
            phase,
            objects: &objects,
            dylibs: &dylibs,
            placements: &placements,
            folds: &folds,
            globals: &globals,
            import_ordinal: &import_ordinal,
            weak_imports: &weak_imports,
            local_got_names: &local_got_names,
            tlvp_names: &tlvp_names,
            pers_idx: &pers_idx,
            stub_names: &stub_names,
            got_names: &got_names,
        },
        config: FinishConfig {
            arch,
            dylib,
            dynamic_exe,
            has_dyld,
            base,
            page,
            arm64e,
            chained,
            flat_ok,
            install_name,
            sizeofcmds,
            bundle,
            weak_dylib,
        },
        fixups: FinishFixups {
            imports,
            common_syms: common_symbols,
            local_got_rebases,
            tlvp_rebases,
            tlvp_imports,
            tlvp_sec: synthetic.tlvp,
            unwind_sec: synthetic.unwind,
            stubs_sec: synthetic.stubs,
            got_sec: synthetic.got,
            got_addr: synthetic.got.map(|index| out_secs[index].addr).unwrap_or(0),
            tlvp_addr: synthetic
                .tlvp
                .map(|index| out_secs[index].addr)
                .unwrap_or(0),
        },
        image: FinishImage {
            out: image,
            out_secs,
            text_out,
            data_out,
            sec_order: section_order,
            entry_addr: entry,
            text_filesize,
            text_vmsize,
            data_fileoff,
            data_vmaddr,
            data_vmsize,
            data_segs,
            linkedit_fileoff,
        },
    })
}
