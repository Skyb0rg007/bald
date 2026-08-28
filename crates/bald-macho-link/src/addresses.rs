use super::{
    Def, FxHashMap, Imports, MachoObject, MachoOpts, OutSec, Placement, Result, final_addr,
    out_sec_number,
};

use bald_macho_link_synthetics::{OBJC_STUB_SIZE, SyntheticSections};
use bald_macho_names::{NameId, NameTable};

pub(super) struct AddressRequest<'a> {
    pub opts: &'a MachoOpts<'a>,
    pub dylib: bool,
    pub out_secs: &'a [OutSec],
    pub placements: &'a [Vec<Option<Placement>>],
    pub objects: &'a [MachoObject<'a>],
    pub text_out: &'a [usize],
    pub data_out: &'a [usize],
    pub synthetic: &'a SyntheticSections,
    pub names: &'a NameTable,
    pub stub_names: &'a [NameId],
    pub objc_stub_names: &'a [NameId],
    pub got_names: &'a [NameId],
    pub local_got_names: &'a [NameId],
    pub tlvp_names: &'a [NameId],
    pub stub_size: usize,
    pub import_all: rustc_hash::FxHashSet<NameId>,
    pub alias_common_targets: FxHashMap<NameId, NameId>,
    pub globals: &'a mut FxHashMap<NameId, Def>,
}

pub(super) struct ResolvedAddresses {
    pub imports: Imports,
    pub common_symbols: Vec<(NameId, u64, u8)>,
    pub section_order: Vec<usize>,
    pub entry: u64,
    pub stubs: u64,
    pub objc_stubs: u64,
    pub local_got: u64,
    pub tlvp: u64,
}

pub(super) fn resolve(request: AddressRequest<'_>) -> Result<ResolvedAddresses> {
    let AddressRequest {
        opts,
        dylib,
        out_secs,
        placements,
        objects,
        text_out,
        data_out,
        synthetic,
        names,
        stub_names,
        objc_stub_names,
        got_names,
        local_got_names,
        tlvp_names,
        stub_size,
        import_all,
        alias_common_targets,
        globals,
    } = request;
    let stubs = synthetic
        .stubs
        .map(|index| out_secs[index].addr)
        .unwrap_or(0);
    let objc_stubs = synthetic
        .objc_stubs
        .map(|index| out_secs[index].addr + synthetic.objc_stubs_base)
        .unwrap_or(0);
    let got = synthetic.got.map(|index| out_secs[index].addr).unwrap_or(0);
    let mut imports = Imports::default();
    for (index, name) in stub_names.iter().enumerate() {
        imports
            .stub
            .insert(*name, stubs + (index * stub_size) as u64);
    }
    for (index, name) in objc_stub_names.iter().enumerate() {
        imports
            .objc_stub
            .insert(*name, objc_stubs + (index * OBJC_STUB_SIZE) as u64);
    }
    for (index, name) in got_names.iter().enumerate() {
        imports.got.insert(*name, got + (index * 8) as u64);
    }
    let local_got = got + (got_names.len() * 8) as u64;
    for (index, name) in local_got_names.iter().enumerate() {
        imports
            .local_got
            .insert(*name, local_got + (index * 8) as u64);
    }
    let tlvp = synthetic
        .tlvp
        .map(|index| out_secs[index].addr)
        .unwrap_or(0);
    for (index, name) in tlvp_names.iter().enumerate() {
        imports.tlv.insert(*name, tlvp + (index * 8) as u64);
    }
    imports.names = import_all;
    let section_order = text_out.iter().chain(data_out).copied().collect::<Vec<_>>();
    let mut common_symbols = Vec::new();
    if let Some(section) = synthetic.common {
        let base = out_secs[section].addr;
        let section_number = out_sec_number(&section_order, section) as u8;
        for &(name, offset) in &synthetic.common_layout {
            let address = base + offset;
            globals.insert(name, Def::Common { addr: address });
            common_symbols.push((name, address, section_number));
        }
    }
    for (alias, target) in alias_common_targets {
        let Some(Def::Common { addr }) = globals.get(&target).copied() else {
            unreachable!("resolved common alias has no allocated target")
        };
        globals.insert(alias, Def::Common { addr });
    }
    let entry = if dylib {
        0
    } else {
        let candidates = [
            format!("_{}", opts.entry),
            "_main".to_string(),
            opts.entry.to_string(),
            "main".to_string(),
        ];
        let definition = candidates
            .iter()
            .find_map(|candidate| {
                names
                    .find(candidate.as_bytes())
                    .and_then(|name| globals.get(&name))
            })
            .copied()
            .ok_or_else(|| anyhow::anyhow!("entry symbol `{}` (or _main) not found", opts.entry))?;
        final_addr(out_secs, placements, objects, definition)
    };
    Ok(ResolvedAddresses {
        imports,
        common_symbols,
        section_order,
        entry,
        stubs,
        objc_stubs,
        local_got,
        tlvp,
    })
}
