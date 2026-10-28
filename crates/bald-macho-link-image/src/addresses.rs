use anyhow::Result;
use bald_macho_commands::out_sec_number;
use bald_macho_core::{Def, Imports, OutSec};
use bald_macho_input::MachoObject;
use bald_macho_link_synthetics::common::Symbol as CommonSymbol;
use bald_macho_reloc_target::final_addr;
use rustc_hash::FxHashMap;

use bald_macho_ids::{InputSymbolId, OutputSectionId};
use bald_macho_link_synthetics::SyntheticSections;
use bald_macho_names::{NameId, NameTable, diagnostic_symbol};

pub struct AddressRequest<'a> {
    pub options: AddressOptions<'a>,
    pub image: AddressImage<'a>,
    pub imports: AddressImports<'a>,
    pub symbols: AddressSymbols<'a>,
    pub section_order: (&'a [OutputSectionId], &'a [OutputSectionId]),
}

pub struct AddressOptions<'a> {
    pub dylib: bool,
    pub static_executable: bool,
    pub entry: &'a str,
    pub demangle: bool,
    pub stub_size: usize,
}

pub struct AddressImage<'a> {
    pub out_secs: &'a [OutSec],
    pub placements: &'a bald_macho_core::MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub synthetic: &'a SyntheticSections,
}

pub struct AddressImports<'a> {
    pub stub_names: &'a [NameId],
    pub objc_stub_names: &'a [NameId],
    pub got_names: &'a [NameId],
    pub local_got_names: &'a [NameId],
    /// The non-external symbol each local GOT slot is for.
    pub local_got_owner: &'a [Option<InputSymbolId>],
    pub tlvp_names: &'a [NameId],
    pub tlvp_owner: &'a [Option<InputSymbolId>],
    pub all: rustc_hash::FxHashSet<NameId>,
}

pub struct AddressSymbols<'a> {
    pub names: &'a NameTable<'a>,
    pub alias_common_targets: FxHashMap<NameId, NameId>,
    pub section_boundaries: &'a bald_macho_link_synthetics::boundaries::Boundaries,
    /// Each segment's name, address and size, for `segment$` bounds.
    pub segments: &'a [(&'a str, u64, u64)],
    pub globals: &'a mut FxHashMap<NameId, Def>,
}

pub struct ResolvedAddresses {
    pub imports: Imports,
    pub common_symbols: Vec<CommonSymbol>,
    pub section_order: Vec<OutputSectionId>,
    pub entry: u64,
    pub stubs: u64,
    pub local_got: u64,
    pub tlvp: u64,
}

/// The address of an optional synthetic section, or 0.
pub fn section_addr(out_secs: &[OutSec], section: Option<OutputSectionId>) -> u64 {
    section.map_or(0, |index| out_secs[index.index()].addr)
}

pub fn resolve(request: AddressRequest<'_>) -> Result<ResolvedAddresses> {
    let AddressRequest {
        options:
            AddressOptions {
                dylib,
                static_executable,
                entry,
                demangle,
                stub_size,
            },
        image:
            AddressImage {
                out_secs,
                placements,
                objects,
                synthetic,
            },
        imports:
            AddressImports {
                stub_names,
                objc_stub_names,
                got_names,
                local_got_names,
                local_got_owner,
                tlvp_names,
                tlvp_owner,
                all: import_all,
            },
        symbols:
            AddressSymbols {
                names,
                alias_common_targets,
                section_boundaries,
                segments,
                globals,
            },
        section_order: (text_out, data_out),
    } = request;
    let stubs = section_addr(out_secs, synthetic.stubs);
    let objc_stubs = synthetic
        .objc_stubs
        .map(|index| out_secs[index.index()].addr + synthetic.objc_stubs_base)
        .unwrap_or(0);
    let got = section_addr(out_secs, synthetic.got);
    let mut imports = Imports::default();
    for (index, name) in stub_names.iter().enumerate() {
        let address = stubs + (index * stub_size) as u64;
        imports.stub.insert(*name, address);
        // Every stub of a name the image itself defines is a weak call.
        if !import_all.contains(name) {
            imports.weak_stub.insert(*name, address);
        }
    }
    for (index, name) in objc_stub_names.iter().enumerate() {
        imports.objc_stub.insert(
            *name,
            objc_stubs + (index * synthetic.objc_stub_size) as u64,
        );
    }
    for (index, name) in got_names.iter().enumerate() {
        imports.got.insert(*name, got + (index * 8) as u64);
    }
    let local_got = got + (got_names.len() * 8) as u64;
    for (index, (name, owner)) in local_got_names.iter().zip(local_got_owner).enumerate() {
        let slot = local_got + (index * 8) as u64;
        match owner {
            Some(symbol) => imports.local_got_symbol.insert(*symbol, slot),
            None => imports.local_got.insert(*name, slot),
        };
    }
    let tlvp = section_addr(out_secs, synthetic.tlvp);
    for (index, (name, owner)) in tlvp_names.iter().zip(tlvp_owner).enumerate() {
        let slot = tlvp + (index * 8) as u64;
        match owner {
            Some(symbol) => imports.tlv_symbol.insert(*symbol, slot),
            None => imports.tlv.insert(*name, slot),
        };
    }
    imports.names = import_all;
    let section_order = text_out.iter().chain(data_out).copied().collect::<Vec<_>>();
    let mut common_symbols = Vec::new();
    if let Some(section) = synthetic.common {
        let base = out_secs[section.index()].addr;
        // nlist's n_sect is a byte: refuse, as the symbol-table writer does,
        // rather than name another section.
        let section_number = u8::try_from(out_sec_number(&section_order, section))
            .map_err(|_| anyhow::anyhow!("Mach-O section number exceeds u8"))?;
        for &(name, offset, private, object) in &synthetic.common_layout {
            let address = base + offset;
            globals.insert(name, Def::Common { addr: address });
            common_symbols.push(CommonSymbol {
                object,
                name,
                address,
                section: section_number,
                private,
            });
        }
    }
    for (alias, target) in alias_common_targets {
        let Some(Def::Common { addr }) = globals.get(&target).copied() else {
            unreachable!("resolved common alias has no allocated target")
        };
        globals.insert(alias, Def::Common { addr });
    }
    bald_macho_link_synthetics::boundaries::resolve(
        section_boundaries,
        out_secs,
        segments,
        globals,
    )?;
    let entry = if dylib {
        0
    } else {
        let candidates = bald_macho_core::entry_candidates(entry, static_executable);
        candidates
            .iter()
            .find_map(|candidate| {
                let name = names.find(candidate.as_bytes())?;
                globals
                    .get(&name)
                    .map(|&definition| final_addr(out_secs, placements, objects, definition))
                    .or_else(|| imports.stub.get(&name).copied())
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "entry symbol `{}` not found",
                    diagnostic_symbol(candidates[0].as_bytes(), demangle)
                )
            })?
    };
    Ok(ResolvedAddresses {
        imports,
        common_symbols,
        section_order,
        entry,
        stubs,
        local_got,
        tlvp,
    })
}
