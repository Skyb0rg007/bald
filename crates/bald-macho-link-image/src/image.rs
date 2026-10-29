use anyhow::Result;
use anyhow::{Context, bail};
use bald_error::implementation::integer_context as int_context;
use bald_macho_core::{Arch, Def, Imports, OutSec, write_objc_stub, write_stub};
use bald_macho_input::MachoObject;
use bald_macho_link_synthetics::common::Symbol as CommonSymbol;
use bald_macho_reloc_target::final_addr;
use rustc_hash::FxHashMap;

use crate::addresses::ResolvedAddresses;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_macho_core::MachoPlacements;
use bald_macho_ids::{DylibOrdinal, InputSymbolId, OutputSectionId, TlvpSlotId};
use bald_macho_link_synthetics::{OBJC_STUB_SIZE_X86_64, SyntheticSections};
use bald_macho_names::{NameId, NameTable, diagnostic_symbol};

pub struct ImageRequest<'a> {
    pub options: ImageOptions<'a>,
    pub link: ImageLink<'a>,
    pub synthetics: ImageSynthetics<'a>,
    pub out_secs: Vec<OutSec>,
    pub addresses: ResolvedAddresses,
}

pub struct ImageOptions<'a> {
    pub arch: Arch,
    pub page: u64,
    pub init: Option<&'a str>,
    pub demangle: bool,
    pub sectcreate: &'a [(String, String, Vec<u8>)],
    pub stub_size: usize,
    pub linkedit_fileoff: u64,
    pub flat_ok: bool,
}

pub struct ImageLink<'a> {
    pub objects: &'a [MachoObject<'a>],
    pub placements: &'a MachoPlacements,
    pub names: &'a NameTable<'a>,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub import_ordinal: &'a FxHashMap<NameId, DylibOrdinal>,
}

pub struct ImageSynthetics<'a> {
    pub synthetic: &'a SyntheticSections,
    pub stub_names: &'a [NameId],
    pub objc_stub_names: &'a [NameId],
    pub objc_msg_send: Option<NameId>,
    pub got_names: &'a [NameId],
    pub local_got_names: &'a [NameId],
    pub local_got_def: &'a [Option<Def>],
    /// The non-external symbol each local GOT slot is for.
    pub local_got_owner: &'a [Option<InputSymbolId>],
    pub tlvp_names: &'a [NameId],
    pub tlvp_local: &'a [Option<Def>],
    pub tlvp_owner: &'a [Option<InputSymbolId>],
}

pub struct BuiltImage {
    // Input sections with relocations are initialized by finish's relocation
    // jobs; only relocation-free inputs and synthetic data are populated here.
    pub output: Vec<u8>,
    pub out_secs: Vec<OutSec>,
    pub imports: Imports,
    pub common_symbols: Vec<CommonSymbol>,
    pub section_order: Vec<OutputSectionId>,
    pub entry: u64,
    pub init_routine: Option<u64>,
    pub local_got_rebases: Vec<u64>,
    pub tlvp_rebases: Vec<(u64, u64)>,
    pub tlvp_imports: Vec<(TlvpSlotId, NameId)>,
}

struct LinkView<'a> {
    names: &'a NameTable<'a>,
    globals: &'a FxHashMap<NameId, Def>,
    placements: &'a MachoPlacements,
    objects: &'a [MachoObject<'a>],
    out_secs: &'a [OutSec],
}

impl LinkView<'_> {
    fn address(&self, definition: Def) -> u64 {
        final_addr(self.out_secs, self.placements, self.objects, definition)
    }

    /// What a slot holds the address of: a non-external symbol's own
    /// definition, else the name's resolved one, else the referencing
    /// object's.
    fn definition(
        &self,
        name: NameId,
        local: Option<Def>,
        owner: Option<InputSymbolId>,
    ) -> Option<Def> {
        if owner.is_some() {
            return local;
        }
        self.globals.get(&name).copied().or(local)
    }
}

pub fn build(request: ImageRequest<'_>) -> Result<BuiltImage> {
    let ImageRequest {
        options:
            ImageOptions {
                arch,
                page,
                init,
                demangle,
                sectcreate,
                stub_size,
                linkedit_fileoff,
                flat_ok,
            },
        link:
            ImageLink {
                objects,
                placements,
                names,
                globals,
                import_ordinal,
            },
        synthetics:
            ImageSynthetics {
                synthetic,
                stub_names,
                objc_stub_names,
                objc_msg_send,
                got_names,
                local_got_names,
                local_got_def,
                local_got_owner,
                tlvp_names,
                tlvp_local,
                tlvp_owner,
            },
        out_secs,
        addresses,
    } = request;
    // Parsing proved every input section's bytes lie in its file, so the
    // image is bounded by its inputs and synthetic tables. Its only hard
    // limit is the 32-bit file offset: large but valid images (a debug
    // browser framework, an incremental image with its reserves) may well
    // exceed any smaller "sanity" cap.
    u32::try_from(linkedit_fileoff)
        .map_err(|e| int_context(e, "Mach-O __LINKEDIT offset exceeds u32"))?;
    let mut output = vec![0u8; align_up(linkedit_fileoff, page) as usize];
    copy_sections(&mut output, objects, &out_secs);
    for (&(section, relative), (_, _, data)) in synthetic.sectcreate.iter().zip(sectcreate) {
        let section = &out_secs[section.index()];
        if section.zerofill {
            continue;
        }
        let offset = usize::try_from(
            u64::from(section.offset)
                .checked_add(relative)
                .context("created-section offset exceeds u64")?,
        )?;
        let end = offset
            .checked_add(data.len())
            .context("created-section size exceeds usize")?;
        output
            .get_mut(offset..end)
            .context("created-section bytes exceed output")?
            .copy_from_slice(data);
    }
    let linked = LinkView {
        names,
        globals,
        placements,
        objects,
        out_secs: &out_secs,
    };
    let init_routine = init_address(init, demangle, &linked)?;
    write_stubs(
        &mut output,
        arch,
        (synthetic.stubs, addresses.stubs),
        stub_size,
        stub_names,
        &addresses.imports,
        &out_secs,
    );
    let mut local_got_rebases = write_objc(
        &mut output,
        synthetic,
        objc_stub_names,
        objc_msg_send,
        names,
        &addresses.imports,
        &out_secs,
    )?;
    write_local_got(
        &mut output,
        synthetic.got,
        LocalGotEntries {
            imported_names: got_names,
            local_names: local_got_names,
            local_definitions: local_got_def,
            owners: local_got_owner,
        },
        addresses.local_got,
        &linked,
        &mut local_got_rebases,
    );
    let TlvpFixups {
        rebases: tlvp_rebases,
        imports: tlvp_imports,
    } = write_tlvp(
        &mut output,
        (synthetic.tlvp, addresses.tlvp),
        (tlvp_names, tlvp_local, tlvp_owner),
        (import_ordinal, flat_ok, demangle),
        &linked,
    )?;
    Ok(BuiltImage {
        output,
        out_secs,
        imports: addresses.imports,
        common_symbols: addresses.common_symbols,
        section_order: addresses.section_order,
        entry: addresses.entry,
        init_routine,
        local_got_rebases,
        tlvp_rebases,
        tlvp_imports,
    })
}

fn copy_sections(output: &mut [u8], objects: &[MachoObject], out_secs: &[OutSec]) {
    use rayon::prelude::*;
    let len = output.len();
    let shared = bald_parallel_write::SharedMut::new(output);
    let plans = objects.iter().find_map(|object| object.copy_hashes);
    if let Some(plans) = plans {
        let sources = out_secs
            .iter()
            .filter(|section| !section.zerofill)
            .flat_map(|section| &section.parts)
            .filter_map(|&(atom, _)| {
                let object = &objects[atom.object().index()];
                let section = &object.sections[atom.section().index()];
                section.relocs.is_empty().then(|| {
                    let bytes = object.section_bytes(section);
                    (bytes.as_ptr() as usize, bytes.len())
                })
            });
        plans.prepare(sources, true);
    }
    out_secs
        .par_iter()
        .filter(|output_section| !output_section.zerofill)
        .flat_map_iter(|output_section| {
            (output_section.parts.iter()).map(move |part| (output_section, part))
        })
        .for_each(|(output_section, &(atom, offset))| {
            let object = &objects[atom.object().index()];
            let section = &object.sections[atom.section().index()];
            // Relocated sections are copied by their relocation job, keeping
            // the freshly written bytes local to the worker that patches them.
            if !section.relocs.is_empty() {
                return;
            }
            let bytes = object.section_bytes(section);
            let destination = output_section.offset as usize + offset as usize;
            assert!(
                destination + bytes.len() <= len,
                "Mach-O section copy exceeds image"
            );
            // SAFETY: in range (checked above). Each part has its own aligned
            // range in its output section, folded atoms have no part, and
            // output sections do not overlap in the file.
            let output_offset = destination;
            let destination = unsafe {
                std::slice::from_raw_parts_mut(shared.as_mut_ptr().add(destination), bytes.len())
            };
            if !plans.is_some_and(|plans| plans.copy_deferred(bytes, destination, output_offset)) {
                destination.copy_from_slice(bytes);
            }
        });
}

fn init_address(
    init_name: Option<&str>,
    demangle: bool,
    linked: &LinkView<'_>,
) -> Result<Option<u64>> {
    let Some(name) = init_name else {
        return Ok(None);
    };
    let address = match linked
        .names
        .find(name.as_bytes())
        .and_then(|name| linked.globals.get(&name))
    {
        Some(&Def::Section { obj, sect, value }) => linked
            .placements
            .get(bald_macho_ids::AtomId::new(obj, sect))
            .map(|placement| {
                linked.out_secs[placement.out_sec.index()].addr
                    + placement.offset
                    + (value - linked.objects[obj.index()].sections[sect.index()].addr)
            }),
        Some(&Def::Common { addr }) => Some(addr),
        Some(&Def::Absolute { .. }) => bail!(
            "-init symbol `{}` is absolute, not code in this image",
            diagnostic_symbol(name.as_bytes(), demangle)
        ),
        None => None,
    };
    let Some(address) = address else {
        bail!(
            "-init symbol `{}` is not defined in this link",
            diagnostic_symbol(name.as_bytes(), demangle)
        );
    };
    // LC_ROUTINES_64 runs first with both classic and chained fixups. An
    // offset section would run after source pointer-array initializers.
    Ok(Some(address))
}

fn write_stubs(
    output: &mut [u8],
    arch: Arch,
    section_and_address: (Option<OutputSectionId>, u64),
    stub_size: usize,
    names: &[NameId],
    imports: &Imports,
    out_secs: &[OutSec],
) {
    let (section, stubs_address) = section_and_address;
    let Some(section) = section else {
        return;
    };
    let base_offset = out_secs[section.index()].offset as u64;
    for (index, name) in names.iter().enumerate() {
        let stub_address = stubs_address + (index * stub_size) as u64;
        // A call to a weak definition of this image indirects through its
        // local slot, which dyld re-points at the winning copy.
        let slot = imports
            .got
            .get(name)
            .or_else(|| imports.local_got.get(name))
            .copied()
            .expect("every Mach-O stub has a GOT slot");
        let field = (base_offset + (index * stub_size) as u64) as usize;
        write_stub(output, arch, field, stub_address, slot);
    }
}

fn write_objc(
    output: &mut [u8],
    synthetic: &SyntheticSections,
    names: &[NameId],
    objc_msg_send: Option<NameId>,
    name_table: &NameTable,
    imports: &Imports,
    out_secs: &[OutSec],
) -> Result<Vec<u64>> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let (Some(methname), Some(stubs), Some(selrefs)) = (
        synthetic.objc_methname,
        synthetic.objc_stubs,
        synthetic.objc_selrefs,
    ) else {
        bail!("Objective-C stubs are missing their synthetic sections");
    };
    let stubs_address = out_secs[stubs.index()].addr + synthetic.objc_stubs_base;
    let objc_msg_send = objc_msg_send.context("Objective-C stubs are missing _objc_msgSend")?;
    let msg_send_got = imports
        .got
        .get(&objc_msg_send)
        .or_else(|| imports.local_got.get(&objc_msg_send))
        .copied()
        .context("Objective-C stubs are missing the _objc_msgSend GOT slot")?;
    let mut rebases = Vec::with_capacity(names.len());
    let mut meth_offset = 0usize;
    for (index, &name) in names.iter().enumerate() {
        let selector = &name_table[name][b"_objc_msgSend$".len()..];
        let meth_field = out_secs[methname.index()].offset as usize
            + synthetic.objc_methname_base as usize
            + meth_offset;
        output[meth_field..meth_field + selector.len()].copy_from_slice(selector);
        let meth_address =
            out_secs[methname.index()].addr + synthetic.objc_methname_base + meth_offset as u64;
        let selref_address =
            out_secs[selrefs.index()].addr + synthetic.objc_selrefs_base + (index * 8) as u64;
        let selref_field = out_secs[selrefs.index()].offset as usize
            + synthetic.objc_selrefs_base as usize
            + index * 8;
        output[selref_field..selref_field + 8].copy_from_slice(&meth_address.to_le_bytes());
        rebases.push(selref_address);
        let stub_address = stubs_address + (index * synthetic.objc_stub_size) as u64;
        let stub_field = out_secs[stubs.index()].offset as usize
            + synthetic.objc_stubs_base as usize
            + index * synthetic.objc_stub_size;
        if synthetic.objc_stub_size == OBJC_STUB_SIZE_X86_64 {
            write_objc_stub_x86_64(
                &mut output[stub_field..stub_field + OBJC_STUB_SIZE_X86_64],
                stub_address,
                selref_address,
                msg_send_got,
            );
        } else {
            write_objc_stub(
                output,
                stub_field,
                stub_address,
                selref_address,
                msg_send_got,
            );
        }
        meth_offset += selector.len() + 1;
    }
    Ok(rebases)
}

/// An x86-64 selector stub, as ld64.lld writes it: load the selector
/// reference into %rsi, then jump through `_objc_msgSend`'s GOT slot.
pub fn write_objc_stub_x86_64(out: &mut [u8], stub: u64, selref: u64, msg_send_slot: u64) {
    out[..3].copy_from_slice(&[0x48, 0x8b, 0x35]);
    out[7..9].copy_from_slice(&[0xff, 0x25]);
    let rip_relative =
        |end: u64, target: u64| (target.wrapping_sub(stub + end) as u32).to_le_bytes();
    out[3..7].copy_from_slice(&rip_relative(7, selref));
    out[9..13].copy_from_slice(&rip_relative(13, msg_send_slot));
}

#[derive(Clone, Copy)]
struct LocalGotEntries<'a> {
    imported_names: &'a [NameId],
    local_names: &'a [NameId],
    local_definitions: &'a [Option<Def>],
    owners: &'a [Option<InputSymbolId>],
}

fn write_local_got(
    output: &mut [u8],
    section: Option<OutputSectionId>,
    entries: LocalGotEntries<'_>,
    local_base: u64,
    linked: &LinkView<'_>,
    rebases: &mut Vec<u64>,
) {
    let Some(section) = section else {
        return;
    };
    let base_offset =
        linked.out_secs[section.index()].offset as u64 + (entries.imported_names.len() * 8) as u64;
    for (index, name) in entries.local_names.iter().enumerate() {
        let Some(definition) = linked.definition(
            *name,
            entries.local_definitions[index],
            entries.owners[index],
        ) else {
            continue;
        };
        let address = linked.address(definition);
        let field = (base_offset + (index * 8) as u64) as usize;
        output[field..field + 8].copy_from_slice(&address.to_le_bytes());
        // An absolute value does not move with the image.
        if !matches!(definition, Def::Absolute { .. }) {
            rebases.push(local_base + (index * 8) as u64);
        }
    }
}

struct TlvpFixups {
    rebases: Vec<(u64, u64)>,
    imports: Vec<(TlvpSlotId, NameId)>,
}

fn write_tlvp(
    output: &mut [u8],
    section_and_address: (Option<OutputSectionId>, u64),
    names_and_definitions: (&[NameId], &[Option<Def>], &[Option<InputSymbolId>]),
    imports_and_mode: (&FxHashMap<NameId, DylibOrdinal>, bool, bool),
    linked: &LinkView<'_>,
) -> Result<TlvpFixups> {
    let (section, section_address) = section_and_address;
    let (names, local_definitions, owners) = names_and_definitions;
    let (import_ordinal, flat_ok, demangle) = imports_and_mode;
    let Some(section) = section else {
        return Ok(TlvpFixups {
            rebases: Vec::new(),
            imports: Vec::new(),
        });
    };
    let base_offset = linked.out_secs[section.index()].offset as u64;
    let mut rebases = Vec::new();
    let mut imports = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let field = (base_offset + (index * 8) as u64) as usize;
        if let Some(definition) = linked.definition(*name, local_definitions[index], owners[index])
        {
            let address = linked.address(definition);
            output[field..field + 8].copy_from_slice(&address.to_le_bytes());
            rebases.push((field as u64, section_address + (index * 8) as u64));
        } else if import_ordinal.contains_key(name) || flat_ok {
            imports.push((TlvpSlotId::from_usize_unchecked(index), *name));
        } else {
            // Neither defined nor imported: the slot would stay null and the
            // access would call through a null descriptor. ld64 and ld64.lld
            // report the name.
            bail!(
                "undefined symbol {}, referenced from a thread-local variable access",
                diagnostic_symbol(&linked.names[*name], demangle)
            );
        }
    }
    Ok(TlvpFixups { rebases, imports })
}
