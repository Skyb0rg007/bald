//! `-z rewrite-endbr`: replace the landing pad at the start of every global
//! function nothing can reach through an indirect branch with a NOP.
//!
//! IBT and BTI make an indirect branch fault unless it lands on `endbr64` or
//! `bti c`, so a compiler puts one at the head of every global function. A
//! function whose address is never taken — no reference other than a direct
//! call, not exported, not the entry point — does not need it, and leaving it
//! is an extra valid target for an attacker. The pass runs over the written
//! image and only when asked for, so an ordinary link pays nothing.

use anyhow::{Result, bail};
use rayon::prelude::*;

use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, STB_LOCAL, STT_FUNC, STT_SECTION};
use bald_input_types::{FileRef, SectionId};
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::Placement;
use bald_resolve_types::{Definition, Resolution};

const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];
const NOPL: [u8; 4] = [0x0f, 0x1f, 0x40, 0x00];
const BTI_C: [u8; 4] = [0x5f, 0x24, 0x03, 0xd5];
const NOP_A64: [u8; 4] = [0x1f, 0x20, 0x03, 0xd5];

#[derive(Clone, Copy)]
pub struct EndbrLayout<'a, 'link> {
    arch: Arch,
    incremental: bool,
    global_flags: &'a [u8],
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    outsecs: &'a [OutputSection],
    placements: &'a [&'link mut [Placement]],
    /// Globals whose address leaves the image: exported symbols.
    keep_globals: &'a [bald_input_types::GlobalId],
    /// Addresses reached indirectly: entry, loader hooks and veneer targets.
    keep_addresses: &'a [u64],
}

/// The file offsets of the function heads something reaches by address,
/// sorted: every relocation except a direct call, plus what the loader, the
/// kernel or a veneer jumps to. Reads only the inputs and the layout, so it
/// runs while the image is being written.
#[derive(Default)]
pub struct References {
    pub kept: Vec<usize>,
    pub hard: Vec<usize>,
    pub owners: Vec<Vec<bald_elf_incr_endbr_codec::Reference>>,
}
fn referenced(layout: EndbrLayout<'_, '_>) -> References {
    let owners: Vec<_> = layout
        .files
        .par_iter()
        .enumerate()
        .map(|(file, object)| referenced_heads(layout, file, object))
        .collect();
    let mut hard = Vec::new();
    for &global in layout.keep_globals {
        if let Some(offset) = global_offset(layout, global) {
            hard.push(offset);
        }
    }
    for &address in layout.keep_addresses {
        if let Some(offset) = address_offset(layout.outsecs, address) {
            hard.push(offset);
        }
    }
    hard.par_sort_unstable();
    hard.dedup();
    let mut kept: Vec<usize> = owners
        .iter()
        .flatten()
        .filter(|r| !r.direct)
        .flat_map(|r| r.targets.iter().map(|&offset| offset as usize))
        .chain(hard.iter().copied())
        .collect();
    kept.par_sort_unstable();
    kept.dedup();
    References { kept, hard, owners }
}

/// Rewrite unreachable landing pads in `out`, the whole output image;
/// `kept` is what `referenced` found.
fn rewrite(
    out: &mut [u8],
    layout: EndbrLayout<'_, '_>,
    references: &References,
    cache: bald_input_cache_state::CacheRecorder<'_>,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Result<()> {
    let (pad, nop) = match layout.arch {
        Arch::X86_64 => (ENDBR64, NOPL),
        Arch::Aarch64 | Arch::Aarch64Be => (BTI_C, NOP_A64),
        _ => bail!("-z rewrite-endbr is supported only on x86-64 and aarch64"),
    };
    let kept = &references.kept;
    let image: &[u8] = out;
    // Every global function head that holds a landing pad nothing needs.
    let record = reuse.is_some();
    let potential = record && bald_input_cache_state::incremental_enabled(cache.read());
    let unique = record.then(|| unique_bindings(layout));
    let rows: Vec<_> = layout
        .files
        .par_iter()
        .enumerate()
        .map(|(file, object)| {
            let mut found = Vec::new();
            let mut source = record.then(|| {
                let (path, member) = object.origin.file_names(object.name);
                bald_elf_incr_endbr::Source {
                    path: path.to_owned(),
                    member: member.unwrap_or("").to_owned(),
                    data: object.data,
                    record: object.cache_record,
                    heads: Vec::with_capacity(object.symbols.len() - object.first_global),
                    references: references.owners[file].clone(),
                    bindings: (0..object.symbols.len())
                        .filter_map(|index| {
                            binding(
                                layout,
                                file,
                                object,
                                index,
                                unique.as_deref().unwrap_or(&[]),
                            )
                        })
                        .collect(),
                }
            });
            for index in object.first_global..object.symbols.len() {
                let symbol = &object.symbols[index];
                if symbol.sym_type() != STT_FUNC || symbol.binding() == STB_LOCAL {
                    continue;
                }
                let Some(section) = object.sym_real_section(index) else {
                    continue;
                };
                let Some(offset) = code_offset_min(
                    layout,
                    file,
                    Some(section),
                    symbol.st_value,
                    if potential { 0 } else { 4 },
                ) else {
                    continue;
                };
                let keep = kept.binary_search(&offset).is_ok();
                if keep && !record {
                    continue;
                }
                let Some(original) = image
                    .get(offset..offset + 4)
                    .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                else {
                    continue;
                };
                let enabled = symbol
                    .st_value
                    .checked_add(4)
                    .is_some_and(|end| end <= object.section_geometry(section.index()).0);
                let rewritten = !keep && enabled && original == pad;
                if let Some(source) = &mut source {
                    if !enabled {
                        let header = &object.sections[section.index()];
                        let grows = potential
                            && header.sh_size != 0
                            && symbol.st_value.checked_add(4).is_some_and(|end| {
                                end <= bald_input_types::incremental_slot_of(
                                    object.section_geometry(section.index()).0,
                                )
                            })
                            && object.section_name(header).starts_with(b".text")
                            && placed(layout, file, section.index()).is_some_and(|(out, off)| {
                                bald_layout_bin_names::incremental_pad_eligible(
                                    header.sh_type,
                                    header.sh_flags,
                                    &out.name,
                                ) && off
                                    .checked_add(symbol.st_value)
                                    .and_then(|at| at.checked_add(4))
                                    .is_some_and(|end| end <= out.size)
                            });
                        if !grows {
                            continue;
                        }
                    }
                    source.heads.push(bald_elf_incr_endbr_codec::Head {
                        offset: offset as u64,
                        section: section.index() as u32,
                        value: symbol.st_value,
                        rewritten,
                        complete: enabled,
                        baseline: bald_elf_incr_cet_state::Target {
                            count: 0,
                            hard: false,
                            raw: false,
                        },
                    });
                } else if rewritten {
                    found.push(offset);
                }
            }
            (found, source)
        })
        .collect();
    let mut sources = Vec::new();
    for (found, source) in rows {
        for offset in found {
            out[offset..offset + 4].copy_from_slice(&nop);
        }
        if let Some(source) = source {
            for head in source.heads.iter().filter(|head| head.rewritten) {
                let at = head.offset as usize;
                out[at..at + 4].copy_from_slice(&nop);
            }
            sources.push(source);
        }
    }
    if record && let Some(session) = reuse {
        let mut targets = std::collections::BTreeMap::new();
        for source in &sources {
            for head in &source.heads {
                let at = head.offset as usize;
                let raw = head.complete
                    && (out.get(at..at + 4) == Some(pad.as_slice()) || head.rewritten);
                let target = bald_elf_incr_cet_state::Target {
                    count: 0,
                    hard: references.hard.binary_search(&at).is_ok(),
                    raw,
                };
                targets
                    .entry(head.offset)
                    .and_modify(|row: &mut bald_elf_incr_cet_state::Target| {
                        row.raw |= target.raw;
                        row.hard |= target.hard;
                    })
                    .or_insert(target);
            }
        }
        for source in &mut sources {
            for reference in &mut source.references {
                reference.targets.retain(|at| targets.contains_key(at));
            }
            source.references.retain(|r| !r.targets.is_empty());
            for reference in source.references.iter().filter(|r| !r.direct) {
                for at in reference.targets.iter() {
                    let row = targets.get_mut(at).unwrap();
                    row.count = row
                        .count
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("landing-pad reference count overflow"))?;
                }
            }
        }
        let mut owners = std::collections::BTreeMap::<u64, Vec<u32>>::new();
        for source in &mut sources {
            let owner = (source.heads.len() > 8)
                .then(|| source.record.and_then(|r| u32::try_from(r.index()).ok()))
                .flatten();
            for head in &mut source.heads {
                head.baseline = targets[&head.offset];
                if let Some(owner) = owner {
                    owners.entry(head.offset).or_default().push(owner);
                }
            }
        }
        let mut items = Vec::new();
        for (at, row) in targets {
            let mut owners = owners.remove(&at).unwrap_or_default();
            owners.sort_unstable();
            owners.dedup();
            let record = bald_elf_incr_cet_state::Record {
                current: row,
                baseline: row,
                owners,
            };
            items.push((
                bald_elf_incr_cet_state::key(at),
                record
                    .encode()
                    .ok_or_else(|| anyhow::anyhow!("invalid landing-pad owner facts"))?,
            ));
        }
        items.push((
            bald_elf_incr_cet_state::OVERRIDES_KEY,
            bald_elf_incr_cet_state::empty_overrides(),
        ));
        items.push((
            bald_elf_incr_cet_state::COVERAGE_KEY,
            bald_elf_incr_cet_state::COVERAGE.to_vec(),
        ));
        session.stage_state_items(items);
    }
    if record {
        bald_elf_incr_endbr::record(cache, sources, reuse);
    }
    Ok(())
}

fn referenced_heads(
    layout: EndbrLayout<'_, '_>,
    file: usize,
    object: &FileRef<'_>,
) -> Vec<bald_elf_incr_endbr_codec::Reference> {
    let mut heads = Vec::new();
    for (section, header) in object.sections.iter().enumerate() {
        if header.sh_flags & SHF_ALLOC == 0 || placed(layout, file, section).is_none() {
            continue;
        }
        let Ok(relocations) = object.relas_for(section) else {
            continue;
        };
        for (ordinal, relocation) in relocations.iter().enumerate() {
            let mut targets = [None; 2];
            let index = relocation.sym() as usize;
            let Some(symbol) = object.symbols.get(index) else {
                continue;
            };
            if symbol.sym_type() == STT_SECTION {
                // A section-relative reference names its target by addend;
                // a PC-relative one is biased by the field's size.
                let target = object.sym_real_section(index);
                for (i, bias) in [0, 4].into_iter().enumerate() {
                    let value = (relocation.r_addend + bias) as u64;
                    targets[i] = code_offset_min(layout, file, target, value, 0);
                }
            } else if index >= object.first_global {
                let global = layout.resolution.file_globals[file][index - object.first_global];
                targets[0] = global_offset(layout, global);
            } else {
                targets[0] = code_offset_min(
                    layout,
                    file,
                    object.sym_real_section(index),
                    symbol.st_value,
                    0,
                );
            }
            let mut values = [0; 2];
            let mut n = 0;
            for target in targets.into_iter().flatten() {
                values[n] = target as u64;
                n += 1;
            }
            if n != 0 {
                heads.push(bald_elf_incr_endbr_codec::Reference {
                    section: section as u32,
                    ordinal: ordinal as u32,
                    targets: bald_elf_incr_endbr_codec::Targets::from_slice(&values[..n])
                        .expect("two heads"),
                    plain: plain_target(layout, file, object, index),
                    executable: header.sh_flags & SHF_EXECINSTR != 0,
                    direct: bald_elf_incr_endbr::references::direct(
                        layout.arch,
                        relocation.rtype(),
                        header.sh_flags & SHF_EXECINSTR != 0,
                    ),
                });
            }
        }
    }
    heads
}

fn global_offset(layout: EndbrLayout<'_, '_>, global: bald_input_types::GlobalId) -> Option<usize> {
    let Definition::Section(target) = layout.resolution.globals[global.index()].def else {
        return None;
    };
    let file = target.file.index();
    let object = &layout.files[file];
    let index = target.sym.index();
    code_offset_min(
        layout,
        file,
        object.sym_real_section(index),
        object.symbols[index].st_value,
        0,
    )
}

fn placed<'a>(
    layout: EndbrLayout<'a, '_>,
    file: usize,
    section: usize,
) -> Option<(&'a OutputSection, u64)> {
    let placement = layout.placements.get(file)?.get(section)?;
    let output = &layout.outsecs[placement.out_sec.output_section()?.index()];
    Some((output, placement.offset))
}

#[inline]
fn code_offset_min(
    layout: EndbrLayout<'_, '_>,
    file: usize,
    section: Option<SectionId>,
    value: u64,
    minimum: u64,
) -> Option<usize> {
    let section = section?.index();
    let header = layout.files[file].sections.get(section)?;
    if header.sh_flags & SHF_EXECINSTR == 0 {
        return None;
    }
    let (output, offset) = placed(layout, file, section)?;
    let size = layout.files[file].section_geometry(section).0;
    if value.checked_add(minimum)? > size
        && (minimum != 0
            || !layout.incremental
            || size == 0
            || !bald_layout_bin_names::incremental_pad_eligible(
                header.sh_type,
                header.sh_flags,
                &output.name,
            )
            || value.checked_add(4)? > bald_input_types::incremental_slot_of(size))
    {
        return None;
    }
    // Only executable output sections: the build-id digest may already
    // have taken any other bytes (see `bald_output_image_edits`).
    if output.is_nobits() || output.flags & SHF_EXECINSTR == 0 {
        return None;
    }
    usize::try_from(output.offset + offset + value).ok()
}

fn address_offset(outsecs: &[OutputSection], address: u64) -> Option<usize> {
    outsecs
        .iter()
        .find(|section| {
            section.flags & SHF_EXECINSTR != 0
                && !section.is_nobits()
                && (section.addr..section.addr + section.size).contains(&address)
        })
        .and_then(|section| usize::try_from(section.offset + address - section.addr).ok())
}

/// What the pass keeps in a finished link: see `referenced`.
pub fn referenced_in<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: &bald_layout_types::Layout<'link>,
) -> References {
    let mut keep_globals = Vec::new();
    let mut keep_addresses = Vec::with_capacity(3 + layout.relocations.veneers.len());
    keep_addresses.push(layout.image.entry_addr);
    if let Some(dynamic) = &layout.dynamic.info {
        keep_globals.extend_from_slice(&dynamic.metadata.dynsyms);
        for id in [dynamic.layout.init_symbol, dynamic.layout.fini_symbol]
            .into_iter()
            .flatten()
        {
            // Script and absolute hooks need not name an input symbol.
            keep_addresses.push(resolution.globals[id.index()].value.resolved_value());
        }
    }
    keep_addresses.extend(
        layout
            .relocations
            .veneers
            .iter()
            // A BTI pad's target carries its tag in the low bits.
            .map(|veneer| veneer.target & !3),
    );
    referenced(EndbrLayout {
        keep_globals: &keep_globals,
        keep_addresses: &keep_addresses,
        ..view(files, resolution, layout)
    })
}

/// Run the pass over a finished link's image, keeping `kept`.
pub fn rewrite_image<'link>(
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: &bald_layout_types::Layout<'link>,
    references: &References,
    cache: bald_input_cache_state::CacheRecorder<'_>,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Result<()> {
    rewrite(
        out,
        view(files, resolution, layout),
        references,
        cache,
        reuse,
    )
}

fn view<'a, 'link>(
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    layout: &'a bald_layout_types::Layout<'link>,
) -> EndbrLayout<'a, 'link> {
    EndbrLayout {
        arch: layout.target.arch,
        incremental: layout.image.incremental,
        global_flags: &layout.relocations.global_flags,
        files,
        resolution,
        outsecs: &layout.sections.outsecs,
        placements: &layout.sections.placements,
        keep_globals: &[],
        keep_addresses: &[],
    }
}

/// Selected binding, not input visibility, determines whether the PLT is bypassed.
fn plain_target(
    layout: EndbrLayout<'_, '_>,
    file: usize,
    object: &FileRef<'_>,
    index: usize,
) -> bool {
    use bald_reloc_scan::{
        GF_BASE_REL, GF_DYNAMIC, GF_IFUNC, GF_INTERPOSABLE, GF_RELAXABLE, GF_UNDEFINED_WEAK,
    };
    if index < object.first_global {
        return object.symbols.get(index).is_some_and(|symbol| {
            symbol.sym_type() != bald_elf_types::STT_GNU_IFUNC
                && !symbol.is_undef()
                && !symbol.is_abs()
                && object.sym_real_section(index).is_some()
        });
    }
    let global = layout.resolution.file_globals[file][index - object.first_global];
    layout
        .global_flags
        .get(global.index())
        .is_some_and(|&flags| {
            flags & (GF_RELAXABLE | GF_BASE_REL) == (GF_RELAXABLE | GF_BASE_REL)
                && flags & (GF_INTERPOSABLE | GF_DYNAMIC | GF_IFUNC | GF_UNDEFINED_WEAK) == 0
        })
}

/// The selected target, including globals the cold object does not yet use.
/// Only recorded incremental CET contexts pay for this owner-local directory.
fn binding(
    layout: EndbrLayout<'_, '_>,
    file: usize,
    object: &FileRef<'_>,
    index: usize,
    unique: &[bool],
) -> Option<bald_elf_incr_endbr_codec::Binding> {
    if layout.arch != Arch::X86_64
        || matches!(
            object.symbols[index].sym_type(),
            STT_SECTION | bald_elf_types::STT_TLS
        )
        || !plain_target(layout, file, object, index)
    {
        return None;
    }
    let address = if index >= object.first_global {
        let global = layout.resolution.file_globals[file][index - object.first_global];
        if !unique.get(global.index()).copied().unwrap_or(false) {
            return None;
        }
        let resolved = &layout.resolution.globals[global.index()];
        let Definition::Section(target) = resolved.def else {
            return None;
        };
        let selected = &layout.files[target.file.index()];
        let symbol = &selected.symbols[target.sym.index()];
        let (output, offset) = placed(
            layout,
            target.file.index(),
            selected.sym_real_section(target.sym.index())?.index(),
        )?;
        let address = output
            .addr
            .checked_add(offset)?
            .checked_add(symbol.st_value)?;
        if address != resolved.value.resolved_value() {
            return None;
        }
        address
    } else {
        let symbol = &object.symbols[index];
        if object.sections[object.sym_real_section(index)?.index()].sh_flags
            & bald_elf_types::SHF_TLS
            != 0
        {
            return None;
        }
        let (output, offset) = placed(layout, file, object.sym_real_section(index)?.index())?;
        output
            .addr
            .checked_add(offset)?
            .checked_add(symbol.st_value)?
    };
    Some(bald_elf_incr_endbr_codec::Binding {
        index: u32::try_from(index).ok()?,
        address,
    })
}

/// A numeric retarget admits a unique selected strong or weak section source.
/// Multiple providers and COMMON/ABS sources need their own election proof.
/// Count once at cold recording, never by scanning unrelated patch inputs.
fn unique_bindings(layout: EndbrLayout<'_, '_>) -> Vec<bool> {
    let mut counts = vec![0u8; layout.resolution.globals.len()];
    for (file, object) in layout.files.iter().enumerate() {
        for (offset, symbol) in object.symbols[object.first_global..].iter().enumerate() {
            if symbol.is_undef() || symbol.binding() == STB_LOCAL {
                continue;
            }
            let global = layout.resolution.file_globals[file][offset];
            counts[global.index()] = counts[global.index()].saturating_add(1).min(2);
        }
    }
    layout
        .resolution
        .globals
        .iter()
        .enumerate()
        .map(|(index, global)| {
            if counts[index] != 1 {
                return false;
            }
            let Definition::Section(target) = global.def else {
                return false;
            };
            let object = &layout.files[target.file.index()];
            let symbol = &object.symbols[target.sym.index()];
            matches!(
                symbol.binding(),
                bald_elf_types::STB_GLOBAL | bald_elf_types::STB_WEAK
            ) && !matches!(
                symbol.sym_type(),
                bald_elf_types::STT_TLS | bald_elf_types::STT_GNU_IFUNC | STT_SECTION
            ) && object
                .sym_real_section(target.sym.index())
                .is_some_and(|section| {
                    object.sections[section.index()].sh_flags & bald_elf_types::SHF_TLS == 0
                })
        })
        .collect()
}
