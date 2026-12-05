pub mod static_ifunc;

use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS, SHT_REL, SHT_RELA};
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileRef, GlobalId};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::OutSecs;
use bald_layout_types::{GlobalSet, IPLT_ENTRY_SIZE, IfuncSections, IpltTable};
use bald_reloc_scan::GF_BASE_REL;
use bald_resolve_types::Resolution;

/// Which relocation table an IFUNC's `IRELATIVE` record goes in.
#[derive(Clone, Copy)]
pub struct IfuncRouting {
    pub in_jmprel: bool,
    pub in_rela_dyn: bool,
}

impl IfuncRouting {
    /// `has_plt`: the image has PLT entries, and so the `.got.plt` that
    /// DT_JMPREL comes with; without them the records go in `.rel[a].dyn`,
    /// which a loader always reads. LLD keeps them there on every target
    /// (its `relaIplt` is `.rela.dyn`) unless Android packing is on.
    pub fn new(
        has_dynamic_info: bool,
        (shared, has_dsos, has_plt): (bool, bool, bool),
        arch: Arch,
        (lld, android): (bool, bool),
    ) -> Self {
        // ARM's loader resolves nothing but JUMP_SLOT and TLS_DESC lazily,
        // glibc's LoongArch loader accepts only JUMP_SLOT in the lazily bound
        // table ("unexpected PLT reloc type 0x0c"), and its PowerPC ones bind
        // JMPREL by index without reading it, so their IRELATIVE records
        // always ride in `.rel[a].dyn`, where GNU ld puts them.
        let loader_present = has_dynamic_info && (android || shared || has_dsos);
        // SPARC's loader rewrites `.plt` at start-up whenever JMPREL is
        // present, which it would do to a `.plt` that does not exist.
        let jmprel = loader_present
            && (android
                || has_plt
                    && !lld
                    && !matches!(arch, Arch::Arm | Arch::ArmBe | Arch::Sparc64 | Arch::Ppc32)
                    && !arch.is_ppc64()
                    && !arch.is_loongarch());
        Self { in_jmprel: jmprel, in_rela_dyn: has_dynamic_info && !jmprel }
    }
}

#[expect(clippy::wildcard_enum_match_arm)]
#[expect(
    clippy::too_many_arguments,
    reason = "IFUNC routing depends independently on output personality and script placement."
)]
pub fn configure_ifunc_sections(
    outsecs: &mut OutSecs,
    iplt: &IpltTable,
    routing: IfuncRouting,
    arch: Arch,
    lld: bool,
    retpoline: bool,
    ibt: bool,
    pac: bool,
    replacing_script: bool,
) -> Option<IfuncSections> {
    if iplt.keys.is_empty() {
        return None;
    }

    let count = iplt.keys.len() as u64;
    let word = arch.word_size();
    let rel_bytes = arch.reloc_entry_size();
    // GNU PowerPC64 scripts place `.iplt` with loader-filled data, even inside
    // RELRO. Its executable IFUNC stubs belong with `.text.*`, separately
    // from the regular PLT's `.glink` payload and its independent sizing.
    let script_iplt = arch.is_ppc64() && !lld || replacing_script && matches!(arch, Arch::Ppc64 | Arch::Ppc64Be);
    let name = if script_iplt { b".text.iplt".as_slice() } else { b".iplt".as_slice() };
    let flags = SHF_ALLOC | SHF_EXECINSTR | if lld && arch.is_aarch64() { 0x2000_0000 } else { 0 };
    let iplt_section = outsecs.get_payload_sec(name, flags, SHT_PROGBITS);
    outsecs.secs[iplt_section].flags |= flags;

    // ppc64 has an address stub and two call stubs per IFUNC.
    outsecs.secs[iplt_section].size = match arch {
        Arch::Ppc64 | Arch::Ppc64Be => bald_elf_ppc64::iplt_size(count),
        Arch::Ppc64V1 => bald_elf_ppc64::v1_iplt_size(count),
        // SPARC's canonical stubs call bodies placed after them.
        Arch::Sparc64 => bald_elf_sparc64::iplt_size(count),
        Arch::Ppc32 => count * bald_elf_ppc32::PLT_ENTRY_SIZE,
        Arch::Aarch64 | Arch::Aarch64Be if pac => count * 24,
        // `-z retpolineplt`: the stubs jump to a thunk after them.
        Arch::X86_64 | Arch::X86 if retpoline => count * IPLT_ENTRY_SIZE + bald_x86_retpoline::IPLT_THUNK_SIZE,
        _ => count * IPLT_ENTRY_SIZE,
    };

    outsecs.secs[iplt_section].set_generated_alignment(16);
    let slots = if script_iplt { b".iplt".as_slice() } else { b".igot".as_slice() };
    let igot_section = outsecs.get_payload_sec(slots, SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    outsecs.secs[igot_section].flags |= SHF_ALLOC | SHF_WRITE;

    // An ELFv1 slot is a function descriptor, which the loader fills.
    let slot = match arch {
        Arch::Ppc64V1 => bald_elf_ppc64::V1_DESCRIPTOR,
        _ => word,
    };
    outsecs.secs[igot_section].size = count * slot;
    outsecs.secs[igot_section].set_generated_alignment(word);

    let rela_iplt = if routing.in_jmprel || routing.in_rela_dyn {
        None
    } else {
        let (name, section_type) =
            if arch.uses_rela() { (b".rela.iplt".as_slice(), SHT_RELA) } else { (b".rel.iplt".as_slice(), SHT_REL) };
        let section_index = outsecs.get_sec(name, SHF_ALLOC, section_type);

        outsecs.secs[section_index].size = count * rel_bytes;
        outsecs.secs[section_index].set_generated_alignment(word);
        Some(section_index)
    };
    Some(IfuncSections {
        iplt: iplt_section,
        igot: igot_section,
        rela_iplt,
        in_rela_dyn: routing.in_rela_dyn,
        retpoline: retpoline && matches!(arch, Arch::X86_64 | Arch::X86),
        ibt: ibt && matches!(arch, Arch::X86_64 | Arch::X86),
        pac: pac && arch.is_aarch64(),
    })
}

pub fn configure_got_section(
    outsecs: &mut OutSecs,
    got: &GotTable,
    resolution: &Resolution,
    (toc_base, gnu_x86): (bool, bool),
    force: bool,
) -> Option<OutputSectionId> {
    // ppc64 code names `.TOC.` (`.got` + 0x8000) wherever it sets up r2, and
    // TOC-relative references reach from there, so a link with either has a
    // GOT. GNU ld and lld make it writable even in a static executable,
    // where RELRO then covers it.
    let toc = toc_base || resolution.lookup(b".TOC.").is_some();
    if got.entries.is_empty() && resolution.lookup(b"_GLOBAL_OFFSET_TABLE_").is_none() && !toc && !force {
        return None;
    }
    let flags = SHF_ALLOC | SHF_WRITE;
    let index = outsecs.get_payload_sec(b".got", flags, SHT_PROGBITS);
    let section = &mut outsecs.secs[index];
    section.flags |= flags;
    // A script's `.got` that `*.got` made the COMMON home is NOBITS; the
    // GOT's slots are file contents.
    if section.sh_type == SHT_NOBITS {
        section.sh_type = SHT_PROGBITS;
    }
    let payload_alignment = got.word;
    section.size = got.size;
    if gnu_x86 && got.size != 0 {
        section.entsize = got.word;
    }
    section.set_generated_alignment(payload_alignment);
    Some(index)
}

/// Dynamic tags a PLT brings beyond the common four: ppc64's
/// `DT_PPC64_GLINK` (lazy binding needs it) and ELFv2's `DT_PPC64_OPT`,
/// ppc32's `DT_PPC_GOT`, AArch64's `DT_AARCH64_BTI_PLT` and `_PAC_PLT`.
#[expect(clippy::wildcard_enum_match_arm)]
pub const fn plt_tags(arch: Arch, pads: bool, pac: bool) -> u64 {
    match arch {
        Arch::Ppc64 | Arch::Ppc64Be => 2,
        Arch::Ppc64V1 | Arch::Ppc32 => 1,
        Arch::Aarch64 | Arch::Aarch64Be => pads as u64 + pac as u64,
        _ => 0,
    }
}

/// Count loader TLS records from the same GOT contributor set the writer visits.
pub fn count_tls_relocations(
    got: &GotTable,
    shared: bool,
    loader: bool,
    uses_dynsym: impl Fn(GotTarget) -> bool,
) -> u64 {
    if got.only_indexed_addresses() {
        return 0;
    }
    got.entries
        .iter()
        .map(|&(entry, _)| match entry {
            GotEntry::TpOff(target) | GotEntry::NegTpOff(target) => u64::from(uses_dynsym(target) || shared),
            GotEntry::TpOffAt(..) => {
                let target = got.tpoff_entry(entry).expect("interned TP offset").0;
                u64::from(shared || uses_dynsym(target))
            }
            GotEntry::DtpOff(_) | GotEntry::DtpOffAt(..) => {
                u64::from(got.dtpoff_entry(entry).is_some_and(|(target, _)| uses_dynsym(target)))
            }
            // A symbolic tls_index always needs both module and offset, even without PT_INTERP (the loader can be invoked directly).
            GotEntry::TlsIndex(target) if uses_dynsym(target) => 2,
            GotEntry::TlsIndex(_) => u64::from(loader),
            GotEntry::TlsLdIndex => u64::from(loader),
            GotEntry::TlsDesc(_) | GotEntry::AuthTlsDesc(_) => 1,
            GotEntry::Addr(_) | GotEntry::AddrAt(..) | GotEntry::AuthAddr(_) => 0,
        })
        .sum()
}

/// GAS emits an unused GOT symbol for TLS and GOT instructions even after
/// their relaxation. Its mere presence must not create an empty backend
/// section. Out-of-range relaxed loads get real slots in the reach pass and
/// repeat layout, so they do not require an empty placeholder here.
pub fn tls_only_empty_got(
    files: &[bald_input_types::FileRef<'_>],
    got: &GotTable,
    resolution: &Resolution<'_>,
    target: (Arch, bool),
    live: impl Fn(usize, usize) -> bool,
) -> anyhow::Result<bool> {
    use bald_elf_types::{
        R_386_GOTOFF, R_386_GOTPC, R_X86_64_GOTOFF64, R_X86_64_GOTPC32, R_X86_64_GOTPC64, R_X86_64_PLTOFF64,
    };
    if !matches!(target, (Arch::X86_64 | Arch::X86, true))
        || !got.entries.is_empty()
        || resolution.lookup(b"_GLOBAL_OFFSET_TABLE_").is_none()
    {
        return Ok(false);
    }
    for (fi, file) in files.iter().enumerate() {
        for (si, header) in file.sections.iter().enumerate() {
            if header.sh_flags & SHF_ALLOC == 0 || !live(fi, si) {
                continue;
            }
            for rela in file.relas_for(si)?.iter() {
                let uses_base = if target.0 == Arch::X86 {
                    matches!(rela.rtype(), R_386_GOTOFF | R_386_GOTPC)
                } else {
                    matches!(rela.rtype(), R_X86_64_GOTOFF64 | R_X86_64_GOTPC32 | R_X86_64_GOTPC64 | R_X86_64_PLTOFF64)
                };
                if uses_base
                    || file
                        .symbols
                        .get(rela.sym() as usize)
                        .is_some_and(|s| file.sym_name(s) == b"_GLOBAL_OFFSET_TABLE_")
                {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

pub fn count_got_relative_relocations(
    files: &[FileRef],
    glob_dat: Option<&[GlobalId]>,
    global_flags: &[u8],
    got: &GotTable,
    pic: bool,
) -> u64 {
    if !pic {
        return 0;
    }
    // Build membership once: large DSOs can have an import for every GOT slot.
    let loader_slots = glob_dat
        .filter(|imports| !imports.is_empty())
        .map(|imports| GlobalSet::from_slice(imports, global_flags.len()));
    let relative = |&(entry, _): &(GotEntry, u64)| {
        let Some((target, _)) = got.address_entry(entry) else {
            return false;
        };
        match target {
            GotTarget::Global(gidx) => {
                let loader_fills_slot = loader_slots.as_ref().is_some_and(|slots| slots.contains(&gidx));
                !loader_fills_slot && global_flags[gidx.index()] & GF_BASE_REL != 0
            }
            GotTarget::Local(file, symbol) => {
                let symbol = &files[file.index()].symbols[symbol.index()];
                !symbol.is_abs() && !symbol.is_undef()
            }
        }
    };
    // A Rust debug link has a slot for most of its globals (1.4M in Zed's).
    if got.entries.len() >= 1 << 16 {
        use rayon::prelude::*;
        return got.entries.par_iter().with_min_len(1 << 12).filter(|entry| relative(entry)).count() as u64;
    }
    got.entries.iter().filter(|entry| relative(entry)).count() as u64
}

/// GNU backend rules for fixed SHN_ABS assignments' address slots. Run only
/// after final preemption; the same flags feed counts, RELR and record writing.
pub fn keep_fixed_absolute_got(resolution: &Resolution<'_>, flags: &mut [u8], arch: Arch, lld: bool, relr: bool) {
    if resolution.absolute_assigned.is_empty()
        || lld
        || !(arch.is_loongarch() || arch.is_ppc64() || arch == Arch::Ppc32 || arch.is_aarch64() && relr)
    {
        return;
    }
    for &id in &resolution.absolute_assigned {
        // SHN_ABS provenance alone does not make ABSOLUTE(section_address)
        // invariant. Numeric CLI definitions are Absolute; script values need
        // the independent shifted-layout proof in fixed_assigned.
        if matches!(resolution.globals[id.index()].def, bald_resolve_types::Definition::Absolute { .. })
            || matches!(resolution.globals[id.index()].def, bald_resolve_types::Definition::LinkerDefined)
                && resolution.fixed_assigned.binary_search(&id).is_ok()
        {
            flags[id.index()] &= !GF_BASE_REL;
        }
    }
}

/// Addresses used by static words, independently of canonical dynsym values.
/// GNU i386's non-PIE PC32 references also bind pointer words to their PLT.
pub fn address_plts(
    (arch, fixed): (Arch, bool),
    metadata: Option<&bald_layout_types::DynamicMetadata>,
    imports: &bald_layout_dyn_select::ImportFlags,
) -> rustc_hash::FxHashMap<GlobalId, bald_layout_types::PltSlotId> {
    let mut addresses = bald_reloc::canonical_plts(arch, metadata);
    if arch == Arch::X86
        && fixed
        && let Some(info) = metadata.filter(|info| !info.lld && !info.shared)
    {
        for (&global, &slot) in &info.plt_map {
            if imports.contains_key(&global) && imports[&global].0 & bald_layout_dyn_select::RefFlags::PLT_ADDRESS != 0
            {
                addresses.insert(global, slot);
            }
        }
    }
    addresses
}

/// Ordinary IFUNC GOT slots keep short PPC32 offsets and ELFv1 descriptors.
/// Return (RELATIVE records replaced, local IRELATIVE records required).
pub fn count_ifunc_got_relocations(
    arch: Arch,
    files: &[FileRef],
    (flags, iplt): (&[u8], &IpltTable),
    got: &GotTable,
    imports: Option<&[GlobalId]>,
) -> (u64, u64) {
    let v1 = arch == Arch::Ppc64V1;
    if !v1 && (arch != Arch::Ppc32 || iplt.resolver_words.is_empty()) {
        return (0, 0);
    }
    let loader = (!v1).then(|| GlobalSet::from_slice(imports.unwrap_or_default(), flags.len()));
    let mut counts = (0, 0);
    for &(entry, _) in &got.entries {
        let Some((target, 0)) = got.address_entry(entry) else { continue };
        if !bald_reloc::ifunc_got_resolver(arch, files, (flags, iplt), target)
            || matches!(target, GotTarget::Global(id) if loader.as_ref().is_some_and(|set| set.contains(&id)))
        {
            continue;
        }
        let relative = v1
            || match target {
                GotTarget::Global(id) => flags[id.index()] & GF_BASE_REL != 0,
                GotTarget::Local(file, sym) => {
                    let sym = &files[file.index()].symbols[sym.index()];
                    !sym.is_abs() && !sym.is_undef()
                }
            };
        counts.0 += u64::from(relative);
        counts.1 += 1;
    }
    counts
}
