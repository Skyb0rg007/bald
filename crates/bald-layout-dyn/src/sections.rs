use bald_elf::{
    Arch, DF_TEXTREL, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_ANDROID_RELR, SHT_DYNAMIC,
    SHT_DYNSYM, SHT_GNU_HASH, SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_HASH,
    SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_RELR, SHT_STRTAB,
};
use bald_elf_arch_dynamic::{plt_entry_size, plt0_size};
use bald_layout_dyn_got::IfuncRouting;
use bald_layout_dyn_init::{configure_dynamic_flags, configure_init_fini};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::sym_size;
use bald_layout_script_types::OutSecs;
use bald_layout_types::{
    DynInfo, DynamicLayout, DynamicMetadata, GlobalSet, GotEntry, GotTable, GotTarget, IpltTable,
    PltSections,
};
use bald_resolve_types::{Definition, Resolution};

use crate::{DynamicOutputOptions, relocations::DynamicRelocCounts};

pub(super) struct DynamicSectionPlan {
    pub counts: DynamicRelocCounts,
    pub ifunc: IfuncRouting,
    pub relr_ok: bool,
    pub relr_hint: u64,
    pub has_dsos: bool,
    /// A library's own `.interp` input sections (glibc's libc.so.6 runs as a
    /// program).
    pub interp_inputs: bool,
}

#[derive(Clone, Copy)]
struct DynamicRelocationPlan {
    count: u64,
    relr_size: Option<u64>,
    arch: Arch,
    android_relr_tags: bool,
}

#[derive(Clone, Copy)]
struct SymbolSections {
    dynsym: OutputSectionId,
    dynstr: OutputSectionId,
    hash: Option<OutputSectionId>,
    gnu_hash: Option<OutputSectionId>,
}

#[derive(Clone, Copy, Default)]
struct VersionSections {
    symbol_versions: Option<OutputSectionId>,
    requirements: Option<OutputSectionId>,
    definitions: Option<OutputSectionId>,
}

#[derive(Clone, Copy, Default)]
struct RelocationSections {
    dynamic: Option<OutputSectionId>,
    relative: Option<OutputSectionId>,
}

#[derive(Clone, Copy, Default)]
struct PltLayout {
    relocations: Option<OutputSectionId>,
    sections: Option<PltSections>,
}

pub(super) fn configure_dynamic_sections(
    metadata: DynamicMetadata,
    outsecs: &mut OutSecs,
    resolution: &Resolution,
    got: &GotTable,
    iplt: &IpltTable,
    plan: DynamicSectionPlan,
    opts: DynamicOutputOptions<'_>,
) -> DynInfo {
    let nsym = (metadata.dynsyms.len() + metadata.copy_aliases.len()) as u64 + 1;
    let word = opts.arch.word_size();

    let interp = configure_interpreter(outsecs, plan.has_dsos, opts.shared, opts.interp);
    let symbols =
        configure_symbol_tables(&metadata, outsecs, nsym, word, opts.arch, opts.hash_style);
    let versions = configure_version_sections(&metadata, outsecs, nsym, word);

    // No interpreter and not a library: a static PIE, which relocates itself
    // and is module 1 — its tls_index module ids are written at link time.
    let loader = interp.is_some() || opts.shared;
    let tls_reloc_count =
        count_tls_relocations(&metadata.preemptible, resolution, got, opts.shared, loader);
    let packable = plan.counts.relative - plan.counts.relative_unpackable;
    let use_relr = plan.relr_ok && packable > 0;
    let relr_relative = if use_relr { packable } else { 0 };
    let irelative_count = if plan.ifunc.in_rela_dyn {
        iplt.keys.len() as u64
    } else {
        0
    };
    let relacount = plan.counts.relative - relr_relative;
    let copy_records = metadata
        .copies
        .iter()
        .filter(|copy| !copy.duplicate)
        .count();
    let dynamic_reloc_count = (metadata.glob_dat.len() + copy_records) as u64
        + tls_reloc_count
        + relacount
        + irelative_count
        + plan.counts.symbolic;

    let relocations = configure_dynamic_relocations(
        outsecs,
        DynamicRelocationPlan {
            count: dynamic_reloc_count,
            relr_size: use_relr.then_some(plan.relr_hint),
            arch: opts.arch,
            android_relr_tags: opts.android_relr_tags,
        },
    );
    let plt = configure_plt_relocations(
        &metadata,
        outsecs,
        iplt,
        plan.ifunc,
        opts.arch,
        PltProtection {
            pads: opts.ibt_plt,
            pac: opts.pac_plt,
            arm_long: opts.arm_long_plt,
        },
    );
    let init_fini = configure_init_fini(outsecs, resolution, opts.init, opts.fini, opts.arch);
    let (dt_flags, dt_flags_1) = configure_dynamic_flags(
        got,
        opts.shared,
        opts.pie,
        opts.bind_now,
        opts.symbolic,
        opts.dt_flags | (u64::from(plan.counts.first_textrel.is_some()) * DF_TEXTREL),
        opts.dt_flags_1,
    );
    let (dynamic, dyn_count) = configure_dynamic_table(
        &metadata,
        outsecs,
        symbols,
        versions,
        plt,
        dynamic_reloc_count,
        use_relr,
        init_fini.tag_count(),
        relacount,
        dt_flags,
        dt_flags_1,
        word,
        opts.shared,
        opts.rodynamic,
        // Plus the target's own PLT tags (ppc64's GLINK and OPT, ppc32's GOT).
        opts.spare_dynamic_tags
            + u64::from(opts.gnu_flags_1 != 0)
            + plt.sections.map_or(0, |plt| {
                bald_layout_dyn_got::plt_tags(opts.arch, plt.ibt, plt.pac)
                    // `-z mark-plt`: DT_X86_64_PLT, PLTSZ and PLTENT.
                    + if opts.mark_plt && opts.arch == bald_elf::Arch::X86_64 { 3 } else { 0 }
            }),
    );

    DynInfo {
        metadata,
        layout: DynamicLayout {
            dt_flags,
            dt_flags_1,
            gnu_flags_1: opts.gnu_flags_1,
            relacount,
            interp_sec: interp,
            // GNU ld describes any `.interp` with PT_INTERP.
            interp_phdr: interp.or_else(|| {
                let section = *outsecs.by_name.get(b".interp".as_slice())?;
                plan.interp_inputs.then_some(section)
            }),
            dynsym_sec: symbols.dynsym,
            dynstr_sec: symbols.dynstr,
            hash_sec: symbols.hash,
            gnu_hash_sec: symbols.gnu_hash,
            rela_dyn_sec: relocations.dynamic,
            relr_dyn_sec: relocations.relative,
            rela_plt_sec: plt.relocations,
            plt: plt.sections,
            dynamic_sec: dynamic,
            init_sec: init_fini.init,
            fini_sec: init_fini.fini,
            init_name: init_fini.init_name,
            fini_name: init_fini.fini_name,
            init_array_sec: init_fini.init_array,
            fini_array_sec: init_fini.fini_array,
            preinit_array_sec: init_fini.preinit_array,
            gnu_version_sec: versions.symbol_versions,
            gnu_version_r_sec: versions.requirements,
            gnu_version_d_sec: versions.definitions,
            dyn_count,
        },
    }
}

fn configure_interpreter(
    outsecs: &mut OutSecs,
    has_dsos: bool,
    shared: bool,
    interp: &str,
) -> Option<OutputSectionId> {
    if !shared && has_dsos && !interp.is_empty() {
        let section = outsecs.get_sec(b".interp", SHF_ALLOC, SHT_PROGBITS);
        outsecs.secs[section.index()].size = interp.len() as u64 + 1;
        Some(section)
    } else {
        None
    }
}

fn configure_symbol_tables(
    metadata: &DynamicMetadata,
    outsecs: &mut OutSecs,
    nsym: u64,
    word: u64,
    arch: Arch,
    hash_style: bald_args_elf::HashStyle,
) -> SymbolSections {
    let dynsym = outsecs.get_sec(b".dynsym", SHF_ALLOC, SHT_DYNSYM);
    let section = &mut outsecs.secs[dynsym.index()];
    section.align = word;
    section.size = nsym * sym_size(arch);

    let dynstr = outsecs.get_sec(b".dynstr", SHF_ALLOC, SHT_STRTAB);
    outsecs.secs[dynstr.index()].size = metadata.dynstr.len() as u64;

    let hash = if hash_style != bald_args_elf::HashStyle::Gnu {
        let hash = outsecs.get_sec(b".hash", SHF_ALLOC, SHT_HASH);
        let section = &mut outsecs.secs[hash.index()];
        section.align = word;
        section.size = arch.sysv_hash_word() * (2 + nsym.max(1) + nsym);
        Some(hash)
    } else {
        None
    };
    let gnu_hash = if hash_style != bald_args_elf::HashStyle::Sysv {
        let hash = outsecs.get_sec(b".gnu.hash", SHF_ALLOC, SHT_GNU_HASH);
        let section = &mut outsecs.secs[hash.index()];
        section.align = word;
        section.size =
            bald_elf_hash::GnuHashShape::new(metadata.gnu_hash_nexports, word as u32 * 8)
                .table_size(metadata.gnu_hash_nexports, word);
        Some(hash)
    } else {
        None
    };
    SymbolSections {
        dynsym,
        dynstr,
        hash,
        gnu_hash,
    }
}

fn configure_version_sections(
    metadata: &DynamicMetadata,
    outsecs: &mut OutSecs,
    nsym: u64,
    word: u64,
) -> VersionSections {
    let symbol_versions = if !metadata.verneeds.is_empty() || !metadata.verdefs.is_empty() {
        let versym = outsecs.get_sec(b".gnu.version", SHF_ALLOC, SHT_GNU_VERSYM);
        let section = &mut outsecs.secs[versym.index()];
        section.align = 2;
        section.size = nsym * 2;
        Some(versym)
    } else {
        None
    };
    let requirements = if !metadata.verneeds.is_empty() {
        let verneed = outsecs.get_sec(b".gnu.version_r", SHF_ALLOC, SHT_GNU_VERNEED);
        let size = metadata
            .verneeds
            .iter()
            .map(|version| 16 + version.auxes.len() as u64 * 16)
            .sum();
        let section = &mut outsecs.secs[verneed.index()];
        section.align = word;
        section.size = size;
        Some(verneed)
    } else {
        None
    };
    let definitions = if !metadata.verdefs.is_empty() {
        let verdef = outsecs.get_sec(b".gnu.version_d", SHF_ALLOC, SHT_GNU_VERDEF);
        let size = metadata
            .verdefs
            .iter()
            .map(|version| 20 + 8 + u64::from(version.parent_name_off.is_some()) * 8)
            .sum();
        let section = &mut outsecs.secs[verdef.index()];
        section.align = 4;
        section.size = size;
        Some(verdef)
    } else {
        None
    };
    VersionSections {
        symbol_versions,
        requirements,
        definitions,
    }
}

fn count_tls_relocations(
    preemptible: &GlobalSet,
    resolution: &Resolution,
    got: &GotTable,
    shared: bool,
    loader: bool,
) -> u64 {
    let uses_dynsym = |target: GotTarget| {
        matches!(target, GotTarget::Global(gidx) if matches!(
            resolution.globals[gidx.index()].def,
            Definition::Dynamic { .. }
        ) || preemptible.contains(&gidx))
    };
    got.entries
        .iter()
        .map(|&(entry, _)| match entry {
            GotEntry::TpOff(target) | GotEntry::NegTpOff(target) => {
                u64::from(uses_dynsym(target) || shared)
            }
            GotEntry::TlsIndex(target) => u64::from(loader) + u64::from(uses_dynsym(target)),
            GotEntry::TlsLdIndex => u64::from(loader),
            GotEntry::TlsDesc(_) => 1,
            GotEntry::Addr(_) => 0,
        })
        .sum()
}

fn configure_dynamic_relocations(
    outsecs: &mut OutSecs,
    plan: DynamicRelocationPlan,
) -> RelocationSections {
    let dynamic = if plan.count > 0 {
        let (name, section_type) = if plan.arch.uses_rela() {
            (b".rela.dyn".as_slice(), SHT_RELA)
        } else {
            (b".rel.dyn".as_slice(), SHT_REL)
        };
        let entry_size = plan.arch.reloc_entry_size();
        let index = outsecs.get_sec(name, SHF_ALLOC, section_type);
        let section = &mut outsecs.secs[index.index()];
        section.align = plan.arch.word_size();
        section.size = plan.count * entry_size;
        Some(index)
    } else {
        None
    };
    let relative = if let Some(relr_size) = plan.relr_size {
        let index = outsecs.get_sec(
            b".relr.dyn",
            SHF_ALLOC,
            if plan.android_relr_tags {
                SHT_ANDROID_RELR
            } else {
                SHT_RELR
            },
        );
        let section = &mut outsecs.secs[index.index()];
        section.align = plan.arch.word_size();
        section.size = relr_size;
        Some(index)
    } else {
        None
    };
    RelocationSections { dynamic, relative }
}

/// What the PLT's entries guard against: landing pads (IBT, BTI) and
/// AArch64 pointer authentication.
#[derive(Clone, Copy)]
struct PltProtection {
    pads: bool,
    pac: bool,
    /// ARM `--long-plt`: four ARM instructions reach any `.got.plt` slot.
    arm_long: bool,
}

fn configure_plt_relocations(
    metadata: &DynamicMetadata,
    outsecs: &mut OutSecs,
    iplt: &IpltTable,
    routing: IfuncRouting,
    arch: Arch,
    protection: PltProtection,
) -> PltLayout {
    let ibt = protection.pads;
    let word = arch.word_size();
    let rel_bytes = arch.reloc_entry_size();
    let ifunc_count = if routing.in_jmprel {
        iplt.keys.len() as u64
    } else {
        0
    };
    if metadata.plt_syms.is_empty() && ifunc_count == 0 {
        return PltLayout::default();
    }

    let (name, section_type) = if arch.uses_rela() {
        (b".rela.plt".as_slice(), SHT_RELA)
    } else {
        (b".rel.plt".as_slice(), SHT_REL)
    };
    let rela_plt = outsecs.get_sec(name, SHF_ALLOC, section_type);
    let section = &mut outsecs.secs[rela_plt.index()];
    section.align = word;
    section.size = (metadata.plt_syms.len() as u64 + ifunc_count) * rel_bytes;

    if metadata.plt_syms.is_empty() {
        return PltLayout {
            relocations: Some(rela_plt),
            sections: None,
        };
    }
    let plt_count = metadata.plt_syms.len() as u64;
    // SPARC's loader binds a symbol by rewriting its PLT entry's code, so its
    // `.plt` is writable.
    let sparc = arch == Arch::Sparc64;
    let plt_flags = SHF_ALLOC | SHF_EXECINSTR | if sparc { SHF_WRITE } else { 0 };
    let plt = outsecs.get_sec(b".plt", plt_flags, SHT_PROGBITS);
    let section = &mut outsecs.secs[plt.index()];
    section.align = 16;
    // An ARM entry opens with a 4-byte Thumb stub; the entry's address, which
    // is also an import's canonical address, is the ARM code after it.
    let stub = if arch.is_arm() { 4 } else { 0 };
    let header_size = match arch {
        Arch::X86_64 if ibt => 32,
        // ppc64's header carries a lazy-binding stub per entry, and its call
        // stubs are repeated for Power10 callers after the ordinary ones.
        Arch::Ppc64 => bald_elf_ppc64::plt_header_size(plt_count),
        Arch::Ppc64V1 => bald_elf_ppc64::v1_plt_header_size(plt_count),
        _ => plt0_size(arch) + stub,
    };
    // AArch64's `bti c` and `autia1716` do not fit the 16-byte entry; like
    // GNU ld, every entry then takes 24 bytes.
    let aarch64 = arch.is_aarch64();
    let entry_size = if aarch64 && (protection.pads || protection.pac) {
        24
    } else if arch.is_arm() && protection.arm_long {
        20
    } else {
        plt_entry_size(arch)
    };
    section.size = header_size - stub + plt_count * entry_size;
    section.size += u64::from(arch == Arch::Ppc64) * bald_elf_ppc64::plt_notoc_shift(plt_count);
    // It doubles as the `.got.plt` the other targets keep: DT_PLTGOT names it.
    if sparc {
        section.align = 256;
        return PltLayout {
            relocations: Some(rela_plt),
            sections: Some(PltSections {
                code: plt,
                got: plt,
                relocations: rela_plt,
                header_size,
                entry_size,
                ibt: false,
                pac: false,
            }),
        };
    }
    let got_plt = outsecs.get_sec(b".got.plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let section = &mut outsecs.secs[got_plt.index()];
    section.align = word;
    section.size = match arch {
        // Descriptors, not words.
        Arch::Ppc64V1 => bald_elf_ppc64::v1_got_plt_size(plt_count),
        _ => (arch.got_plt_reserved() + plt_count) * word,
    };
    PltLayout {
        relocations: Some(rela_plt),
        sections: Some(PltSections {
            code: plt,
            got: got_plt,
            relocations: rela_plt,
            header_size,
            entry_size,
            ibt: ibt && (aarch64 || matches!(arch, Arch::X86_64 | Arch::X86)),
            pac: protection.pac && aarch64,
        }),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "dynamic-table sizing keeps each independent count and policy explicit"
)]
fn configure_dynamic_table(
    metadata: &DynamicMetadata,
    outsecs: &mut OutSecs,
    symbols: SymbolSections,
    versions: VersionSections,
    plt: PltLayout,
    dynamic_reloc_count: u64,
    use_relr: bool,
    init_fini_tags: u64,
    relacount: u64,
    dt_flags: u64,
    dt_flags_1: u64,
    word: u64,
    shared: bool,
    rodynamic: bool,
    spare_dynamic_tags: u64,
) -> (OutputSectionId, u64) {
    let dyn_count = metadata.needed_off.len() as u64
        + 4
        + u64::from(!shared && !rodynamic)
        + u64::from(symbols.hash.is_some())
        + u64::from(symbols.gnu_hash.is_some())
        + u64::from(metadata.soname_off.is_some())
        + u64::from(metadata.runpath_off.is_some())
        + u64::from(metadata.audit_off.is_some())
        + u64::from(metadata.depaudit_off.is_some())
        + metadata.filter_offs.len() as u64
        + metadata.auxiliary_offs.len() as u64
        + init_fini_tags
        + if dynamic_reloc_count > 0 { 3 } else { 0 }
        + u64::from(relacount > 0)
        + if use_relr { 3 } else { 0 }
        + if plt.sections.is_some() { 4 } else { 0 }
        + u64::from(versions.symbol_versions.is_some())
        + if versions.requirements.is_some() {
            2
        } else {
            0
        }
        + if versions.definitions.is_some() { 2 } else { 0 }
        + u64::from(dt_flags_1 != 0)
        + u64::from(dt_flags != 0)
        + u64::from(dt_flags & DF_TEXTREL != 0)
        + 1
        + spare_dynamic_tags;
    // The writer reads a missing SHF_WRITE as "no DT_DEBUG", as mold does:
    // the debugger's slot is a word it writes at run time.
    let flags = if rodynamic {
        SHF_ALLOC
    } else {
        SHF_ALLOC | SHF_WRITE
    };
    let dynamic = outsecs.get_sec(b".dynamic", flags, SHT_DYNAMIC);
    let section = &mut outsecs.secs[dynamic.index()];
    section.align = word;
    section.size = dyn_count * word * 2;
    (dynamic, dyn_count)
}
