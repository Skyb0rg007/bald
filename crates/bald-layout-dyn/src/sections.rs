use bald_elf::{
    Arch, DF_1_NOW, DF_1_PIE, DF_BIND_NOW, DF_STATIC_TLS, DF_SYMBOLIC, DF_TEXTREL, SHF_ALLOC,
    SHF_EXECINSTR, SHF_WRITE, SHT_ANDROID_RELR, SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_HASH,
    SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_HASH, SHT_PROGBITS, SHT_REL, SHT_RELA,
    SHT_RELR, SHT_STRTAB,
};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::sym_size;
use bald_layout_script_types::OutSecs;
use bald_layout_types::DynInfo;
use bald_layout_types::DynamicLayout;
use bald_layout_types::DynamicMetadata;
use bald_layout_types::GlobalSet;
use bald_layout_types::GotEntry;
use bald_layout_types::GotTable;
use bald_layout_types::GotTarget;
use bald_layout_types::IPLT_ENTRY_SIZE;
use bald_layout_types::IfuncSections;
use bald_layout_types::IpltTable;
use bald_layout_types::PltSections;
use bald_resolve_types::{Definition, Resolution};

use crate::{DynamicOutputOptions, relocations::DynamicRelocCounts};

#[derive(Clone, Copy)]
pub(super) struct IfuncRouting {
    pub in_jmprel: bool,
    pub in_rela_dyn: bool,
}

impl IfuncRouting {
    pub fn new(has_dynamic_info: bool, shared: bool, has_dsos: bool, arch: Arch) -> Self {
        // ARM's loader resolves nothing but JUMP_SLOT and TLS_DESC lazily,
        // glibc's LoongArch loader accepts only JUMP_SLOT in the lazily bound
        // table ("unexpected PLT reloc type 0x0c"), and its ppc64 one binds
        // JMPREL by index without reading it, so their IRELATIVE records
        // always ride in `.rel[a].dyn`, where GNU ld puts them.
        let loader_present = has_dynamic_info && (shared || has_dsos);
        let jmprel = loader_present
            && !matches!(arch, Arch::Arm | Arch::ArmBe | Arch::Ppc64)
            && !arch.is_loongarch();
        Self {
            in_jmprel: jmprel,
            in_rela_dyn: has_dynamic_info && !jmprel,
        }
    }
}

pub(super) struct DynamicSectionPlan {
    pub counts: DynamicRelocCounts,
    pub ifunc: IfuncRouting,
    pub relr_ok: bool,
    pub relr_hint: u64,
    pub has_dsos: bool,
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

struct InitFiniLayout {
    init: Option<OutputSectionId>,
    fini: Option<OutputSectionId>,
    init_name: Option<Vec<u8>>,
    fini_name: Option<Vec<u8>>,
    init_array: Option<OutputSectionId>,
    fini_array: Option<OutputSectionId>,
}

impl InitFiniLayout {
    fn tag_count(&self) -> u64 {
        u64::from(self.init_name.is_some() || self.init.is_some())
            + u64::from(self.fini_name.is_some() || self.fini.is_some())
            + u64::from(self.init_array.is_some()) * 2
            + u64::from(self.fini_array.is_some()) * 2
    }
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
    let use_relr = plan.relr_ok && plan.counts.relative > 0;
    let relr_relative = if use_relr { plan.counts.relative } else { 0 };
    let irelative_count = if plan.ifunc.in_rela_dyn {
        iplt.keys.len() as u64
    } else {
        0
    };
    let dynamic_reloc_count = (metadata.glob_dat.len() + metadata.copies.len()) as u64
        + tls_reloc_count
        + (plan.counts.relative - relr_relative)
        + irelative_count
        + plan.counts.symbolic;
    let relacount = plan.counts.relative - relr_relative;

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
        opts.ibt_plt,
    );
    let init_fini = configure_init_fini(outsecs, resolution, opts.init, opts.fini);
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
        // Plus ppc64's DT_PPC64_GLINK (lazy binding needs it) and DT_PPC64_OPT.
        opts.spare_dynamic_tags + 2 * u64::from(opts.arch == Arch::Ppc64 && plt.sections.is_some()),
    );

    DynInfo {
        metadata,
        layout: DynamicLayout {
            dt_flags,
            dt_flags_1,
            relacount,
            interp_sec: interp,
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
        section.size = 16 + word + 4 + metadata.gnu_hash_nexports as u64 * 4;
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
            GotEntry::TpOff(target) => u64::from(uses_dynsym(target) || shared),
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

fn configure_plt_relocations(
    metadata: &DynamicMetadata,
    outsecs: &mut OutSecs,
    iplt: &IpltTable,
    routing: IfuncRouting,
    arch: Arch,
    ibt: bool,
) -> PltLayout {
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
    let plt = outsecs.get_sec(b".plt", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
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
        _ => arch.plt0_size() + stub,
    };
    section.size = header_size - stub + plt_count * arch.plt_entry_size();
    section.size += u64::from(arch == Arch::Ppc64) * bald_elf_ppc64::plt_notoc_shift(plt_count);
    let got_plt = outsecs.get_sec(b".got.plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let section = &mut outsecs.secs[got_plt.index()];
    section.align = word;
    section.size = (arch.got_plt_reserved() + plt_count) * word;
    PltLayout {
        relocations: Some(rela_plt),
        sections: Some(PltSections {
            code: plt,
            got: got_plt,
            relocations: rela_plt,
            header_size,
            entry_size: arch.plt_entry_size(),
            ibt: ibt && matches!(arch, Arch::X86_64 | Arch::X86),
        }),
    }
}

fn configure_init_fini(
    outsecs: &OutSecs,
    resolution: &Resolution,
    init: Option<&str>,
    fini: Option<&str>,
) -> InitFiniLayout {
    let find = |name: &[u8]| outsecs.by_name.get(name).copied();
    let init_sec = find(b".init");
    let fini_sec = find(b".fini");
    let init_array = find(b".init_array");
    let fini_array = find(b".fini_array");

    let defined_symbol = |name: Option<&str>| {
        let name = name?;
        matches!(
            resolution.lookup(name.as_bytes())?.def,
            Definition::Section(_) | Definition::Absolute(_)
        )
        .then(|| name.as_bytes().to_vec())
    };
    InitFiniLayout {
        init: init_sec,
        fini: fini_sec,
        init_name: defined_symbol(init),
        fini_name: defined_symbol(fini),
        init_array,
        fini_array,
    }
}

fn configure_dynamic_flags(
    got: &GotTable,
    shared: bool,
    pie: bool,
    bind_now: bool,
    symbolic: bool,
    dt_flags: u64,
    dt_flags_1: u64,
) -> (u64, u64) {
    let mut flags = 0;
    if bind_now {
        flags |= DF_BIND_NOW;
    }
    if symbolic {
        flags |= DF_SYMBOLIC;
    }
    if shared
        && got
            .entries
            .iter()
            .any(|(entry, _)| matches!(entry, GotEntry::TpOff(_)))
    {
        flags |= DF_STATIC_TLS;
    }
    let flags_1 = (u64::from(pie && !shared) * DF_1_PIE)
        | (u64::from(flags & DF_BIND_NOW != 0) * DF_1_NOW)
        | dt_flags_1;
    (flags | dt_flags, flags_1)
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

pub(super) fn configure_ifunc_sections(
    outsecs: &mut OutSecs,
    iplt: &IpltTable,
    routing: IfuncRouting,
    arch: Arch,
) -> Option<IfuncSections> {
    if iplt.keys.is_empty() {
        return None;
    }

    let count = iplt.keys.len() as u64;
    let word = arch.word_size();
    let rel_bytes = arch.reloc_entry_size();
    let iplt_section = outsecs.get_sec(b".iplt", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
    outsecs.secs[iplt_section.index()].align = 16;
    // ppc64 has an address stub and two call stubs per IFUNC.
    outsecs.secs[iplt_section.index()].size = match arch {
        Arch::Ppc64 => bald_elf_ppc64::iplt_size(count),
        _ => count * IPLT_ENTRY_SIZE,
    };

    let igot_section = outsecs.get_sec(b".igot", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    outsecs.secs[igot_section.index()].align = word;
    outsecs.secs[igot_section.index()].size = count * word;

    let rela_iplt = if routing.in_jmprel || routing.in_rela_dyn {
        None
    } else {
        let (name, section_type) = if arch.uses_rela() {
            (b".rela.iplt".as_slice(), SHT_RELA)
        } else {
            (b".rel.iplt".as_slice(), SHT_REL)
        };
        let section_index = outsecs.get_sec(name, SHF_ALLOC, section_type);
        outsecs.secs[section_index.index()].align = word;
        outsecs.secs[section_index.index()].size = count * rel_bytes;
        Some(section_index)
    };
    Some(IfuncSections {
        iplt: iplt_section,
        igot: igot_section,
        rela_iplt,
    })
}

pub(super) fn configure_got_section(
    outsecs: &mut OutSecs,
    got: &GotTable,
    resolution: &Resolution,
    dynamic: bool,
) -> Option<OutputSectionId> {
    // ppc64 code names `.TOC.` (`.got` + 0x8000) wherever it sets up r2, so
    // a link that mentions it has a GOT, writable to sit with `.toc`.
    let toc = resolution.lookup(b".TOC.").is_some();
    if got.entries.is_empty() && resolution.lookup(b"_GLOBAL_OFFSET_TABLE_").is_none() && !toc {
        return None;
    }
    let flags = if dynamic || toc {
        SHF_ALLOC | SHF_WRITE
    } else {
        SHF_ALLOC
    };
    let index = outsecs.get_sec(b".got", flags, SHT_PROGBITS);
    let section = &mut outsecs.secs[index.index()];
    section.flags |= flags;
    section.align = 8;
    section.size = got.size;
    Some(index)
}
