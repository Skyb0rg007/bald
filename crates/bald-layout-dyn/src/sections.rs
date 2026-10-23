use bald_elf_types::{
    Arch, DF_TEXTREL, SHF_ALLOC, SHF_WRITE, SHT_ANDROID_RELR, SHT_DYNAMIC, SHT_DYNSYM,
    SHT_GNU_HASH, SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_HASH, SHT_PROGBITS, SHT_REL,
    SHT_RELA, SHT_RELR, SHT_STRTAB,
};
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_layout_dyn_got::IfuncRouting;
use bald_layout_dyn_init::{configure_dynamic_flags, configure_init_fini};
use bald_layout_dyn_plt::{PltLayout, PltProtection, configure_plt_relocations};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::sym_size;
use bald_layout_script_types::OutSecs;
use bald_layout_types::{DynInfo, DynamicLayout, DynamicMetadata, IpltTable};
use bald_resolve_types::Resolution;

use crate::{DynamicOutputOptions, relocations::DynamicRelocCounts};

pub(super) struct DynamicSectionPlan<'a> {
    pub script: Option<&'a bald_script_sections::Sections>,
    pub global_flags: &'a [u8],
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
    android_packed_relocs: bool,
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

pub(super) fn configure_dynamic_sections(
    metadata: DynamicMetadata,
    outsecs: &mut OutSecs,
    resolution: &Resolution,
    got: &GotTable,
    iplt: &IpltTable,
    plan: DynamicSectionPlan<'_>,
    opts: DynamicOutputOptions<'_>,
) -> DynInfo {
    let nsym = (metadata.dynsyms.len() + metadata.copy_aliases.len()) as u64 + 1;
    let word = opts.arch.word_size();

    let interp = configure_interpreter(
        outsecs,
        plan.has_dsos || opts.pie_loader,
        opts.shared,
        opts.interp,
    );
    let symbols = configure_symbol_tables(&metadata, outsecs, nsym, opts);
    let versions = configure_version_sections(&metadata, outsecs, nsym, word);

    // Without a loader a static PIE is TLS module 1.
    let loader = interp.is_some() || opts.shared;
    let tls_reloc_count = count_tls_relocations(plan.global_flags, got, opts.shared, loader);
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
        .count()
        + (metadata.copy_aliases.iter())
            .filter(|alias| alias.copy_record)
            .count();
    let dynamic_reloc_count = (got.import_slot_count(&metadata.glob_dat) + copy_records) as u64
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
            android_packed_relocs: opts.android_packed_relocs,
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
            retpoline: opts.retpoline_plt,
            bind_now: opts.bind_now,
            pic: opts.shared || opts.pie,
        },
    );
    let reserved_got_plt = if plt.sections.is_none()
        && (!got.entries.is_empty() || resolution.lookup(b"_GLOBAL_OFFSET_TABLE_").is_some())
    {
        plan.script.and_then(|script| {
            bald_layout_dyn_plt::configure_reserved_got_plt(outsecs, opts.arch, script)
        })
    } else {
        None
    };
    let init_fini = configure_init_fini(outsecs, resolution, opts.init, opts.fini);
    let (dt_flags, dt_flags_1) = configure_dynamic_flags(
        got,
        (opts.shared, opts.pie, opts.lld),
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
        (dt_flags, opts.legacy_rpath),
        dt_flags_1,
        word,
        opts.shared,
        opts.rodynamic,
        // Plus the target's own PLT tags (ppc64's GLINK and OPT, ppc32's GOT).
        opts.spare_dynamic_tags
            + u64::from(
                matches!(
                    opts.arch,
                    Arch::Aarch64 | Arch::Aarch64Be | Arch::Riscv64 | Arch::Riscv32
                ) && metadata
                    .plt_syms
                    .iter()
                    .any(|id| resolution.globals[id.index()].variant_cc),
            )
            + u64::from(opts.gnu_flags_1 != 0)
            + plt.sections.map_or(0, |plt| {
                bald_layout_dyn_got::plt_tags(opts.arch, plt.ibt, plt.pac)
                    // `-z mark-plt`: DT_X86_64_PLT, PLTSZ and PLTENT.
                    + if opts.mark_plt && opts.arch == bald_elf_types::Arch::X86_64 { 3 } else { 0 }
            }),
    );

    DynInfo {
        metadata,
        layout: DynamicLayout {
            dt_flags,
            dt_flags_1,
            gnu_flags_1: opts.gnu_flags_1,
            relacount,
            android_reloc_count: if opts.android_packed_relocs {
                dynamic_reloc_count
            } else {
                0
            },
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
            plt: match (plt.sections, reserved_got_plt) {
                (Some(entries), _) => bald_layout_types::DynamicPlt::Entries(entries),
                (_, Some(section)) => bald_layout_types::DynamicPlt::Reserved(section),
                _ => bald_layout_types::DynamicPlt::None,
            },
            dynamic_sec: dynamic,
            init_symbol: init_fini.init_symbol,
            fini_symbol: init_fini.fini_symbol,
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
        outsecs.secs[section.index()].set_generated_alignment(1);
        Some(section)
    } else {
        None
    }
}

fn configure_symbol_tables(
    metadata: &DynamicMetadata,
    outsecs: &mut OutSecs,
    nsym: u64,
    opts: DynamicOutputOptions<'_>,
) -> SymbolSections {
    let DynamicOutputOptions {
        arch, hash_style, ..
    } = opts;
    let word = arch.word_size();
    let dynsym = outsecs.get_sec(b".dynsym", SHF_ALLOC, SHT_DYNSYM);
    let section = &mut outsecs.secs[dynsym.index()];
    section.size = nsym * sym_size(arch);
    section.set_generated_alignment(word);

    let dynstr = outsecs.get_sec(b".dynstr", SHF_ALLOC, SHT_STRTAB);
    outsecs.secs[dynstr.index()].size = metadata.dynstr.len() as u64;
    outsecs.secs[dynstr.index()].set_generated_alignment(1);

    let hash = if hash_style != bald_args_elf::HashStyle::Gnu {
        let hash = outsecs.get_sec(b".hash", SHF_ALLOC, SHT_HASH);
        let section = &mut outsecs.secs[hash.index()];
        let hash_word = arch.sysv_hash_word();
        section.size = hash_word * (2 + nsym.max(1) + nsym);
        section.set_generated_alignment(if opts.lld { hash_word } else { word });
        Some(hash)
    } else {
        None
    };
    let gnu_hash = if hash_style != bald_args_elf::HashStyle::Sysv {
        let hash = outsecs.get_sec(b".gnu.hash", SHF_ALLOC, SHT_GNU_HASH);
        let section = &mut outsecs.secs[hash.index()];
        section.size =
            bald_elf_hash::GnuHashShape::new(metadata.gnu_hash_nexports, word as u32 * 8)
                .table_size(metadata.gnu_hash_nexports, word);
        section.set_generated_alignment(word);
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
        let payload_alignment = 2;
        section.size = nsym * 2;
        section.set_generated_alignment(payload_alignment);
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
        let payload_alignment = word;
        section.size = size;
        section.set_generated_alignment(payload_alignment);
        Some(verneed)
    } else {
        None
    };
    let definitions = if !metadata.verdefs.is_empty() {
        let verdef = outsecs.get_sec(b".gnu.version_d", SHF_ALLOC, SHT_GNU_VERDEF);
        let size = metadata
            .verdefs
            .iter()
            .map(|version| 20 + 8 + version.parent_name_offsets.len() as u64 * 8)
            .sum();
        let section = &mut outsecs.secs[verdef.index()];
        let payload_alignment = 4;
        section.size = size;
        section.set_generated_alignment(payload_alignment);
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

fn count_tls_relocations(global_flags: &[u8], got: &GotTable, shared: bool, loader: bool) -> u64 {
    let uses_dynsym = |target: GotTarget| {
        matches!(target, GotTarget::Global(gidx)
            if global_flags[gidx.index()] & bald_reloc_scan::GF_INTERPOSABLE != 0)
    };
    got.entries
        .iter()
        .map(|&(entry, _)| match entry {
            GotEntry::TpOff(target) | GotEntry::NegTpOff(target) => {
                u64::from(uses_dynsym(target) || shared)
            }
            GotEntry::DtpOff(_) | GotEntry::DtpOffAt(..) => u64::from(
                got.dtpoff_entry(entry)
                    .is_some_and(|(target, _)| uses_dynsym(target)),
            ),
            // A symbolic tls_index always needs both module and offset, even without PT_INTERP (the loader can be invoked directly).
            GotEntry::TlsIndex(target) if uses_dynsym(target) => 2,
            GotEntry::TlsIndex(_) => u64::from(loader),
            GotEntry::TlsLdIndex => u64::from(loader),
            GotEntry::TlsDesc(_) => 1,
            GotEntry::Addr(_) | GotEntry::AddrAt(..) => 0,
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
        let section_type = if plan.android_packed_relocs {
            bald_android_relocs::section_type(plan.arch.uses_rela())
        } else {
            section_type
        };
        let index = outsecs.get_sec(name, SHF_ALLOC, section_type);
        let section = &mut outsecs.secs[index.index()];
        let payload_alignment = plan.arch.word_size();
        section.size = if plan.android_packed_relocs {
            bald_android_relocs::bound(plan.count)
        } else {
            plan.count * entry_size
        };
        section.set_generated_alignment(payload_alignment);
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
        let payload_alignment = plan.arch.word_size();
        section.size = relr_size;
        section.set_generated_alignment(payload_alignment);
        Some(index)
    } else {
        None
    };
    RelocationSections { dynamic, relative }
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
    flags: (u64, bool),
    dt_flags_1: u64,
    word: u64,
    shared: bool,
    rodynamic: bool,
    spare_dynamic_tags: u64,
) -> (OutputSectionId, u64) {
    let (dt_flags, legacy) = (flags.0, flags.1 && !metadata.lld);
    let legacy_mask = if legacy {
        bald_elf_types::DF_BIND_NOW | bald_elf_types::DF_SYMBOLIC
    } else {
        0
    };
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
        + u64::from(dt_flags & !legacy_mask != 0)
        + u64::from(legacy && dt_flags & bald_elf_types::DF_BIND_NOW != 0)
        + u64::from(!metadata.lld && dt_flags & bald_elf_types::DF_SYMBOLIC != 0)
        + u64::from(dt_flags & DF_TEXTREL != 0)
        + 1
        + spare_dynamic_tags;
    // The writer reads a missing SHF_WRITE as "no DT_DEBUG", as mold does: the debugger's slot is a word it writes at run time.
    let flags = if rodynamic {
        SHF_ALLOC
    } else {
        SHF_ALLOC | SHF_WRITE
    };
    let dynamic = outsecs.get_sec(b".dynamic", flags, SHT_DYNAMIC);
    let section = &mut outsecs.secs[dynamic.index()];
    let payload_alignment = word;
    section.size = dyn_count * word * 2;
    section.set_generated_alignment(payload_alignment);
    (dynamic, dyn_count)
}
