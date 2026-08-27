use bald_elf::{
    Arch, DF_1_NOW, DF_1_PIE, DF_BIND_NOW, DF_STATIC_TLS, DF_SYMBOLIC, SHF_ALLOC, SHF_EXECINSTR,
    SHF_WRITE, SHT_ANDROID_RELR, SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_HASH, SHT_GNU_VERDEF,
    SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_HASH, SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_RELR,
    SHT_STRTAB,
};
use bald_elf_abi::REL32_SIZE;
use bald_layout_script_types::OutSecs;
use bald_layout_types::{
    DynInfo, GlobalSet, GotEntry, GotTable, GotTarget, IPLT_ENTRY_SIZE, IfuncSections, IpltTable,
    PLT_ENTRY_SIZE, sym_size,
};
use bald_resolve_types::{Definition, Resolution};

use crate::relocations::DynamicRelocCounts;

#[derive(Clone, Copy)]
pub(super) struct IfuncRouting {
    pub in_jmprel: bool,
    pub in_rela_dyn: bool,
}

impl IfuncRouting {
    pub fn new(has_dynamic_info: bool, shared: bool, has_dsos: bool) -> Self {
        let loader_present = has_dynamic_info && (shared || has_dsos);
        Self {
            in_jmprel: loader_present,
            in_rela_dyn: has_dynamic_info && !loader_present,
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
pub(super) struct DynamicSectionOptions<'a> {
    pub arch: Arch,
    pub shared: bool,
    pub pie: bool,
    pub interp: &'a str,
    pub hash_style: bald_args_elf::HashStyle,
    pub android_relr_tags: bool,
    pub init: Option<&'a str>,
    pub fini: Option<&'a str>,
    pub bind_now: bool,
    pub symbolic: bool,
    pub dt_flags_1: u64,
    pub dt_flags: u64,
    pub spare_dynamic_tags: u64,
}

#[derive(Clone, Copy)]
struct DynamicRelocationPlan {
    count: u64,
    relr_size: Option<u64>,
    arch: Arch,
    android_relr_tags: bool,
}

pub(super) fn configure_dynamic_sections(
    info: &mut DynInfo,
    outsecs: &mut OutSecs,
    resolution: &Resolution,
    got: &GotTable,
    iplt: &IpltTable,
    plan: DynamicSectionPlan,
    opts: DynamicSectionOptions<'_>,
) {
    let nsym = (info.dynsyms.len() + info.copy_aliases.len()) as u64 + 1;
    let word = opts.arch.word_size();
    let rel_bytes = if opts.arch.is_32bit() { REL32_SIZE } else { 24 };

    configure_interpreter(info, outsecs, plan.has_dsos, opts.shared, opts.interp);
    configure_symbol_tables(info, outsecs, nsym, word, opts.arch, opts.hash_style);
    configure_version_sections(info, outsecs, nsym, word);

    let tls_reloc_count = count_tls_relocations(&info.preemptible, resolution, got, opts.shared);
    let use_relr = plan.relr_ok && plan.counts.relative > 0;
    let relr_relative = if use_relr { plan.counts.relative } else { 0 };
    let irelative_count = if plan.ifunc.in_rela_dyn {
        iplt.keys.len() as u64
    } else {
        0
    };
    let dynamic_reloc_count = (info.glob_dat.len() + info.copies.len()) as u64
        + tls_reloc_count
        + (plan.counts.relative - relr_relative)
        + irelative_count
        + plan.counts.symbolic;
    info.relacount = plan.counts.relative - relr_relative;

    configure_dynamic_relocations(
        info,
        outsecs,
        DynamicRelocationPlan {
            count: dynamic_reloc_count,
            relr_size: use_relr.then_some(plan.relr_hint),
            arch: opts.arch,
            android_relr_tags: opts.android_relr_tags,
        },
    );
    configure_plt_relocations(info, outsecs, iplt, plan.ifunc, word, rel_bytes, opts.arch);
    let init_fini_tags = configure_init_fini(info, outsecs, resolution, opts.init, opts.fini);
    configure_dynamic_flags(
        info,
        got,
        opts.shared,
        opts.pie,
        opts.bind_now,
        opts.symbolic,
        opts.dt_flags,
        opts.dt_flags_1,
    );
    configure_dynamic_table(
        info,
        outsecs,
        dynamic_reloc_count,
        use_relr,
        init_fini_tags,
        word,
        opts.shared,
        opts.spare_dynamic_tags,
    );
}

fn configure_interpreter(
    info: &mut DynInfo,
    outsecs: &mut OutSecs,
    has_dsos: bool,
    shared: bool,
    interp: &str,
) {
    if !shared && has_dsos && !interp.is_empty() {
        info.interp_sec = Some(outsecs.get_sec(b".interp", SHF_ALLOC, SHT_PROGBITS).get());
        outsecs[info.interp_sec.unwrap() as usize].size = interp.len() as u64 + 1;
    }
}

fn configure_symbol_tables(
    info: &mut DynInfo,
    outsecs: &mut OutSecs,
    nsym: u64,
    word: u64,
    arch: Arch,
    hash_style: bald_args_elf::HashStyle,
) {
    info.dynsym_sec = outsecs.get_sec(b".dynsym", SHF_ALLOC, SHT_DYNSYM).get();
    let section = &mut outsecs[info.dynsym_sec as usize];
    section.align = word;
    section.size = nsym * sym_size(arch);

    info.dynstr_sec = outsecs.get_sec(b".dynstr", SHF_ALLOC, SHT_STRTAB).get();
    outsecs[info.dynstr_sec as usize].size = info.dynstr.len() as u64;

    if hash_style != bald_args_elf::HashStyle::Gnu {
        let hash = outsecs.get_sec(b".hash", SHF_ALLOC, SHT_HASH);
        let section = &mut outsecs[hash.index()];
        section.align = word;
        section.size = 8 + 4 * (nsym.max(1) + nsym);
        info.hash_sec = Some(hash.get());
    }
    if hash_style != bald_args_elf::HashStyle::Sysv {
        let hash = outsecs.get_sec(b".gnu.hash", SHF_ALLOC, SHT_GNU_HASH);
        let section = &mut outsecs[hash.index()];
        section.align = word;
        section.size = 16 + word + 4 + info.gnu_hash_nexports as u64 * 4;
        info.gnu_hash_sec = Some(hash.get());
    }
}

fn configure_version_sections(info: &mut DynInfo, outsecs: &mut OutSecs, nsym: u64, word: u64) {
    if !info.verneeds.is_empty() || !info.verdefs.is_empty() {
        let versym = outsecs.get_sec(b".gnu.version", SHF_ALLOC, SHT_GNU_VERSYM);
        let section = &mut outsecs[versym.index()];
        section.align = 2;
        section.size = nsym * 2;
        info.gnu_version_sec = Some(versym.get());
    }
    if !info.verneeds.is_empty() {
        let verneed = outsecs.get_sec(b".gnu.version_r", SHF_ALLOC, SHT_GNU_VERNEED);
        let size = info
            .verneeds
            .iter()
            .map(|version| 16 + version.auxes.len() as u64 * 16)
            .sum();
        let section = &mut outsecs[verneed.index()];
        section.align = word;
        section.size = size;
        info.gnu_version_r_sec = Some(verneed.get());
    }
    if !info.verdefs.is_empty() {
        let verdef = outsecs.get_sec(b".gnu.version_d", SHF_ALLOC, SHT_GNU_VERDEF);
        let size = info
            .verdefs
            .iter()
            .map(|version| 20 + 8 + u64::from(version.parent_name_off.is_some()) * 8)
            .sum();
        let section = &mut outsecs[verdef.index()];
        section.align = 4;
        section.size = size;
        info.gnu_version_d_sec = Some(verdef.get());
    }
}

fn count_tls_relocations(
    preemptible: &GlobalSet,
    resolution: &Resolution,
    got: &GotTable,
    shared: bool,
) -> u64 {
    let uses_dynsym = |target: GotTarget| {
        matches!(target, GotTarget::Global(gidx) if matches!(
            resolution.globals[gidx.index()].def,
            Definition::Dynamic { .. }
        ) || preemptible.contains(&gidx.get()))
    };
    got.entries
        .iter()
        .map(|&(entry, _)| match entry {
            GotEntry::TpOff(target) => u64::from(uses_dynsym(target) || shared),
            GotEntry::TlsIndex(target) => 1 + u64::from(uses_dynsym(target)),
            GotEntry::TlsLdIndex | GotEntry::TlsDesc(_) => 1,
            GotEntry::Addr(_) => 0,
        })
        .sum()
}

fn configure_dynamic_relocations(
    info: &mut DynInfo,
    outsecs: &mut OutSecs,
    plan: DynamicRelocationPlan,
) {
    if plan.count > 0 {
        let (name, section_type, entry_size) = if plan.arch.is_32bit() {
            (b".rel.dyn".as_slice(), SHT_REL, REL32_SIZE)
        } else {
            (b".rela.dyn".as_slice(), SHT_RELA, 24)
        };
        let index = outsecs.get_sec(name, SHF_ALLOC, section_type);
        let section = &mut outsecs[index.index()];
        section.align = plan.arch.word_size();
        section.size = plan.count * entry_size;
        info.rela_dyn_sec = Some(index.get());
    }
    if let Some(relr_size) = plan.relr_size {
        let index = outsecs.get_sec(
            b".relr.dyn",
            SHF_ALLOC,
            if plan.android_relr_tags {
                SHT_ANDROID_RELR
            } else {
                SHT_RELR
            },
        );
        let section = &mut outsecs[index.index()];
        section.align = 8;
        section.size = relr_size;
        info.relr_dyn_sec = Some(index.get());
    }
}

fn configure_plt_relocations(
    info: &mut DynInfo,
    outsecs: &mut OutSecs,
    iplt: &IpltTable,
    routing: IfuncRouting,
    word: u64,
    rel_bytes: u64,
    arch: Arch,
) {
    let ifunc_count = if routing.in_jmprel {
        iplt.keys.len() as u64
    } else {
        0
    };
    if info.plt_syms.is_empty() && ifunc_count == 0 {
        return;
    }

    let (name, section_type) = if arch.is_32bit() {
        (b".rel.plt".as_slice(), SHT_REL)
    } else {
        (b".rela.plt".as_slice(), SHT_RELA)
    };
    let rela_plt = outsecs.get_sec(name, SHF_ALLOC, section_type);
    let section = &mut outsecs[rela_plt.index()];
    section.align = word;
    section.size = (info.plt_syms.len() as u64 + ifunc_count) * rel_bytes;
    info.rela_plt_sec = Some(rela_plt.get());

    if info.plt_syms.is_empty() {
        return;
    }
    let plt_count = info.plt_syms.len() as u64;
    let plt = outsecs.get_sec(b".plt", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
    let section = &mut outsecs[plt.index()];
    section.align = 16;
    section.size = arch.plt0_size() + plt_count * PLT_ENTRY_SIZE;
    info.plt_sec = Some(plt.get());

    let got_plt = outsecs.get_sec(b".got.plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let section = &mut outsecs[got_plt.index()];
    section.align = word;
    section.size = (arch.got_plt_reserved() + plt_count) * word;
    info.got_plt_sec = Some(got_plt.get());
}

fn configure_init_fini(
    info: &mut DynInfo,
    outsecs: &OutSecs,
    resolution: &Resolution,
    init: Option<&str>,
    fini: Option<&str>,
) -> u64 {
    let find = |name: &[u8]| {
        outsecs
            .iter()
            .position(|section| section.name.as_ref() == name)
            .map(|index| index as u32)
    };
    info.init_sec = find(b".init");
    info.fini_sec = find(b".fini");
    info.init_array_sec = find(b".init_array");
    info.fini_array_sec = find(b".fini_array");

    let defined_symbol = |name: Option<&str>| {
        let name = name?;
        matches!(
            resolution.lookup(name.as_bytes())?.def,
            Definition::Section(_) | Definition::Absolute(_)
        )
        .then(|| name.as_bytes().to_vec())
    };
    info.init_name = defined_symbol(init);
    info.fini_name = defined_symbol(fini);

    u64::from(info.init_name.is_some() || info.init_sec.is_some())
        + u64::from(info.fini_name.is_some() || info.fini_sec.is_some())
        + u64::from(info.init_array_sec.is_some()) * 2
        + u64::from(info.fini_array_sec.is_some()) * 2
}

#[expect(
    clippy::too_many_arguments,
    reason = "dynamic flags are independent scalar policy inputs, not one aggregate state"
)]
fn configure_dynamic_flags(
    info: &mut DynInfo,
    got: &GotTable,
    shared: bool,
    pie: bool,
    bind_now: bool,
    symbolic: bool,
    dt_flags: u64,
    dt_flags_1: u64,
) {
    info.dt_flags = 0;
    if bind_now {
        info.dt_flags |= DF_BIND_NOW;
    }
    if symbolic {
        info.dt_flags |= DF_SYMBOLIC;
    }
    if shared
        && got
            .entries
            .iter()
            .any(|(entry, _)| matches!(entry, GotEntry::TpOff(_)))
    {
        info.dt_flags |= DF_STATIC_TLS;
    }
    info.dt_flags_1 = (u64::from(pie && !shared) * DF_1_PIE)
        | (u64::from(info.dt_flags & DF_BIND_NOW != 0) * DF_1_NOW)
        | dt_flags_1;
    info.dt_flags |= dt_flags;
}

#[expect(
    clippy::too_many_arguments,
    reason = "dynamic-table sizing keeps each independent count and policy explicit"
)]
fn configure_dynamic_table(
    info: &mut DynInfo,
    outsecs: &mut OutSecs,
    dynamic_reloc_count: u64,
    use_relr: bool,
    init_fini_tags: u64,
    word: u64,
    shared: bool,
    spare_dynamic_tags: u64,
) {
    info.dyn_count = info.needed_off.len() as u64
        + 4
        + u64::from(!shared)
        + u64::from(info.hash_sec.is_some())
        + u64::from(info.gnu_hash_sec.is_some())
        + u64::from(info.soname_off.is_some())
        + u64::from(info.runpath_off.is_some())
        + u64::from(info.audit_off.is_some())
        + u64::from(info.depaudit_off.is_some())
        + info.filter_offs.len() as u64
        + info.auxiliary_offs.len() as u64
        + init_fini_tags
        + if dynamic_reloc_count > 0 { 3 } else { 0 }
        + u64::from(info.relacount > 0)
        + if use_relr { 3 } else { 0 }
        + if info.plt_sec.is_some() { 4 } else { 0 }
        + u64::from(info.gnu_version_sec.is_some())
        + if info.gnu_version_r_sec.is_some() {
            2
        } else {
            0
        }
        + if info.gnu_version_d_sec.is_some() {
            2
        } else {
            0
        }
        + u64::from(info.dt_flags_1 != 0)
        + u64::from(info.dt_flags != 0)
        + 1
        + spare_dynamic_tags;
    info.dynamic_sec = outsecs
        .get_sec(b".dynamic", SHF_ALLOC | SHF_WRITE, SHT_DYNAMIC)
        .get();
    let section = &mut outsecs[info.dynamic_sec as usize];
    section.align = 8;
    section.size = info.dyn_count * word * 2;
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
    let rel_bytes = if arch.is_32bit() { REL32_SIZE } else { 24 };
    let iplt_section = outsecs.get_sec(b".iplt", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
    outsecs[iplt_section.index()].align = 16;
    outsecs[iplt_section.index()].size = count * IPLT_ENTRY_SIZE;

    let igot_section = outsecs.get_sec(b".igot", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    outsecs[igot_section.index()].align = word;
    outsecs[igot_section.index()].size = count * word;

    let rela_iplt = if routing.in_jmprel || routing.in_rela_dyn {
        None
    } else {
        let (name, section_type) = if arch.is_32bit() {
            (b".rel.iplt".as_slice(), SHT_REL)
        } else {
            (b".rela.iplt".as_slice(), SHT_RELA)
        };
        let section_index = outsecs.get_sec(name, SHF_ALLOC, section_type);
        outsecs[section_index.index()].align = word;
        outsecs[section_index.index()].size = count * rel_bytes;
        Some(section_index.get())
    };
    Some(IfuncSections {
        iplt: iplt_section.get(),
        igot: igot_section.get(),
        rela_iplt,
    })
}

pub(super) fn configure_got_section(
    outsecs: &mut OutSecs,
    got: &GotTable,
    resolution: &Resolution,
    dynamic: bool,
) -> Option<u32> {
    if got.entries.is_empty() && resolution.lookup(b"_GLOBAL_OFFSET_TABLE_").is_none() {
        return None;
    }
    let flags = if dynamic {
        SHF_ALLOC | SHF_WRITE
    } else {
        SHF_ALLOC
    };
    let index = outsecs.get_sec(b".got", flags, SHT_PROGBITS);
    let section = &mut outsecs[index.index()];
    section.flags |= flags;
    section.align = 8;
    section.size = got.size;
    Some(index.get())
}
