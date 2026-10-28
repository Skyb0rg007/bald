//! The PLT's sections in a dynamic image: `.rel[a].plt`, the entries'
//! code, and the slots the loader fills, sized for the target's PLT forms.

use bald_elf_arch_dynamic::{SH4_ABSOLUTE_PLT0_SIZE, plt_entry_size, plt0_size};
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_PROGBITS, SHT_REL, SHT_RELA};
use bald_layout_dyn_got::IfuncRouting;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::OutSecs;
use bald_layout_types::{DynamicMetadata, IpltTable, PltSections};

/// The PLT's relocation section and, when there are entries, its sections.
#[derive(Clone, Copy, Default)]
pub struct PltLayout {
    pub relocations: Option<OutputSectionId>,
    pub sections: Option<PltSections>,
}

/// What the PLT's entries guard against: landing pads (IBT, BTI) and
/// AArch64 pointer authentication.
#[derive(Clone, Copy)]
pub struct PltProtection {
    pub pads: bool,
    pub pac: bool,
    /// ARM `--long-plt`: four ARM instructions reach any `.got.plt` slot.
    pub arm_long: bool,
    pub arm_thumb: bool,
    pub ppc64_power10_stubs: bool,
    /// `-z retpolineplt` (x86 only), which takes the place of landing pads
    /// as in lld; under `bind_now` x86-64's entries have no lazy path.
    pub retpoline: bool,
    pub bind_now: bool,
    /// A shared library or PIE, whose SH-4 PLT0 computes its own address.
    pub pic: bool,
    /// GNU ARM combines the PLT header/slots and normal entries in .got.
    pub arm_got: bool,
}

/// Size `.rel[a].plt` and the PLT's code and slot sections.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn configure_plt_relocations(
    metadata: &DynamicMetadata,
    outsecs: &mut OutSecs,
    iplt: &IpltTable,
    routing: IfuncRouting,
    arch: Arch,
    protection: PltProtection,
) -> PltLayout {
    let x86 = matches!(arch, Arch::X86_64 | Arch::X86);
    let retpoline = protection.retpoline && x86;
    let ibt = protection.pads && !retpoline;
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
    let section = &mut outsecs.secs[rela_plt];
    let payload_alignment = word;
    section.size = (metadata.plt_syms.len() as u64 + ifunc_count) * rel_bytes;
    section.set_generated_alignment(payload_alignment);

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
    // PowerPC's names are GNU ld's (ppc64, and ppc32's secure PLT): the
    // call stubs and lazy-binding resolver are `.glink`, which ld's scripts
    // put in `.text`, and `.plt` is the psABI's table of loader-filled
    // slots (the `.got.plt` of other targets), RELRO under `-z now`.
    let gnu_ppc = arch.is_ppc64() || arch == Arch::Ppc32;
    let (code_name, table_name) = if gnu_ppc {
        (b".glink".as_slice(), b".plt".as_slice())
    } else if protection.arm_got {
        (b".plt".as_slice(), b".got".as_slice())
    } else {
        (b".plt".as_slice(), b".got.plt".as_slice())
    };
    let plt = outsecs.get_payload_sec(code_name, plt_flags, SHT_PROGBITS);
    let section = &mut outsecs.secs[plt];
    let payload_alignment = 16;
    // An ARM entry opens with a 4-byte Thumb stub; the entry's address, which
    // is also an import's canonical address, is the ARM code after it.
    let stub = if arch.is_arm() && !protection.arm_thumb {
        4
    } else {
        0
    };
    let (retpoline_header, retpoline_entry) =
        bald_x86_retpoline::plt_geometry(arch == Arch::X86_64, protection.bind_now);
    let header_size = match arch {
        _ if retpoline => retpoline_header,
        Arch::X86_64 if ibt => 32,
        Arch::Arm | Arch::ArmBe if protection.arm_thumb => 32,
        // ppc64's header carries a lazy-binding stub per entry, and its call
        // stubs are repeated for Power10 callers after the ordinary ones.
        Arch::Ppc64 | Arch::Ppc64Be => bald_elf_ppc64::plt_header_size(plt_count),
        Arch::Ppc64V1 => bald_elf_ppc64::v1_plt_header_size(plt_count),
        Arch::Sh4 | Arch::Sh4Be if !protection.pic => SH4_ABSOLUTE_PLT0_SIZE,
        _ => plt0_size(arch) + stub,
    };
    // AArch64's `bti c` and `autia1716` do not fit the 16-byte entry; like
    // GNU ld, every entry then takes 24 bytes.
    let aarch64 = arch.is_aarch64();
    let entry_size = if retpoline {
        retpoline_entry
    } else if arch == Arch::X86 && ibt {
        32
    } else if aarch64 && (protection.pads || protection.pac) {
        24
    } else if arch.is_arm() && protection.arm_long && !protection.arm_thumb {
        20
    } else {
        plt_entry_size(arch)
    };
    section.size = header_size - stub + plt_count * entry_size;
    section.set_generated_alignment(payload_alignment);
    section.size += u64::from(matches!(arch, Arch::Ppc64 | Arch::Ppc64Be))
        * (bald_elf_ppc64::plt_notoc_shift(plt_count)
            + if protection.ppc64_power10_stubs && metadata.canonical_plts.iter().next().is_none() {
                0
            } else {
                32
            });
    // It doubles as the `.got.plt` the other targets keep: DT_PLTGOT names it.
    if sparc {
        section.set_generated_alignment(256);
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
                retpoline: false,
                thumb: false,
            }),
        };
    }
    let got_plt = outsecs.get_sec(table_name, SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let section = &mut outsecs.secs[got_plt];
    section.inputs.set_lazy_binding_slots(protection.arm_got);
    if gnu_ppc {
        // A script's `.plt : { *(.plt) }` made it with the flags other
        // targets' `.plt` has; ppc64's holds data, not code.
        section.flags = section.flags & !SHF_EXECINSTR | SHF_WRITE;
    }
    let payload_alignment = word;
    section.size = match arch {
        // Descriptors, not words.
        Arch::Ppc64V1 => bald_elf_ppc64::v1_got_plt_size(plt_count),
        _ => (arch.got_plt_reserved() + plt_count) * word,
    };
    section.set_generated_alignment(payload_alignment);
    PltLayout {
        relocations: Some(rela_plt),
        sections: Some(PltSections {
            code: plt,
            got: got_plt,
            relocations: rela_plt,
            header_size,
            entry_size,
            ibt: ibt && (aarch64 || x86),
            pac: protection.pac && aarch64,
            retpoline,
            thumb: arch.is_arm() && protection.arm_thumb,
        }),
    }
}

/// x86's backend reserves its loader words when a script selects GOT/PLT
/// storage, even without call entries. No PLT code or relocation tags exist.
#[cold]
pub fn configure_reserved_got_plt(
    outsecs: &mut OutSecs,
    arch: Arch,
    script: Option<&bald_script_sections::Sections>,
) -> Option<OutputSectionId> {
    if !matches!(arch, Arch::X86 | Arch::X86_64)
        || script.is_some_and(|script| {
            matches!(
                script.place(script.linker_file(), b".got.plt", SHF_ALLOC | SHF_WRITE),
                Some(bald_script_sections::Place::Discard)
            )
        })
    {
        return None;
    }
    let id = outsecs.get_sec(b".got.plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let section = &mut outsecs.secs[id];
    let payload_alignment = arch.word_size();
    section.size = arch.got_plt_reserved() * arch.word_size();
    section.set_generated_alignment(payload_alignment);
    Some(id)
}

/// GNU emits PLT CFI when input records supply a CIE, even after FDE GC.
pub fn attach_unwind(
    files: &[bald_input_types::FileRef<'_>],
    outsecs: &[bald_layout_merge_types::OutputSection],
    info: Option<&bald_layout_types::DynInfo>,
    eh: &mut bald_eh_frame_types::EhFrames,
    (enabled, convert): (bool, bool),
) -> anyhow::Result<()> {
    if convert {
        bald_eh_frame_policy::rewrite::prepare(files, eh)?;
    }
    let Some(info) = info.filter(|info| {
        enabled
            && !info.metadata.lld
            && matches!(
                info.metadata.arch,
                bald_elf_types::Arch::X86_64 | bald_elf_types::Arch::X86
            )
            // GNU also synthesizes PLT CFI from an input larger than its
            // minimum unwind header after every function FDE was collected.
            && (!eh.frags.is_empty() || eh.header_check)
    }) else {
        return Ok(());
    };
    let Some(plt) = info.layout.plt.entries().filter(|plt| !plt.retpoline) else {
        return Ok(());
    };
    let x64 = info.metadata.arch == bald_elf_types::Arch::X86_64;
    let standard = bald_plt_unwind::cie(x64);
    let mut reusable = None;
    for frag in &eh.frags {
        if matches!(frag.kind, bald_eh_frame_types::FragKind::Cie)
            && eh
                .rewrites
                .as_deref()
                .is_none_or(|plan| plan.record(frag.out_off).is_none())
            && bald_eh_frame::frag_bytes(files, frag)? == standard
        {
            let file = &files[frag.section.file().index()];
            if !file
                .relas_for(frag.section.section().index())?
                .iter()
                .any(|relocation| {
                    (u64::from(frag.in_off)..u64::from(frag.in_off) + u64::from(frag.len))
                        .contains(&{ relocation.r_offset })
                })
            {
                reusable = Some(frag.out_off);
                break;
            }
        }
    }
    let kind = if !plt.ibt {
        bald_plt_unwind::Kind::Classic
    } else if x64 {
        bald_plt_unwind::Kind::Ibt64
    } else {
        bald_plt_unwind::Kind::Ibt32
    };
    // The synthetic-only payload still needs its ordinary terminator.
    eh.size = eh.size.max(4);
    let plan = bald_plt_unwind::Plan::new(
        x64,
        eh.size - 4,
        reusable,
        &[bald_plt_unwind::Code {
            section: plt.code,
            offset: 0,
            size: outsecs[plt.code].size,
            kind,
        }],
    )?;
    eh.size += plan.size;
    eh.fde_count += plan.count();
    eh.plt_unwind = Some(Box::new(plan));
    Ok(())
}
