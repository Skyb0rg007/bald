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
    /// GNU position-independent outputs (shared libraries and PIEs) need BTI
    /// on PLT0 only: bfd pads entries only in position-dependent executables.
    pub aarch64_shared: bool,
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

/// ARM's default script collects PLT slots into `.got`. An explicit script
/// can claim the linker-created `.got.plt` input into another output instead.
pub fn gnu_arm_combined_got(script: Option<&bald_script_sections::Sections>) -> bool {
    script.is_none_or(|script| match script.place(script.linker_file(), b".got.plt", SHF_ALLOC | SHF_WRITE) {
        None => true,
        Some(bald_script_sections::Place::Into { name, .. }) => name == b".got",
        Some(bald_script_sections::Place::Discard) => false,
    })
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
    tlsdesc_count: u64,
) -> PltLayout {
    let x86 = matches!(arch, Arch::X86_64 | Arch::X86);
    let retpoline = protection.retpoline && x86;
    let ibt = protection.pads && !retpoline;
    let word = arch.word_size();
    let rel_bytes = arch.reloc_entry_size();
    let ifunc_count = if routing.in_jmprel { iplt.keys.len() as u64 } else { 0 };
    if metadata.plt_syms.is_empty() && ifunc_count == 0 && tlsdesc_count == 0 {
        return PltLayout::default();
    }

    let (name, section_type) =
        if arch.uses_rela() { (b".rela.plt".as_slice(), SHT_RELA) } else { (b".rel.plt".as_slice(), SHT_REL) };
    let rela_plt = outsecs.get_payload_sec(name, SHF_ALLOC, section_type);
    let section = &mut outsecs.secs[rela_plt];
    let payload_alignment = word;
    section.size = (metadata.plt_syms.len() as u64 + ifunc_count + tlsdesc_count) * rel_bytes;
    section.set_generated_alignment(payload_alignment);

    if metadata.plt_syms.is_empty() && (tlsdesc_count == 0 || protection.bind_now) {
        return PltLayout { relocations: Some(rela_plt), sections: None };
    }
    let plt_count = metadata.plt_syms.len() as u64;
    // SPARC's loader binds a symbol by rewriting its PLT entry's code, so its
    // `.plt` is writable.
    let sparc = arch == Arch::Sparc64;
    let plt_flags =
        SHF_ALLOC | SHF_EXECINSTR | if sparc { SHF_WRITE } else { 0 } | aarch64_purecode(arch, metadata.lld);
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
    let split_ibt = x86 && ibt;
    let lazy = split_ibt.then(|| {
        let id = outsecs.get_payload_sec(b".plt", plt_flags, SHT_PROGBITS);
        outsecs.secs[id].size = 16 + plt_count * 16;
        outsecs.secs[id].set_generated_alignment(16);
        outsecs.secs[id].entsize = if metadata.lld {
            0
        } else if arch == Arch::X86 {
            4
        } else {
            16
        };
        id
    });
    let code_name = if split_ibt { b".plt.sec".as_slice() } else { code_name };
    let plt = outsecs.get_payload_sec(code_name, plt_flags, SHT_PROGBITS);
    let section = &mut outsecs.secs[plt];
    section.flags |= plt_flags;
    let payload_alignment =
        if protection.arm_got || !metadata.lld && (matches!(arch, Arch::S390x | Arch::M68k) || arch.is_sh4()) {
            4
        } else {
            16
        };
    // An ARM entry opens with a 4-byte Thumb stub; the entry's address, which
    // is also an import's canonical address, is the ARM code after it.
    let stub = if arch.is_arm() && !protection.arm_thumb { 4 } else { 0 };
    let (retpoline_header, retpoline_entry) =
        bald_x86_retpoline::plt_geometry(arch == Arch::X86_64, protection.bind_now);
    let header_size = match arch {
        _ if retpoline => retpoline_header,
        _ if split_ibt => 0,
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
    let entry_pads = ibt && !(aarch64 && protection.aarch64_shared);
    let entry_size = if retpoline {
        retpoline_entry
    } else if split_ibt {
        16
    } else if aarch64 && (entry_pads || protection.pac) {
        24
    } else if arch.is_arm() && protection.arm_long && !protection.arm_thumb {
        20
    } else {
        plt_entry_size(arch)
    };
    section.size = header_size - stub + plt_count * entry_size;
    section.set_generated_alignment(payload_alignment);
    // GNU's x86 backends record each PLT's entry size (i386's lazy one as 4,
    // as UnixWare did) and the GOT word.
    let gnu_x86 = x86 && !metadata.lld;
    if gnu_x86 {
        section.entsize = if arch == Arch::X86 && !split_ibt { 4 } else { entry_size };
    }
    section.size += u64::from(matches!(arch, Arch::Ppc64 | Arch::Ppc64Be))
        * (bald_elf_ppc64::plt_notoc_shift(plt_count)
            + if protection.ppc64_power10_stubs && metadata.canonical_plts.iter().next().is_none() { 0 } else { 32 });
    // It doubles as the `.got.plt` the other targets keep: DT_PLTGOT names it.
    if sparc {
        section.set_generated_alignment(256);
        return PltLayout {
            relocations: Some(rela_plt),
            sections: Some(PltSections {
                lazy: None,
                code: plt,
                got: plt,
                relocations: rela_plt,
                header_size,
                entry_size,
                ibt: false,
                header_ibt: false,
                pac: false,
                retpoline: false,
                thumb: false,
                tlsdesc: false,
            }),
        };
    }
    let got_plt = outsecs.get_payload_sec(table_name, SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let section = &mut outsecs.secs[got_plt];
    section.flags |= SHF_ALLOC | SHF_WRITE;
    section.inputs.set_lazy_binding_slots(true);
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
    if gnu_x86 {
        section.entsize = word;
    }
    PltLayout {
        relocations: Some(rela_plt),
        sections: Some(PltSections {
            lazy,
            code: plt,
            got: got_plt,
            relocations: rela_plt,
            header_size,
            entry_size,
            ibt: entry_pads && (aarch64 || x86),
            header_ibt: ibt && (aarch64 || x86),
            pac: protection.pac && aarch64,
            retpoline,
            thumb: arch.is_arm() && protection.arm_thumb,
            tlsdesc: false,
        }),
    }
}

/// x86's backend reserves its loader words when a script selects GOT/PLT
/// storage, even without call entries. No PLT code or relocation tags exist.
#[cold]
pub fn configure_reserved_got_plt(
    outsecs: &mut OutSecs,
    arch: Arch,
    gnu: bool,
    script: Option<&bald_script_sections::Sections>,
) -> Option<OutputSectionId> {
    if !(matches!(arch, Arch::X86 | Arch::X86_64) || gnu && arch.is_aarch64())
        || script.is_some_and(|script| {
            matches!(
                script.place(script.linker_file(), b".got.plt", SHF_ALLOC | SHF_WRITE),
                Some(bald_script_sections::Place::Discard)
            )
        })
    {
        return None;
    }
    let id = outsecs.get_payload_sec(b".got.plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let section = &mut outsecs.secs[id];
    section.flags |= SHF_ALLOC | SHF_WRITE;
    let payload_alignment = arch.word_size();
    section.size = arch.got_plt_reserved() * arch.word_size();
    section.set_generated_alignment(payload_alignment);
    Some(id)
}

/// lld marks AArch64's `.plt` and `.iplt` SHF_AARCH64_PURECODE: their
/// entries only load from `.got.plt`.
pub(crate) fn aarch64_purecode(arch: Arch, lld: bool) -> u64 {
    if lld && arch.is_aarch64() { 0x2000_0000 } else { 0 }
}
