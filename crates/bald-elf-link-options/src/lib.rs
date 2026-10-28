use anyhow::Result;
use bald_args_elf::{DebugCompress, LinkArgs};
use bald_dynamic::SharedObject;
use bald_elf_types::Arch;
use bald_input_types::FileRef;
use bald_layout_control::SeparateCode;
use bald_layout_options::{
    DynamicOptions, ImageOptions, Options, ScriptOptions, SectionOptions, SymbolOptions,
    TargetOptions, Tuning,
};
use rustc_hash::FxHashSet;
pub struct LinkOptionsInputs<'a> {
    pub diagnostics: &'a bald_args_diagnostics::Diagnostics,
    pub early_defined: Option<&'a Vec<bald_script_early::Defined>>,
    pub tuning: Tuning,
    pub args: &'a LinkArgs<'a, 'a>,
    pub files: &'a [FileRef<'a>],
    pub dsos: &'a [SharedObject<'a>],
    /// The libraries loaded for the DT_NEEDED of `dsos` (GNU ld).
    pub needed: &'a bald_layout_dyn_common::needed::NeededLibraries<'a>,
    pub file_indices: &'a [usize],
    pub dso_indices: &'a [usize],
    pub excluded_lto_symbols: &'a FxHashSet<Vec<u8>>,
    pub has_lto: bool,
    pub rpath: Option<&'a str>,
}

/// Ignore byte-order switches where the frontend has no alternate target.
pub fn ignores_byte_order(elf: &bald_args_elf::ElfArgs, arch: Arch) -> bool {
    elf.optimization
        .big_endian
        .is_some_and(|big| big != arch.big_endian())
        && (elf.linking.ld_lld
            || matches!(
                arch,
                Arch::X86
                    | Arch::X86_64
                    | Arch::LoongArch64
                    | Arch::LoongArch32
                    | Arch::Sparc64
                    | Arch::M68k
                    | Arch::S390x
            ))
}

/// In-place RELA `--gdb-index` reads GNU pubnames/pubtypes from the inputs.
pub fn omit_gnu_pubnames(args: &LinkArgs<'_, '_>, arch: Arch) -> bool {
    args.elf.diagnostics.gdb_index
        && args.elf.diagnostics.separate_debug_file.is_none()
        && !args.elf.output_kind.is_relocatable()
        && !args.common.strip_debug
        && !args.common.strip_all
        && matches!(
            arch,
            Arch::X86_64 | Arch::Aarch64 | Arch::Riscv64 | Arch::LoongArch64 | Arch::LoongArch32
        )
}

/// Whether the mapped image needs no later format or debug rewrite.
pub fn output_final_at_write(args: &LinkArgs<'_, '_>) -> bool {
    args.elf.optimization.oformat.is_none()
        && !args.elf.diagnostics.gdb_index
        && !args.elf.diagnostics.debug_names
        && args.elf.diagnostics.separate_debug_file.is_none()
}

/// Whether RELA places hold their link-time values. RISC-V static PIEs
/// require zero places; SPARC's loader adds the place to its RELA addend.
/// `--[no-]apply-dynamic-relocs` explicitly overrides those defaults.
pub fn apply_dynamic_relocs(args: &LinkArgs<'_, '_>, arch: Arch) -> bool {
    args.elf
        .layout
        .content
        .apply_dynamic_relocs
        .unwrap_or(!matches!(
            arch,
            Arch::Riscv64 | Arch::Riscv64Be | Arch::Sparc64
        ))
}

/// The PT_INTERP path: `-dynamic-linker`'s, none after `--no-dynamic-linker`,
/// and otherwise the target's glibc loader, as its GCC driver would name it
/// (GNU ld's own built-in defaults, such as x86-64's `/lib/ld64.so.1`, name
/// loaders no Linux system has).
fn dynamic_linker<'a>(args: &'a LinkArgs<'_, '_>, arch: Arch, e_flags: u32) -> &'a str {
    let given = &args.elf.layout.dynamic_linker;
    if args.elf.layout.dynamic_linker_given || given.is_empty() {
        return given;
    }
    if args.elf.linking.ld_lld {
        return "";
    }
    let riscv = e_flags & 0x6;
    let loongarch = e_flags & bald_elf_loongarch::EF_LOONGARCH_ABI_MODIFIER_MASK;
    match arch {
        Arch::X86_64 => "/lib64/ld-linux-x86-64.so.2",
        Arch::X86 => "/lib/ld-linux.so.2",
        Arch::Aarch64 => "/lib/ld-linux-aarch64.so.1",
        Arch::Aarch64Be => "/lib/ld-linux-aarch64_be.so.1",
        Arch::Riscv64 | Arch::Riscv64Be => match riscv {
            0 => "/lib/ld-linux-riscv64-lp64.so.1",
            2 => "/lib/ld-linux-riscv64-lp64f.so.1",
            _ => "/lib/ld-linux-riscv64-lp64d.so.1",
        },
        Arch::Riscv32 | Arch::Riscv32Be => match riscv {
            0 => "/lib/ld-linux-riscv32-ilp32.so.1",
            2 => "/lib/ld-linux-riscv32-ilp32f.so.1",
            _ => "/lib/ld-linux-riscv32-ilp32d.so.1",
        },
        Arch::Arm | Arch::ArmBe if e_flags & bald_elf_arm::EF_ARM_ABI_FLOAT_HARD != 0 => {
            "/lib/ld-linux-armhf.so.3"
        }
        Arch::Arm | Arch::ArmBe => "/lib/ld-linux.so.3",
        Arch::Ppc64 | Arch::Ppc64Be => "/lib64/ld64.so.2",
        Arch::Ppc64V1 => "/lib64/ld64.so.1",
        Arch::S390x => "/lib/ld64.so.1",
        Arch::Ppc32 | Arch::M68k => "/lib/ld.so.1",
        Arch::LoongArch64 => match loongarch {
            1 => "/lib64/ld-linux-loongarch-lp64s.so.1",
            2 => "/lib64/ld-linux-loongarch-lp64f.so.1",
            _ => "/lib64/ld-linux-loongarch-lp64d.so.1",
        },
        Arch::LoongArch32 => match loongarch {
            1 => "/lib32/ld-linux-loongarch-ilp32s.so.1",
            2 => "/lib32/ld-linux-loongarch-ilp32f.so.1",
            _ => "/lib32/ld-linux-loongarch-ilp32d.so.1",
        },
        Arch::Sparc64 => "/lib64/ld-linux.so.2",
        Arch::Sh4 | Arch::Sh4Be => "/lib/ld-linux.so.2",
    }
}

pub fn build(inputs: LinkOptionsInputs<'_>) -> Result<Options<'_>> {
    let LinkOptionsInputs {
        diagnostics,
        early_defined,
        tuning,
        args,
        files,
        dsos,
        needed,
        file_indices,
        dso_indices,
        excluded_lto_symbols,
        has_lto,
        rpath,
    } = inputs;
    if !args.elf.output_kind.is_shared()
        && (!args.elf.dynamic.filter.is_empty() || !args.elf.dynamic.auxiliary.is_empty())
    {
        anyhow::bail!("-f and -F may not be used without -shared");
    }
    if args.elf.linking.ld_lld {
        validate_merge_strings(files)?;
    }
    // lld: an ordering file is the whole order, so it turns call-graph
    // sorting off, and naming a call graph as well is an error.
    let symbol_order = &args.elf.layout.symbol_order;
    if !symbol_order.is_empty() && !args.elf.optimization.call_graph_order.is_empty() {
        return Err(bald_error::invalid_invocation(
            "--symbol-ordering-file and --call-graph-ordering-file may not be used together",
        ));
    }
    // Target architecture: inferred from the first regular object, or from a
    // DSO when the link contains no regular objects, and required to match
    // across all inputs (no cross-arch links).
    let arch = files
        .iter()
        .find_map(|f| Arch::from_ident(f.e_machine, f.elf32, f.big_endian))
        .or_else(|| {
            dsos.iter()
                .find_map(|dso| Arch::from_ident(dso.e_machine, dso.elf32, dso.big_endian))
        })
        .or(args.elf.optimization.emulation)
        .unwrap_or(Arch::X86_64);
    let arch = if arch == Arch::Ppc64V1 {
        let abi = files
            .iter()
            .map(|f| (f.e_machine, f.e_flags))
            .chain(dsos.iter().map(|d| (d.e_machine, d.e_flags)))
            .find_map(|(machine, flags)| {
                (machine == bald_elf_types::EM_PPC64 && flags & 3 != 0).then_some(flags & 3)
            });
        if abi == Some(2) || (abi.is_none() && args.elf.linking.ld_lld) {
            Arch::Ppc64Be
        } else {
            arch
        }
    } else {
        arch
    };
    // -EB/-EL name a byte order; the inputs name the target, which has one.
    if let Some(big) = args.elf.optimization.big_endian
        && big != arch.big_endian()
        && !ignores_byte_order(args.elf, arch)
    {
        return Err(bald_error::invalid_invocation(format!(
            "-E{} does not match the link's {} target {arch:?}",
            if big { 'B' } else { 'L' },
            if big { "little-endian" } else { "big-endian" },
        )));
    }
    if let Some(want) = args.elf.optimization.emulation
        && (want.e_machine(), want.is_32bit(), want.big_endian())
            != (arch.e_machine(), arch.is_32bit(), arch.big_endian())
    {
        // When only the byte order differs, say so, as GNU ld does ("compiled
        // for a big endian system and target is little endian").
        let order = |big: bool| if big { "big-endian" } else { "little-endian" };
        return Err(bald_error::invalid_invocation(
            if (want.e_machine(), want.is_32bit()) == (arch.e_machine(), arch.is_32bit()) {
                format!(
                    "the -m emulation names {want:?}, a {} target, but the inputs are {} ({arch:?})",
                    order(want.big_endian()),
                    order(arch.big_endian()),
                )
            } else {
                format!("the -m emulation names {want:?}, but the inputs are {arch:?}")
            },
        ));
    }
    // Big-endian ARM objects are BE32; a final link makes them BE8, turning
    // the code around (mold's form, and the only one ARMv7 runs). A BE32
    // image is refused by name, as mold does.
    let relocatable = args.elf.output_kind.is_relocatable();
    if args.elf.diagnostics.debug_names {
        if relocatable {
            return Err(bald_error::invalid_invocation(
                "-r and --debug-names may not be used together",
            ));
        }
        if args.elf.layout.no_section_headers || args.elf.optimization.oformat.is_some() {
            return Err(bald_error::invalid_invocation(
                "--debug-names requires ELF output with section headers",
            ));
        }
    }
    match (arch, args.elf.optimization.arm_be8) {
        (Arch::Arm, Some(true)) if args.elf.linking.ld_lld => {}
        (Arch::ArmBe, Some(true)) => {}
        (Arch::ArmBe, _) if relocatable => {}
        (Arch::ArmBe, _) => {
            return Err(bald_error::unsupported(
                "a big-endian ARM link needs --be8: BE32 images (--be32, or neither \
                 option) are not implemented",
            ));
        }
        (_, Some(be8)) => {
            return Err(bald_error::invalid_invocation(format!(
                "--be{} applies to big-endian ARM only, not the link's {arch:?} target",
                if be8 { 8 } else { 32 }
            )));
        }
        _ => {}
    }
    validate_target_options(args, arch, diagnostics)?;
    // lld's -z rel and -z rela choose the dynamic relocation format; bald
    // writes the target's own (REL on i386 and ARM, RELA elsewhere), so a
    // request for the other is refused rather than ignored. ld.bfd ignores
    // both with a warning, and so does bald run as GNU ld (the driver drops
    // them).
    if let Some(rela) = args.elf.linking.z_flags.dynamic_rela
        && rela != arch.uses_rela()
        && !relocatable
    {
        return Err(bald_error::unsupported(format!(
            "-z {} is not implemented for {arch:?}: bald writes its dynamic relocations as {}",
            if rela { "rela" } else { "rel" },
            if rela { "REL" } else { "RELA" },
        )));
    }
    // A REL target keeps its addends in the relocated places, so there is
    // nothing to leave out; mold refuses the request there too.
    // SH writes RELA, but glibc's SH loader still reads in-place addends.
    if args.elf.layout.content.apply_dynamic_relocs == Some(false)
        && (!arch.uses_rela() || matches!(arch, Arch::Sh4 | Arch::Sh4Be))
    {
        return Err(bald_error::unsupported(format!(
            "--no-apply-dynamic-relocs may not be used on {arch:?}: its dynamic relocations keep their addends in place"
        )));
    }
    if args.elf.layout.content.apply_dynamic_relocs == Some(true) && arch == Arch::Sparc64 {
        return Err(bald_error::unsupported(
            "--apply-dynamic-relocs may not be used on Sparc64: its loader adds the \
             place's contents to the relocation's addend",
        ));
    }
    if let Some(bad) = files
        .iter()
        // EM_NONE means the input has no architecture to disagree with —
        // a `-b binary` blob, which belongs in a link for any machine.
        .filter(|f| f.e_machine != 0)
        .find(|f| {
            Arch::from_ident(f.e_machine, f.elf32, f.big_endian)
                != Some(if arch == Arch::Ppc64Be {
                    Arch::Ppc64V1
                } else {
                    arch
                })
        })
    {
        return Err(machine_mismatch(
            "object",
            bad.name,
            bad.e_machine,
            bad.elf32,
            bad.big_endian,
            arch,
        ));
    }
    // Events select the first declaration and its endian alternative before validation.
    if let Some(want) = args.elf.script.script_targets.first() {
        let matches = bald_script_targets::format_matches(want, arch, args.elf.linking.ld_lld)
            .ok_or_else(|| {
                bald_error::invalid_invocation(format!("unknown output format `{want}`"))
            })?;
        if !matches {
            return Err(bald_error::invalid_invocation(format!(
                "the linker script is written for {want}, but this link is {arch:?}"
            )));
        }
    }
    if let Some(name) = &args.elf.script.script_output_arch
        && !bald_script_targets::architecture_matches(name, arch)
    {
        return Err(bald_error::invalid_invocation(format!(
            "the linker script is written for {name}, but this link is {arch:?}"
        )));
    }
    if let Some(bad) = dsos.iter().find(|dso| {
        Arch::from_ident(dso.e_machine, dso.elf32, dso.big_endian)
            != Some(if arch == Arch::Ppc64Be {
                Arch::Ppc64V1
            } else {
                arch
            })
    }) {
        return Err(machine_mismatch(
            "shared object",
            &bad.name,
            bad.e_machine,
            bad.elf32,
            bad.big_endian,
            arch,
        ));
    }
    // Processor-specific header flags. RISC-V capability bits accumulate,
    // while ABI selectors must agree. GNU ld merges DSOs' flags too; ld.lld
    // reads regular objects only. The same helper validates relocatable
    // links, which have no DSO inputs.
    let object_flags = files
        .iter()
        .filter(|file| file.e_machine == arch.e_machine())
        .map(|file| file.e_flags);
    let dso_flags = dsos.iter().map(|dso| dso.e_flags);
    if relocatable
        && args.elf.layout.gc_sections
        && !args.elf.linking.ld_lld
        && !args.common.entry_explicit
        && !args.common.entry_from_script
        && args.elf.dynamic.undefined.is_empty()
        && args.common.init.is_none()
        && args.elf.linking.fini.is_none()
        && !args.elf.linking.gc_keep_exported
    {
        anyhow::bail!("--gc-sections with -r requires a root specified by -e or -u");
    }
    let e_flags = if arch.is_riscv() {
        // GNU ld's --no-warn-mismatch leaves out of the merge each input
        // whose float ABI or RVE bit disagrees with the first's (ld.lld
        // refuses it anyway).
        let relax = args.elf.linking.z_flags.no_warn_mismatch && !args.elf.linking.ld_lld;
        let ld_lld = args.elf.linking.ld_lld;
        let mut flags = object_flags.chain(dso_flags.filter(|_| !ld_lld)).peekable();
        let first = flags.peek().copied().unwrap_or(0);
        let flags = flags.filter(|&next| !relax || (first ^ next) & RISCV_ABI_SELECTORS == 0);
        bald_input_types::merge_riscv_eflags(arch, flags)?
    } else if arch.is_sh4() {
        // GNU ld merges regular objects only; libc.so says sh4 while crt1.o
        // says sh1, and the output claims what the linked code needs.
        bald_elf_sh4::merge_eflags(object_flags).map_err(anyhow::Error::msg)?
    } else if arch == Arch::M68k {
        bald_elf_m68k::merge_eflags(object_flags).map_err(anyhow::Error::msg)?
    } else if arch.is_arm() {
        if args.elf.linking.ld_lld
            && arch.big_endian()
            && args.elf.optimization.arm.fix_cortex_a8 == Some(true)
            && !relocatable
        {
            anyhow::bail!("--fix-cortex-a8 is not supported on big endian targets");
        }
        // EABI version and float ABI must agree; a DSO's float ABI binds
        // the calls made into it as much as an object's does.
        let arm_flags = files
            .iter()
            .filter(|file| file.e_machine == arch.e_machine())
            .map(|file| {
                (
                    file.name,
                    if args.elf.linking.ld_lld {
                        file.e_flags
                            & !(bald_elf_arm::EF_ARM_ABI_FLOAT_HARD
                                | bald_elf_arm::EF_ARM_ABI_FLOAT_SOFT)
                    } else {
                        file.e_flags
                    },
                )
            });
        let flags = bald_elf_arm::merge_eflags(
            arm_flags.chain(dsos.iter().map(|dso| (&*dso.name, dso.e_flags))),
            arch.big_endian(),
        )?;
        let flags = if args.elf.linking.ld_lld {
            (flags & !(bald_elf_arm::EF_ARM_ABI_FLOAT_HARD | bald_elf_arm::EF_ARM_ABI_FLOAT_SOFT))
                | bald_arm_attributes::lld_float_flags(files, arch.big_endian())?
        } else {
            flags
        };
        let be8 = arch.big_endian() && !relocatable;
        flags | if be8 { bald_elf_arm::EF_ARM_BE8 } else { 0 }
    } else if arch == Arch::Sparc64 {
        // Regular objects only, as GNU ld merges them.
        bald_elf_sparc64::merge_eflags(object_flags).map_err(anyhow::Error::msg)?
    } else if arch.is_loongarch() {
        if args.elf.linking.ld_lld
            && files
                .iter()
                .filter(|file| file.e_machine == arch.e_machine())
                .map(|file| file.e_flags)
                .chain(dsos.iter().map(|dso| dso.e_flags))
                .any(|flags| {
                    flags & bald_elf_loongarch::EF_LOONGARCH_OBJABI_MASK
                        != bald_elf_loongarch::EF_LOONGARCH_OBJABI_V1
                })
        {
            anyhow::bail!("unsupported object file ABI version");
        }
        bald_elf_loongarch::merge_eflags(object_flags.chain(dso_flags))
            .map_err(anyhow::Error::msg)?
    } else if arch.is_ppc64() {
        let expected = if arch == Arch::Ppc64V1 { 1 } else { 2 };
        for (name, flags) in files
            .iter()
            .filter(|f| f.e_machine == arch.e_machine())
            .map(|f| (f.name, f.e_flags))
            .chain(dsos.iter().map(|d| (&*d.name, d.e_flags)))
        {
            let abi = flags & bald_elf_ppc64_abi::EF_PPC64_ABI;
            if abi != 0 && abi != expected {
                return Err(bald_error::unsupported(format!(
                    "{name}: ppc64 ELFv{abi} ABI is incompatible with ELFv{expected}"
                )));
            }
        }
        expected
    } else {
        object_flags.chain(dso_flags).next().unwrap_or(0)
    };
    // The GNU ABI claim travels from the inputs the way bfd merges it: one
    // object using a GNU extension makes the output claim it, so a reader can
    // decode the STB_/STT_ values that extension uses.
    let osabi = args.elf.optimization.osabi.unwrap_or_else(|| {
        if files.iter().any(|f| f.gnu_osabi) {
            bald_elf_types::ELFOSABI_GNU
        } else {
            0
        }
    });
    let target = TargetOptions {
        aarch64_branch_range: tuning.aarch64_branch_range,
        ppc64_power10_stubs: arch.is_ppc64()
            && bald_ppc64_calls::power10_stubs(
                args.elf.optimization.power10_stubs,
                args.elf.linking.ld_lld,
                files,
            ),
        arch,
        output_machine: bald_script_targets::output_machine(
            args.elf.script.script_targets.first().map(String::as_str),
            args.elf.optimization.big_endian,
            arch,
            args.elf.linking.ld_lld,
        ),
        e_flags,
        osabi,
        x86_call_nop: args.elf.linking.z_flags.call_nop,
        x86_no_reloc_overflow: args.elf.linking.z_flags.no_reloc_overflow,
        arm: args.elf.optimization.arm,
        page_size: args.elf.layout.max_page_size.unwrap_or_else(|| {
            arch.default_max_page_size()
                .max(args.elf.linking.z_flags.common_page_size.unwrap_or(0))
        }),
        common_page_size: args
            .elf
            .linking
            .z_flags
            .common_page_size
            .unwrap_or_else(|| {
                4096.min(
                    args.elf
                        .layout
                        .max_page_size
                        .unwrap_or_else(|| arch.default_max_page_size()),
                )
            }),
        relax: args.elf.optimization.relax,
        relax_gp: args.elf.optimization.relax_gp,
        branch_to_branch: args.elf.optimization.branch_to_branch,
        optimize_bb_jumps: args.elf.optimization.optimize_bb_jumps,
        errata: bald_aarch64_errata_types::Errata {
            a53_843419: args.elf.optimization.fix_cortex_a53_843419,
            a53_843419_adr: args.elf.optimization.fix_cortex_a53_843419_adr,
            // Decided by layout, which knows the merged attributes.
            cortex_a8: false,
            v4bx_interworking: args.elf.optimization.arm.fix_v4bx
                == bald_args_elf::FixV4bx::Interworking,
            a53_835769: args.elf.optimization.fix_cortex_a53_835769,
            vfp11: args.elf.optimization.arm.vfp11,
            stm32l4xx: args.elf.optimization.arm.stm32l4xx,
        },
    };
    if args.elf.linking.ld_lld
        && !relocatable
        && args.elf.layout.execstack != Some(true)
        && let Some(file) = files
            .iter()
            .find(|file| file.section_features.stack_note() == Some(true))
    {
        anyhow::bail!(
            "{}: requires an executable stack, but -z execstack is not specified",
            file.name
        );
    }
    // GNU ld reduces the inputs' stack notes itself, with a missing note
    // counting on most targets; ld.lld ignores them by default.
    let gnu_stack = (!args.elf.linking.ld_lld && args.elf.layout.execstack.is_none()).then(|| {
        let z = &args.elf.linking.z_flags;
        bald_elf_stack_policy::gnu(
            files,
            arch.e_machine(),
            // A partial link writes the inputs' note, not a stack size.
            if relocatable {
                0
            } else {
                z.stack_size.unwrap_or(0)
            },
            z.execstack_if_needed,
        )
    });
    let image = ImageOptions {
        entry: args.common.entry_name(),
        thumb_entry: args.common.thumb_entry,
        // ld warns about the entry it was told to use; a shared library is
        // told only by `-e`, and a replacing script displaces the default
        // script's `ENTRY(_start)`.
        entry_warning: args.common.entry_explicit
            || (!args.elf.output_kind.is_shared()
                && (args.common.entry_from_script
                    || args
                        .elf
                        .script
                        .script_sections
                        .as_ref()
                        .is_none_or(|sc| sc.insert().is_some()))),
        pie: args.elf.output_kind.is_pie(),
        execstack: (args.elf.layout.execstack).or(gnu_stack.map(|stack| stack.exec)),
        missing_stack_note: gnu_stack.and_then(|stack| stack.missing),
        just_symbols: &args.elf.linking.just_symbols,
        build_id: args.elf.layout.build_id.as_ref(),
        package_metadata: args.elf.layout.package_metadata.as_deref(),
        no_section_headers: args.elf.layout.no_section_headers,
        magic: args.elf.layout.magic,
        // GNU ld's `-z noseparate-code` maps read-only data with the code,
        // whatever `--rosegment` says; lld keeps its R segment.
        rosegment: args.elf.layout.rosegment
            && (args.elf.linking.ld_lld
                || args
                    .elf
                    .layout
                    .control
                    .builtin_separate_code(arch, args.elf.optimization.execute_only)
                    != SeparateCode::Off),
        // A re-placing patch turns spare headers into its segments.
        spare_program_headers: (args.elf.layout.spare_program_headers)
            .unwrap_or(if args.elf.linking.incremental { 4 } else { 0 }),
        headerless: args.elf.optimization.oformat.is_some(),
        memtag: args.elf.optimization.memtag,
        cet: args.elf.linking.z_flags.cet,
        execute_only: args.elf.optimization.execute_only,
        // `-z nognustack` writes no PT_GNU_STACK, whose p_memsz is the size.
        dead_reloc: &args.elf.linking.z_flags.dead_reloc,
        gnu_stack: (!args.elf.linking.z_flags.nognustack
            && gnu_stack.is_none_or(|stack| stack.header))
        .then(|| args.elf.linking.z_flags.stack_size.unwrap_or(0)),
        shared: args.elf.output_kind.is_shared(),
        incremental: args.elf.linking.incremental && !args.elf.output_kind.is_relocatable(),
        relocatable: args.elf.output_kind.is_relocatable(),
        image_base: args.common.image_base,
        check_sections: args.elf.optimization.check_sections,
        control: &args.elf.layout.control,
    };
    let stripped_relocations = !args.elf.linking.ld_lld
        && args.common.strip_all
        && args.elf.optimization.emit_relocs
        && !args.elf.output_kind.is_relocatable();
    let sections = SectionOptions {
        section_order: args.elf.layout.section_order.clone(),
        unique: args
            .elf
            .layout
            .unique
            .as_deref()
            .map(bald_symbol_pattern::Pattern::parse),
        balanced_order: &args.elf.optimization.balanced_order,
        call_graph_profile_sort: if symbol_order.is_empty() {
            args.elf.optimization.call_graph_profile_sort
        } else {
            bald_call_graph_types::CallGraphProfileSort::None
        },
        call_graph_order: &args.elf.optimization.call_graph_order,
        print_symbol_order: args.elf.diagnostics.print_symbol_order.as_deref(),
        // Partial links compress the finished image in their writer.
        // Final incremental links rebuild blobs when their contents change.
        compress_debug: if args.elf.output_kind.is_relocatable() {
            DebugCompress::None
        } else {
            args.elf.layout.compress_debug
        },
        compress_sections: if args.elf.output_kind.is_relocatable() {
            Vec::new()
        } else {
            args.elf
                .layout
                .compress_rules
                .iter()
                .map(|(glob, scheme)| (bald_symbol_pattern::Pattern::parse(glob), *scheme))
                .collect()
        },
        strip_debug: args.common.strip_debug || args.common.strip_all,
        strip_debug_gdb: args.common.strip_debug_gdb,
        omit_gnu_pubnames: omit_gnu_pubnames(args, arch),
        strip_all: args.common.strip_all && !stripped_relocations,
        discard_locals: args.common.discard_locals,
        temporaries: args.common.temporaries,
        unique_locals: args.elf.linking.z_flags.unique_locals,
        gc_sections: args.elf.layout.gc_sections,
        unique_orphans: args.elf.optimization.unique_orphans,
        emit_relocs: args.elf.optimization.emit_relocs,
        eh_frame_hdr: args.elf.layout.eh_frame_hdr
            && !bald_layout_bin_names::discarded_note(
                args.elf.script.script_sections.as_deref(),
                b".eh_frame_hdr",
            ),
        zero_to_bss: args.elf.layout.content.zero_to_bss,
        relocatable_merge_sections: args.elf.layout.content.relocatable_merge_sections,
        discard_sections: &args.elf.layout.content.discard_sections,
    };
    let dynamic = DynamicOptions {
        no_combreloc: args.elf.linking.z_flags.no_combreloc,
        undefined_glob: &args.elf.dynamic.undefined_glob,
        require_defined: &args.elf.dynamic.require_defined,
        interp: dynamic_linker(args, arch, e_flags),
        interp_given: args.elf.layout.dynamic_linker_given,
        android_relr_tags: args.elf.optimization.android_relr_tags,
        dt_flags_1: args.elf.linking.z_flags.dt_flags_1,
        gnu_flags_1: args.elf.linking.z_flags.gnu_flags_1,
        dt_flags: args.elf.linking.z_flags.dt_flags,
        // GNU defaults to allowing text relocations; LLD rejects them.
        // SH-4 startup/literal pools require them in either personality.
        text: !args
            .elf
            .linking
            .z_flags
            .notext
            .unwrap_or(!args.elf.linking.ld_lld || matches!(arch, Arch::Sh4 | Arch::Sh4Be)),
        no_copy_reloc: args.elf.linking.z_flags.no_copy_reloc
            && (args.elf.linking.ld_lld || !matches!(arch, Arch::M68k | Arch::Sh4 | Arch::Sh4Be)),
        rodynamic: args.elf.linking.z_flags.rodynamic,
        relro: args.elf.layout.relro,
        now: args.elf.layout.now,
        pack_relative_relocs: args.elf.layout.pack_relative_relocs,
        android_packed_relocs: args.elf.layout.android_packed_relocs,
        mark_plt: args.elf.layout.mark_plt,
        hash_style: args.elf.layout.hash_style,
        file_input_indices: file_indices,
        dso_input_indices: dso_indices,
        positional_input_order: !has_lto && !args.elf.linking.ld_lld,
        unresolved: args.elf.linking.unresolved,
        no_undefined: args.elf.linking.no_undefined,
        allow_shlib_undefined: args.elf.linking.allow_shlib_undefined,
        lld_exports: args.elf.linking.ld_lld,
        needed,
        soname: args.common.soname.as_deref(),
        export_dynamic: args.elf.linking.export_dynamic,
        rpath,
        legacy_rpath: args.elf.dynamic.legacy_rpath,
        // The tags carry a colon-separated list, which is how the loader
        // reads several audit libraries out of one entry.
        audit: (!args.elf.dynamic.audit.is_empty()).then(|| args.elf.dynamic.audit.join(":")),
        depaudit: (!args.elf.dynamic.depaudit.is_empty())
            .then(|| args.elf.dynamic.depaudit.join(":")),
        filter: &args.elf.dynamic.filter,
        auxiliary: &args.elf.dynamic.auxiliary,
        spare_dynamic_tags: args.elf.linking.spare_dynamic_tags,
        output_basename: args
            .common
            .output
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("a.out"),
        init: args.common.init.as_deref(),
        fini: args.elf.linking.fini.as_deref(),
    };
    let symbols = SymbolOptions {
        ignore_data_address_equality: args.elf.layout.ignore_data_address_equality,
        ignore_function_address_equality: args.elf.layout.ignore_function_address_equality,
        retain_symbols: if stripped_relocations {
            Some(&[])
        } else {
            args.elf.linking.retain_symbols.as_deref()
        },
        symbol_order: &args.elf.layout.symbol_order,
        section_ordering: &args.elf.layout.section_ordering,
        warn_symbol_ordering: args.elf.layout.warn_symbol_ordering,
        gnu_unique: args.elf.linking.gnu_unique,
        version_script: args.elf.dynamic.version_script.as_ref(),
        dynamic_list: args.elf.dynamic.dynamic_list.as_ref(),
        dynamic_list_symbolic: args.elf.dynamic.dynamic_list_symbolic,
        dynamic_data: args.elf.dynamic.dynamic_data,
        no_undefined_version: args.elf.dynamic.no_undefined_version,
        bsymbolic: args.elf.dynamic.bsymbolic,
        excluded_lto_symbols,
        exclude_libs: &args.elf.dynamic.exclude_libs,
        dynamic_undefined_weak: args.elf.linking.z_flags.symbols.dynamic_undefined_weak,
    };
    let script = ScriptOptions {
        no_cross_refs: !args.elf.linking.no_cross_refs.is_empty(),
        early_defined,
        orphan_handling: args.elf.linking.orphan_handling,
        section_start: &args.elf.layout.section_start,
        sections: args.elf.script.script_sections.as_deref(),
        force_common: args.elf.linking.force_common,
        sort_common: args.elf.linking.sort_common,
    };
    Ok(Options {
        stats: args.common.stats,
        target,
        image,
        sections,
        dynamic,
        symbols,
        script,
    })
}

/// EF_RISCV_FLOAT_ABI and EF_RISCV_RVE.
const RISCV_ABI_SELECTORS: u32 = 0x0006 | 0x0008;

fn machine_mismatch(
    kind: &str,
    name: &str,
    machine: u16,
    elf32: bool,
    big_endian: bool,
    arch: Arch,
) -> anyhow::Error {
    anyhow::anyhow!(
        "{name}: {kind} machine {machine} ({}{}) does not match the link's architecture {arch:?}",
        if elf32 { "ELFCLASS32" } else { "ELFCLASS64" },
        if big_endian { ", big-endian" } else { "" },
    )
}

/// The output's run path: the `-rpath`s joined, else (GNU ld)
/// `LD_RUN_PATH`.
pub fn output_rpath(args: &LinkArgs<'_, '_>) -> Option<String> {
    let lld = args.elf.linking.ld_lld;
    bald_elf_rpath::join(&args.common.rpath, lld)
        .or_else(|| args.elf.dynamic.run_path.clone())
        .filter(|path| !lld || !path.is_empty())
}

/// LLD validates merge-string terminators even if deduplication declines them.
fn validate_merge_strings(files: &[FileRef<'_>]) -> Result<()> {
    use bald_elf_types::{SHF_MERGE, SHF_STRINGS, SHT_NOBITS};
    for file in files {
        for (index, section) in file.sections.iter().enumerate() {
            if section.sh_flags & SHF_MERGE == 0
                || section.sh_size == 0
                || section.sh_type == SHT_NOBITS
                || section.sh_entsize == 0
            {
                continue;
            }
            let data = file.section_bytes(index)?;
            let width = usize::try_from(section.sh_entsize).unwrap_or(usize::MAX);
            if section.sh_flags & SHF_STRINGS == 0 {
                anyhow::ensure!(
                    width != 0 && data.len().is_multiple_of(width),
                    "{}: SHF_MERGE section size ({}) must be a multiple of sh_entsize ({})",
                    file.name,
                    data.len(),
                    { section.sh_entsize }
                );
                continue;
            }
            if width == 0
                || data.len() % width != 0
                || data
                    .get(data.len().saturating_sub(width)..)
                    .is_none_or(|tail| tail.len() != width || tail.iter().any(|&b| b != 0))
            {
                anyhow::bail!(
                    "{}: merge string section {} is not null terminated",
                    file.name,
                    String::from_utf8_lossy(file.section_name(section))
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bald_script_targets::select_format as script_target;

    #[test]
    fn three_name_output_format_picks_by_endianness() {
        let arm64 = "elf64-littleaarch64,elf64-bigaarch64,elf64-littleaarch64";
        assert_eq!(script_target("default,big,little", None), "default");
        assert_eq!(script_target(arm64, Some(true)), "elf64-bigaarch64");
        assert_eq!(script_target(arm64, Some(false)), "elf64-littleaarch64");
        assert_eq!(script_target("elf64-x86-64", None), "elf64-x86-64");
    }
}

#[cfg(test)]
mod target_tests;

fn validate_target_options(
    args: &LinkArgs<'_, '_>,
    arch: Arch,
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Result<()> {
    use bald_args_spelling::targets::Family;
    for &name in &args.elf.linking.target_options {
        let (_, family) = bald_args_spelling::targets::option(name).unwrap();
        let supported = match family {
            Family::Arm => matches!(arch, Arch::Arm | Arch::ArmBe),
            Family::Aarch64 => arch.is_aarch64(),
            Family::Riscv => arch.is_riscv(),
            Family::Ppc64 => matches!(arch, Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1),
        };
        if supported && name == "zicfilp" {
            if args.elf.linking.ld_lld {
                anyhow::bail!("-z zicfilp is not implemented for RISC-V");
            }
            diagnostics.warn(format_args!("-z {name} ignored on {arch:?}"));
        }
        if !supported {
            if args.elf.linking.ld_lld || name.starts_with("--") {
                anyhow::bail!("{name} is only supported on {} targets", family.name());
            }
            diagnostics.warn(format_args!("-z {name} ignored on {arch:?}"));
        }
    }
    Ok(())
}
