mod flags;
use anyhow::Result;
use bald_args_elf::{DebugCompress, LinkArgs};
use bald_dynamic::SharedObject;
use bald_elf_types::Arch;
use bald_input_types::FileRef;
use bald_layout_control::SeparateCode;
use bald_layout_options::{
    DynamicOptions, ImageOptions, Options, ScriptOptions, SectionOptions, SymbolOptions, TargetOptions, Tuning,
};
use rustc_hash::FxHashSet;
pub struct LinkOptionsInputs<'a> {
    pub diagnostics: &'a bald_args_diagnostics::Diagnostics,
    pub early_defined: Option<&'a Vec<bald_script_early::Defined>>,
    pub tuning: Tuning,
    pub args: &'a LinkArgs<'a, 'a>,
    pub files: &'a [FileRef<'a>],
    pub dsos: &'a [SharedObject<'a>],
    pub needed: &'a bald_layout_dyn_common::needed::NeededLibraries<'a>,
    pub file_indices: &'a [usize],
    pub dso_indices: &'a [usize],
    pub excluded_lto_symbols: &'a FxHashSet<Vec<u8>>,
    pub has_lto: bool,
    pub rpath: Option<&'a str>,
    /// A rebuild after header edits (ICF alignment, stabs, common storage),
    /// none of which adds or shortens a merge section: the first build
    /// validated these inputs' merge strings.
    pub merge_strings_checked: bool,
}
#[inline]
pub fn interpreter<'a>(args: &'a LinkArgs<'_, '_>, arch: Arch, e_flags: u32, initial: &'a str) -> &'a str {
    if arch.is_arm() { bald_elf_target_defaults::dynamic_linker(args, arch, e_flags) } else { initial }
}

pub fn ignores_byte_order(elf: &bald_args_elf::ElfArgs, arch: Arch) -> bool {
    use Arch::{LoongArch32, LoongArch64, M68k, S390x, Sparc64, X86, X86_64};
    elf.optimization.big_endian.is_some_and(|big| big != arch.big_endian())
        && (elf.linking.ld_lld || matches!(arch, X86 | X86_64 | LoongArch64 | LoongArch32 | Sparc64 | M68k | S390x))
}
pub fn omit_gnu_pubnames(args: &LinkArgs<'_, '_>, arch: Arch) -> bool {
    args.elf.diagnostics.gdb_index
        && args.elf.diagnostics.separate_debug_file.is_none()
        && !args.elf.output_kind.is_relocatable()
        && !args.common.strip_debug
        && !args.common.strip_all
        && matches!(arch, Arch::X86_64 | Arch::Aarch64 | Arch::Riscv64 | Arch::LoongArch64 | Arch::LoongArch32)
}
pub fn output_final_at_write(args: &LinkArgs<'_, '_>) -> bool {
    args.elf.optimization.oformat.is_none()
        && !args.elf.diagnostics.gdb_index
        && !args.elf.diagnostics.debug_names
        && args.elf.diagnostics.separate_debug_file.is_none()
}
pub fn apply_dynamic_relocs(args: &LinkArgs<'_, '_>, arch: Arch) -> bool {
    args.elf
        .layout
        .content
        .apply_dynamic_relocs
        .unwrap_or(!matches!(arch, Arch::Riscv64 | Arch::Riscv64Be | Arch::Sparc64))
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
        merge_strings_checked,
    } = inputs;
    if !args.elf.output_kind.is_shared()
        && (!args.elf.dynamic.filter.is_empty() || !args.elf.dynamic.auxiliary.is_empty())
    {
        anyhow::bail!("-f and -F may not be used without -shared");
    }
    if args.elf.linking.ld_lld && !merge_strings_checked {
        validate_merge_strings(files)?;
    }
    // Explicit symbol order overrides profiles, but the two ordering files are mutually exclusive in LLD.
    let symbol_order = &args.elf.layout.symbol_order;
    if (args.elf.layout.symbol_order_file || !symbol_order.is_empty())
        && (args.elf.optimization.call_graph_order_file || !args.elf.optimization.call_graph_order.is_empty())
    {
        return Err(bald_error::invalid_invocation(
            "--symbol-ordering-file and --call-graph-ordering-file may not be used together",
        ));
    }
    let script_arch = || args.elf.script.script_targets.first().and_then(|s| bald_script_targets::format_arch(s));
    if args.elf.linking.ld_lld
        && args.elf.optimization.emulation.is_none()
        && files.iter().all(|f| f.e_machine == 0)
        && dsos.is_empty()
        && script_arch().is_none()
    {
        anyhow::bail!("target emulation unknown: -m or at least one .o file required");
    }
    // Infer from inputs before emulation or input-free LLD formats; all inputs must match.
    let arch = files
        .iter()
        .find_map(|f| Arch::from_ident(f.e_machine, f.elf32, f.big_endian))
        .or_else(|| dsos.iter().find_map(|dso| Arch::from_ident(dso.e_machine, dso.elf32, dso.big_endian)))
        .or(args.elf.optimization.emulation)
        .or_else(|| args.elf.linking.ld_lld.then(script_arch).flatten())
        .unwrap_or(Arch::X86_64);
    let arch = if arch == Arch::Ppc64V1 {
        let abi = files
            .iter()
            .map(|f| (f.e_machine, f.e_flags))
            .chain(dsos.iter().map(|d| (d.e_machine, d.e_flags)))
            .find_map(|(machine, flags)| (machine == bald_elf_types::EM_PPC64 && flags & 3 != 0).then_some(flags & 3));
        if abi == Some(2) || args.elf.linking.ld_lld { Arch::Ppc64Be } else { arch }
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
        && !(args.elf.optimization.emulation_default && !args.elf.script.script_targets.is_empty())
        && (
            want.e_machine(),
            want.is_32bit(),
            args.elf
                .optimization
                .big_endian
                .filter(|_| !args.elf.linking.ld_lld && !ignores_byte_order(args.elf, arch))
                .unwrap_or(want.big_endian()),
        ) != (arch.e_machine(), arch.is_32bit(), arch.big_endian())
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
            return Err(bald_error::invalid_invocation("-r and --debug-names may not be used together"));
        }
        if !args.elf.linking.ld_lld && (args.elf.layout.no_section_headers || args.elf.optimization.oformat.is_some()) {
            return Err(bald_error::invalid_invocation("--debug-names requires ELF output with section headers"));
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
    let cet = flags::cet(args.elf.linking.z_flags.cet, arch, args.elf.linking.ld_lld);
    // LLD rejects a dynamic relocation format other than the target's own.
    // GNU ignores both -z rel and -z rela with a warning in the driver.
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
    let recover = args.elf.linking.noinhibit_exec;
    let silent = !args.elf.linking.ld_lld && args.elf.linking.z_flags.no_warn_mismatch;
    if !args.elf.linking.z_flags.no_warn_mismatch {
        for file in files.iter().filter(|file| file.unknown_alloc_type) {
            for section in file.sections {
                if bald_section_class::unknown_input_type(section.sh_type, section.sh_flags, args.elf.linking.ld_lld) {
                    bald_elf_error_policy::report(
                        recover.then_some(diagnostics),
                        args.elf.linking.ld_lld,
                        anyhow::anyhow!("{}: unknown section type {:#x}", file.name, { section.sh_type }),
                    )?;
                }
            }
        }
    }
    if let Some(bad) = files
        .iter()
        // EM_NONE means the input has no architecture to disagree with —
        // a `-b binary` blob, which belongs in a link for any machine.
        .filter(|f| f.e_machine != 0)
        .find(|f| {
            Arch::from_ident(f.e_machine, f.elf32, f.big_endian)
                != Some(if arch == Arch::Ppc64Be { Arch::Ppc64V1 } else { arch })
        })
        && !silent
    {
        bald_elf_error_policy::report(
            recover.then_some(diagnostics),
            args.elf.linking.ld_lld,
            machine_mismatch("object", bad.name, bad.e_machine, bad.elf32, bad.big_endian, arch),
        )?;
    }
    // Events select the first declaration and its endian alternative before validation.
    if let Some(want) = args.elf.script.script_targets.first() {
        let matches = bald_script_targets::format_matches(want, arch, args.elf.linking.ld_lld)
            .ok_or_else(|| bald_error::invalid_invocation(format!("unknown output format `{want}`")))?;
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
            != Some(if arch == Arch::Ppc64Be { Arch::Ppc64V1 } else { arch })
    }) && !silent
    {
        bald_elf_error_policy::report(
            recover.then_some(diagnostics),
            args.elf.linking.ld_lld,
            machine_mismatch("shared object", &bad.name, bad.e_machine, bad.elf32, bad.big_endian, arch),
        )?;
    }
    // RISC-V capability flags accumulate; ABI selectors must agree.
    // GNU includes DSO flags; LLD and partial links use regular objects only.
    let object_flags = files
        .iter()
        .filter(|file| {
            file.e_machine == arch.e_machine()
                && (!arch.is_riscv()
                    || args.elf.linking.ld_lld
                    || file.sections.iter().any(|s| s.sh_flags & bald_elf_types::SHF_EXECINSTR != 0))
        })
        .map(|file| file.e_flags);
    let dso_flags = dsos.iter().map(|dso| dso.e_flags);
    if relocatable
        && args.elf.layout.gc_sections
        && !args.elf.linking.ld_lld
        && !args.common.entry_explicit
        && !args.common.entry_from_script
        && args.elf.dynamic.undefined.is_empty()
        && args
            .elf
            .script
            .cli_script_order
            .as_ref()
            .and_then(|o| o.opening.as_ref())
            .is_none_or(|o| o.externs.is_empty())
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
        // GNU's only_data_sections exemption applies to regular objects, not
        // DSOs. Even an empty executable section still selects the object's ABI.
        let code_flags = files
            .iter()
            .filter(|file| file.e_machine == arch.e_machine())
            .filter(|file| ld_lld || file.sections.iter().any(|s| s.sh_flags & bald_elf_types::SHF_EXECINSTR != 0))
            .map(|file| file.e_flags);
        let mut flags = code_flags.chain(dso_flags.filter(|_| !ld_lld)).peekable();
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
        let arm_flags = files.iter().filter(|file| file.e_machine == arch.e_machine()).map(|file| {
            (
                file.name,
                if file.e_flags == 0 && !file.sections.iter().any(|s| s.sh_flags & bald_elf_types::SHF_EXECINSTR != 0) {
                    // Binary-blob objects make no ARM calling-convention claim.
                    bald_elf_arm::EF_ARM_EABI_VER5
                } else if args.elf.linking.ld_lld {
                    (file.e_flags
                        & !(bald_elf_arm::EF_ARM_EABIMASK
                            | bald_elf_arm::EF_ARM_ABI_FLOAT_HARD
                            | bald_elf_arm::EF_ARM_ABI_FLOAT_SOFT))
                        | bald_elf_arm::EF_ARM_EABI_VER5
                } else {
                    file.e_flags
                },
            )
        });
        let flags = bald_elf_arm::merge_eflags(
            arm_flags.chain(dsos.iter().map(|dso| {
                (&*dso.name, if args.elf.linking.ld_lld { bald_elf_arm::EF_ARM_EABI_VER5 } else { dso.e_flags })
            })),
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
    } else if arch == Arch::Sparc64 && !args.elf.linking.ld_lld {
        // Regular objects only, as GNU ld merges them.
        bald_elf_sparc64::merge_eflags(object_flags).map_err(anyhow::Error::msg)?
    } else if arch.is_loongarch() {
        if args.elf.linking.ld_lld {
            // LLD checks ABI flags only on relocatable inputs containing code.
            // Binary assets and DSOs do not constrain the output ABI.
            let flags = files
                .iter()
                .filter(|file| {
                    file.e_machine == arch.e_machine()
                        && file.sections.iter().any(|s| s.sh_flags & bald_elf_types::SHF_EXECINSTR != 0)
                })
                .map(|file| file.e_flags);
            if flags.clone().any(|flags| {
                flags & bald_elf_loongarch::EF_LOONGARCH_OBJABI_MASK != bald_elf_loongarch::EF_LOONGARCH_OBJABI_V1
            }) {
                anyhow::bail!("unsupported object file ABI version");
            }
            bald_elf_loongarch::merge_eflags(flags).map_err(anyhow::Error::msg)?
        } else {
            bald_elf_loongarch::merge_eflags(object_flags.chain(dso_flags)).map_err(anyhow::Error::msg)?
        }
    } else if arch.is_ppc64() {
        let abi_dsos = if args.elf.linking.ld_lld { &[][..] } else { dsos }; // LLD ignores DSO ABI flags.
        flags::ppc64(
            files
                .iter()
                .filter(|f| f.e_machine == arch.e_machine())
                .map(|f| (f.name, f.e_flags))
                .chain(abi_dsos.iter().map(|d| (&*d.name, d.e_flags))),
            if arch == Arch::Ppc64V1 { 1 } else { 2 },
            args.elf.linking.ld_lld,
        )?
    } else if arch == Arch::Ppc32 && !args.elf.linking.ld_lld {
        flags::ppc32(object_flags)?
    } else if !args.elf.linking.ld_lld && arch.is_aarch64() {
        object_flags.chain(dso_flags).next().unwrap_or(0)
    } else {
        0
    };
    let osabi = bald_elf_target_defaults::osabi(args, files, dsos, file_indices, dso_indices);
    let bare = !args.elf.linking.ld_lld
        && args.elf.optimization.arm.bare_metal
        && args.elf.script.script_sections.as_ref().is_none_or(|s| s.insert().is_some());
    let bare_image = bare && !relocatable && !args.elf.output_kind.is_shared() && !args.elf.output_kind.is_pie();
    let common = args.elf.linking.z_flags.common_page_size;
    let page_size = bald_elf_target_defaults::max_page_size(args, arch, bare, diagnostics);
    if !args.elf.linking.ld_lld
        && args.elf.layout.max_page_size.is_some()
        && let Some(common) = common.filter(|&common| common > page_size)
    {
        return Err(bald_error::invalid_invocation(format!(
            "common page size ({common:#x}) > maximum page size ({page_size:#x})"
        )));
    }
    let common_page_size = common.unwrap_or(4096.min(page_size));
    let common_page_size = if args.elf.linking.ld_lld { common_page_size.min(page_size) } else { common_page_size };
    let target = TargetOptions {
        aarch64_branch_range: tuning.aarch64_branch_range,
        ppc64_power10_stubs: arch.is_ppc64()
            && bald_ppc64_calls::power10_stubs(args.elf.optimization.power10_stubs, args.elf.linking.ld_lld, files),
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
        no_warn_mismatch: args.elf.linking.z_flags.no_warn_mismatch && !args.elf.linking.ld_lld,
        max_page_size_explicit: args.elf.layout.max_page_size.is_some(),
        page_size,
        common_page_size,
        relax: args.elf.optimization.relax,
        relax_gp: args.elf.optimization.relax_gp,
        branch_to_branch: args.elf.optimization.branch_to_branch,
        optimize_bb_jumps: args.elf.optimization.optimize_bb_jumps,
        errata: bald_aarch64_errata_types::Errata {
            ppc_got: arch == Arch::Ppc32
                && !args.elf.linking.ld_lld
                && args.elf.output_kind == bald_args_elf::OutputKind::Executable,
            a53_843419: args.elf.optimization.fix_cortex_a53_843419,
            a53_843419_adr: args.elf.optimization.fix_cortex_a53_843419_adr,
            // Decided by layout, which knows the merged attributes.
            cortex_a8: false,
            v4bx_interworking: args.elf.optimization.arm.fix_v4bx == bald_args_elf::FixV4bx::Interworking,
            a53_835769: args.elf.optimization.fix_cortex_a53_835769,
            vfp11: args.elf.optimization.arm.vfp11,
            stm32l4xx: args.elf.optimization.arm.stm32l4xx,
        },
    };
    if args.elf.linking.ld_lld
        && !relocatable
        && (args.elf.layout.execstack != Some(true) || args.elf.linking.z_flags.nognustack)
        && let Some(file) = files.iter().find(|file| file.section_features.stack_note() == Some(true))
    {
        let message = format!("{}: requires an executable stack, but -z execstack is not specified", file.name);
        if args.elf.linking.noinhibit_exec {
            diagnostics.warn(format_args!("{message}"));
        } else {
            anyhow::bail!(message);
        }
    }
    // GNU partial links reduce input notes even with explicit stack flags.
    let mut gnu_stack = (!args.elf.linking.ld_lld && (relocatable || args.elf.layout.execstack.is_none())).then(|| {
        let z = &args.elf.linking.z_flags;
        bald_elf_stack_policy::gnu(
            files,
            arch.e_machine(),
            // A partial link writes the inputs' note, not a stack size.
            if relocatable { 0 } else { z.stack_size.unwrap_or(0) },
            z.execstack_if_needed,
        )
    });
    if relocatable
        && !args.elf.linking.ld_lld
        && let Some(exec) = args.elf.layout.execstack
    {
        let first_missing =
            arch.is_aarch64() || files.first().is_some_and(|file| file.section_features.stack_note().is_none());
        let mut stack = bald_elf_stack_policy::gnu(files, arch.e_machine(), 0, true);
        stack.exec |= first_missing && exec;
        stack.header |= first_missing;
        gnu_stack = Some(stack);
    }
    let image = ImageOptions {
        noinhibit_exec: args.elf.linking.noinhibit_exec,
        entry: args.common.entry_name(),
        thumb_entry: args.common.thumb_entry,
        // GNU warns for requested entries and the unreplaced default ENTRY; LLD for any executable's.
        entry_warning: args.common.entry_explicit
            || args.elf.linking.ld_lld && (args.common.entry_from_script || !args.elf.output_kind.is_shared())
            || (!args.elf.output_kind.is_shared()
                && (args.common.entry_from_script
                    || args.elf.script.script_sections.as_ref().is_none_or(|sc| sc.insert().is_some()))),
        pie: args.elf.output_kind.is_pie(),
        execstack: gnu_stack.map(|stack| stack.exec).or(args.elf.layout.execstack),
        missing_stack_note: gnu_stack.and_then(|stack| stack.missing),
        just_symbols: &args.elf.linking.just_symbols,
        build_id: args
            .elf
            .layout
            .build_id
            .as_ref()
            .filter(|_| args.elf.linking.ld_lld || args.elf.optimization.oformat.is_none()),
        package_metadata: args.elf.layout.package_metadata.as_deref(),
        no_section_headers: args.elf.layout.no_section_headers,
        magic: args.elf.layout.magic,
        // GNU ld's `-z noseparate-code` maps read-only data with the code,
        // whatever `--rosegment` says; lld keeps its R segment.
        rosegment: (!args.elf.linking.ld_lld || args.elf.layout.rosegment)
            && (args.elf.linking.ld_lld
                || args.elf.layout.control.builtin_separate_code(arch, args.elf.optimization.execute_only)
                    != SeparateCode::Off),
        // A re-placing patch turns spare headers into its segments.
        spare_program_headers: (args.elf.layout.spare_program_headers).unwrap_or(if args.elf.linking.incremental {
            4
        } else {
            0
        }),
        headerless: args.elf.optimization.oformat.is_some() || bare_image,
        memtag: args.elf.optimization.memtag,
        cet,
        property_stack_size: args.elf.linking.z_flags.stack_size.unwrap_or(0),
        memory_seal: args.elf.linking.z_flags.memory_seal,
        execute_only: args.elf.optimization.execute_only,
        // `-z nognustack` writes no PT_GNU_STACK, whose p_memsz is the size.
        dead_reloc: &args.elf.linking.z_flags.dead_reloc,
        s390_pgste: arch == Arch::S390x && args.elf.linking.target_options.contains(&"--s390-pgste"),
        gnu_stack: (!args.elf.linking.z_flags.nognustack && gnu_stack.is_none_or(|stack| stack.header))
            .then(|| args.elf.linking.z_flags.stack_size.unwrap_or(0)),
        shared: args.elf.output_kind.is_shared(),
        incremental: args.elf.linking.incremental
            && !args.elf.output_kind.is_relocatable()
            && args.elf.optimization.oformat.is_none(),
        slots: bald_elf_replace_admit::slots(args, arch, files),
        relocatable: args.elf.output_kind.is_relocatable(),
        image_base: args
            .common
            .image_base
            .or_else(|| bare_image.then_some(if arch.is_arm() { 0x8000 } else { 0x400000 })),
        check_sections: args.elf.optimization.check_sections,
        control: &args.elf.layout.control,
    };
    let stripped_relocations = !args.elf.linking.ld_lld
        && args.common.strip_all
        && args.elf.optimization.emit_relocs
        && !args.elf.output_kind.is_relocatable();
    let sections = SectionOptions {
        section_order: args.elf.layout.section_order.clone(),
        unique: args.elf.layout.unique.as_deref().map(bald_symbol_pattern::Pattern::parse),
        balanced_order: &args.elf.optimization.balanced_order,
        call_graph_profile_sort: if (symbol_order.is_empty() || args.elf.linking.ld_lld)
            && !(args.elf.optimization.call_graph_order_file && args.elf.optimization.call_graph_order.is_empty())
        {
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
            && !bald_layout_bin_names::discarded_note(args.elf.script.script_sections.as_deref(), b".eh_frame_hdr"),
        no_ld_generated_unwind_info: args.elf.layout.no_ld_generated_unwind_info,
        zero_to_bss: args.elf.layout.content.zero_to_bss,
        relocatable_merge_sections: args.elf.layout.content.relocatable_merge_sections,
        merge_sections: !args.elf.linking.ld_lld
            || args.elf.optimization.merge_sections
            || args.elf.output_kind.is_relocatable(),
        discard_sections: &args.elf.layout.content.discard_sections,
    };
    let dynamic = DynamicOptions {
        undef_action: args.elf.linking.undef_action,
        no_combreloc: args.elf.linking.z_flags.no_combreloc,
        undefined_glob: &args.elf.dynamic.undefined_glob,
        require_defined: &args.elf.dynamic.require_defined,
        interp: bald_elf_target_defaults::dynamic_linker(args, arch, e_flags),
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
        no_copy_reloc: (args.elf.linking.z_flags.no_copy_reloc
            || args.elf.linking.z_flags.indirect_extern_no_copy
                && (args.elf.linking.ld_lld || matches!(arch, Arch::X86 | Arch::X86_64)))
            && (args.elf.linking.ld_lld || !matches!(arch, Arch::M68k | Arch::Sh4 | Arch::Sh4Be)),
        rodynamic: args.elf.linking.z_flags.rodynamic,
        relro: args.elf.layout.relro,
        now: args.elf.layout.now,
        pack_relative_relocs: args.elf.layout.pack_relative_relocs
            && (args.elf.linking.ld_lld
                || matches!(
                    arch,
                    Arch::X86
                        | Arch::X86_64
                        | Arch::Aarch64
                        | Arch::Aarch64Be
                        | Arch::Ppc64
                        | Arch::Ppc64V1
                        | Arch::Ppc64Be
                        | Arch::LoongArch64
                )),
        pack_relative_relocs_glibc: args.elf.layout.pack_relative_relocs_glibc,
        android_packed_relocs: args.elf.layout.android_packed_relocs,
        mark_plt: args.elf.layout.mark_plt && (args.elf.linking.ld_lld || matches!(arch, Arch::X86 | Arch::X86_64)),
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
        // Each audit tag holds a colon-separated library list.
        audit: audit_names(&args.elf.dynamic.audit, args.elf.linking.ld_lld),
        depaudit: audit_names(&args.elf.dynamic.depaudit, args.elf.linking.ld_lld),
        filter: &args.elf.dynamic.filter,
        auxiliary: &args.elf.dynamic.auxiliary,
        spare_dynamic_tags: args.elf.linking.spare_dynamic_tags.unwrap_or(if args.elf.linking.ld_lld { 0 } else { 5 }),
        output_basename: if args.elf.linking.ld_lld {
            args.common.output.to_str().unwrap_or("a.out")
        } else {
            args.common.output.file_name().and_then(|n| n.to_str()).unwrap_or("a.out")
        },
        init: args.common.init.as_deref(),
        fini: args.elf.linking.fini.as_deref(),
    };
    let symbols = SymbolOptions {
        ignore_data_address_equality: args.elf.layout.ignore_data_address_equality,
        ignore_function_address_equality: args.elf.layout.ignore_function_address_equality,
        retain_symbols: if stripped_relocations { Some(&[]) } else { args.elf.linking.retain_symbols.as_deref() },
        symbol_order: &args.elf.layout.symbol_order,
        section_ordering: &args.elf.layout.section_ordering,
        section_ordering_script: args.elf.layout.section_ordering_script.as_deref(),
        warn_symbol_ordering: args.elf.layout.warn_symbol_ordering,
        gnu_unique: args.elf.linking.gnu_unique,
        version_script: args.elf.dynamic.version_script.as_ref(),
        dynamic_list: bald_elf_common_policy::dynamic_list(args.elf, !dsos.is_empty()),
        dynamic_list_symbolic: args.elf.dynamic.dynamic_list_symbolic,
        dynamic_data: args.elf.dynamic.dynamic_data,
        no_undefined_version: args.elf.dynamic.no_undefined_version,
        bsymbolic: args.elf.dynamic.bsymbolic,
        excluded_lto_symbols,
        exclude_libs: &args.elf.dynamic.exclude_libs,
        dynamic_undefined_weak: bald_elf_common_policy::dynamic_undefined_weak(
            args.elf.linking.z_flags.symbols.dynamic_undefined_weak,
            (
                arch,
                args.elf.linking.ld_lld,
                matches!(args.elf.output_kind, bald_args_elf::OutputKind::Executable | bald_args_elf::OutputKind::Pie)
                    && args.elf.layout.dynamic_linker.is_empty(),
            ),
            diagnostics,
        ),
    };
    let script = ScriptOptions {
        no_cross_refs: !args.elf.linking.no_cross_refs.is_empty(),
        early_defined,
        orphan_handling: args.elf.linking.orphan_handling,
        section_start: &args.elf.layout.section_start,
        sections: args.elf.script.script_sections.as_deref(),
        force_common: args.elf.linking.force_common,
        force_group_allocation: args.elf.script.force_group_allocation,
        sort_common: args.elf.linking.sort_common,
    };
    Ok(Options { stats: args.common.stats, target, image, sections, dynamic, symbols, script })
}

/// EF_RISCV_FLOAT_ABI and EF_RISCV_RVE.
const RISCV_ABI_SELECTORS: u32 = 0x0006 | 0x0008;

fn machine_mismatch(kind: &str, name: &str, machine: u16, elf32: bool, big_endian: bool, arch: Arch) -> anyhow::Error {
    anyhow::anyhow!(
        "{name}: {kind} machine {machine} ({}{}) does not match the link's architecture {arch:?}",
        if elf32 { "ELFCLASS32" } else { "ELFCLASS64" },
        if big_endian { ", big-endian" } else { "" },
    )
}

/// Join `-rpath` values, falling back to GNU `LD_RUN_PATH`.
pub fn output_rpath(args: &LinkArgs<'_, '_>) -> Option<String> {
    let lld = args.elf.linking.ld_lld;
    bald_elf_rpath::join(&args.common.rpath, lld)
        .or_else(|| args.elf.dynamic.run_path.clone())
        .filter(|path| !lld || !path.is_empty())
}

/// LLD validates merge-string terminators even if deduplication declines them.
fn validate_merge_strings(files: &[FileRef<'_>]) -> Result<()> {
    use rayon::prelude::*;
    // Inputs are checked in parallel; the first failing input in order
    // reports, as a serial walk would.
    let checked: Vec<Result<()>> = files.par_iter().map(|file| validate_file_merge_strings(file)).collect();
    checked.into_iter().collect()
}

fn validate_file_merge_strings(file: &FileRef<'_>) -> Result<()> {
    use bald_elf_types::{SHF_MERGE, SHF_STRINGS, SHT_NOBITS};
    // The parse-time classes carry SHF_MERGE: read only merge sections'
    // headers, not every one of a function-sections object's thousands.
    let classes = (file.sec_class.len() == file.sections.len()).then_some(file.sec_class);
    for (index, section) in file.sections.iter().enumerate() {
        if classes.is_some_and(|classes| !classes[index].merge()) {
            continue;
        }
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
    Ok(())
}

fn validate_target_options(
    args: &LinkArgs<'_, '_>,
    arch: Arch,
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Result<()> {
    use bald_args_spelling::targets::Family;
    if args.elf.layout.pack_relative_relocs
        && !args.elf.linking.ld_lld
        && !matches!(
            arch,
            Arch::X86
                | Arch::X86_64
                | Arch::Aarch64
                | Arch::Aarch64Be
                | Arch::Ppc64
                | Arch::Ppc64V1
                | Arch::Ppc64Be
                | Arch::LoongArch64
        )
    {
        diagnostics.warn(format_args!("-z pack-relative-relocs ignored"));
    }
    for &name in &args.elf.linking.target_options {
        if args.elf.linking.ld_lld
            && args.elf.output_kind.is_relocatable()
            && matches!(name, "--fix-cortex-a8" | "--fix-cortex-a53-843419")
        {
            continue;
        }
        let (_, family) = bald_args_spelling::targets::option(name).unwrap();
        let supported = match family {
            Family::S390 => arch == Arch::S390x,
            Family::X86 => matches!(arch, Arch::X86 | Arch::X86_64),
            Family::X86_64 => arch == Arch::X86_64,
            Family::Arm => matches!(arch, Arch::Arm | Arch::ArmBe),
            Family::Aarch64 => arch.is_aarch64(),
            Family::Riscv => arch.is_riscv(),
            Family::Ppc64 => arch.is_ppc64(),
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

#[cfg(test)]
mod target_tests;

fn audit_names(arguments: &[String], lld: bool) -> Option<String> {
    if arguments.is_empty() {
        return None;
    }
    if lld {
        return Some(arguments.join(":"));
    }
    let mut seen = std::collections::HashSet::new();
    let mut result = String::new();
    for name in arguments.iter().flat_map(|text| text.split(':')).filter(|s| !s.is_empty()) {
        if seen.insert(name) {
            if !result.is_empty() {
                result.push(':');
            }
            result.push_str(name);
        }
    }
    Some(result)
}
