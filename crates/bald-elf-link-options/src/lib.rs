//! ELF target validation and layout-option construction.

use anyhow::Result;
use rustc_hash::FxHashSet;

use bald_args_elf::{DebugCompress, LinkArgs};
use bald_dynamic::SharedObject;
use bald_input_types::FileRef;
use bald_layout_options::{
    DynamicOptions, ImageOptions, Options, ScriptOptions, SectionOptions, SymbolOptions,
    TargetOptions, Tuning,
};

pub struct LinkOptionsInputs<'a> {
    pub tuning: Tuning,
    pub args: &'a LinkArgs<'a, 'a>,
    pub files: &'a [FileRef<'a>],
    pub dsos: &'a [SharedObject<'a>],
    pub file_indices: &'a [usize],
    pub dso_indices: &'a [usize],
    pub excluded_lto_symbols: &'a FxHashSet<Vec<u8>>,
    pub has_lto: bool,
    pub rpath: Option<&'a str>,
}

pub fn build(inputs: LinkOptionsInputs<'_>) -> Result<Options<'_>> {
    let LinkOptionsInputs {
        tuning,
        args,
        files,
        dsos,
        file_indices,
        dso_indices,
        excluded_lto_symbols,
        has_lto,
        rpath,
    } = inputs;
    // Phase 3 inputs that need nothing from resolution, computed BEFORE it:
    // target architecture (from the parsed headers) and the layout options.
    // Target architecture: inferred from the first regular object, or from a
    // DSO when the link contains no regular objects, and required to match
    // across all inputs (no cross-arch links).
    let arch = files
        .iter()
        .find_map(|f| bald_elf::Arch::from_machine(f.e_machine))
        .or_else(|| {
            dsos.iter()
                .find_map(|dso| bald_elf::Arch::from_machine(dso.e_machine))
        })
        .unwrap_or(bald_elf::Arch::X86_64);
    // lld: "--execute-only is only supported on AArch64 targets". The
    // permission bit exists in every ELF; the hardware that honours it does
    // not, and an x86-64 kernel maps an execute-only segment readable
    // anyway — which would make the option a lie rather than a hardening.
    if args.elf.execute_only && arch != bald_elf::Arch::Aarch64 {
        return Err(bald_error::unsupported(
            "--execute-only is only supported on aarch64 targets",
        ));
    }
    if let Some(bad) = files
        .iter()
        // EM_NONE means the input has no architecture to disagree with —
        // a `-b binary` blob, which belongs in a link for any machine.
        .filter(|f| f.e_machine != 0)
        .find(|f| bald_elf::Arch::from_machine(f.e_machine) != Some(arch))
    {
        anyhow::bail!(
            "{}: object machine {} does not match the link's architecture {:?}",
            bad.name,
            bad.e_machine,
            arch
        );
    }
    // A script's OUTPUT_FORMAT/OUTPUT_ARCH names the target it was written
    // for. bald takes the real one from the objects, so every declaration
    // must agree; a later included script cannot erase an earlier mismatch.
    for want in &args.elf.script_targets {
        let ok = match arch {
            bald_elf::Arch::X86_64 => want.contains("x86-64") || want.contains("x86_64"),
            bald_elf::Arch::Aarch64 => want.contains("aarch64"),
            bald_elf::Arch::Riscv64 => want.contains("riscv"),
            // ld's name for the 32-bit target is "elf32-i386"; a script
            // written for x86-64 says "x86-64" and must not be applied here.
            bald_elf::Arch::X86 => {
                want.contains("i386") && !want.contains("x86-64") && !want.contains("x86_64")
            }
        };
        if !ok {
            return Err(bald_error::invalid_invocation(format!(
                "the linker script is written for {want}, but this link is {arch:?}"
            )));
        }
    }
    if let Some(bad) = dsos.iter().find(|dso| dso.e_machine != arch.e_machine()) {
        anyhow::bail!(
            "{}: shared object machine {} does not match the link's architecture {:?}",
            bad.name,
            bad.e_machine,
            arch
        );
    }
    // Processor-specific header flags. RISC-V capability bits accumulate,
    // while ABI selectors must agree across regular objects and DSOs. The
    // same helper validates relocatable links, which have no DSO inputs.
    let object_flags = files
        .iter()
        .filter(|file| file.e_machine == arch.e_machine())
        .map(|file| file.e_flags);
    let dso_flags = dsos.iter().map(|dso| dso.e_flags);
    let e_flags = if arch == bald_elf::Arch::Riscv64 {
        bald_input_types::merge_riscv_eflags(object_flags.chain(dso_flags))?
    } else {
        object_flags.chain(dso_flags).next().unwrap_or(0)
    };
    // The GNU ABI claim travels from the inputs the way bfd merges it: one
    // object using a GNU extension makes the output claim it, so a reader can
    // decode the STB_/STT_ values that extension uses.
    let gnu_osabi = files.iter().any(|f| f.gnu_osabi);
    let target = TargetOptions {
        aarch64_branch_range: tuning.aarch64_branch_range,
        arch,
        e_flags,
        gnu_osabi,
        page_size: args
            .elf
            .max_page_size
            .unwrap_or_else(|| arch.default_max_page_size()),
        relax: args.elf.relax,
        relax_gp: args.elf.relax_gp,
    };
    let image = ImageOptions {
        entry: &args.common.entry,
        pie: args.elf.output_kind.is_pie(),
        execstack: args.elf.execstack,
        build_id: args.elf.build_id.as_ref(),
        package_metadata: args.elf.package_metadata.as_deref(),
        no_section_headers: args.elf.no_section_headers,
        magic: args.elf.magic,
        rosegment: args.elf.rosegment,
        spare_program_headers: args.elf.spare_program_headers,
        memtag_mode: args.elf.memtag_mode,
        memtag_heap: args.elf.memtag_heap,
        memtag_stack: args.elf.memtag_stack,
        execute_only: args.elf.execute_only,
        stack_size: args.elf.z_flags.stack_size,
        shared: args.elf.output_kind.is_shared(),
        incremental: args.elf.incremental && !args.elf.output_kind.is_relocatable(),
        relocatable: args.elf.output_kind.is_relocatable(),
        image_base: args.common.image_base,
        check_sections: args.elf.check_sections,
    };
    let sections = SectionOptions {
        section_order: args.elf.section_order,
        unique: args
            .elf
            .unique
            .as_deref()
            .map(bald_version_script::Pattern::parse),
        call_graph_profile_sort: args.elf.call_graph_profile_sort,
        call_graph_order: &args.elf.call_graph_order,
        print_symbol_order: args.elf.print_symbol_order.as_deref(),
        // Not under -r (the output is re-linked; debug stays raw) nor
        // --incremental (the patch path assumes fixed raw section slots).
        compress_debug: if args.elf.output_kind.is_relocatable() || args.elf.incremental {
            DebugCompress::None
        } else {
            args.elf.compress_debug
        },
        compress_sections: if args.elf.output_kind.is_relocatable() || args.elf.incremental {
            Vec::new()
        } else {
            args.elf
                .compress_rules
                .iter()
                .map(|(glob, scheme)| (bald_version_script::Pattern::parse(glob), *scheme))
                .collect()
        },
        strip_debug: args.common.strip_debug || args.common.strip_all,
        strip_all: args.common.strip_all,
        discard_locals: args.common.discard_locals,
        gc_sections: args.elf.gc_sections && !args.elf.output_kind.is_relocatable(),
        unique_orphans: args.elf.unique_orphans,
        emit_relocs: args.elf.emit_relocs,
        eh_frame_hdr: args.elf.eh_frame_hdr,
    };
    let dynamic = DynamicOptions {
        interp: &args.elf.dynamic_linker,
        android_relr_tags: args.elf.android_relr_tags,
        dt_flags_1: args.elf.z_flags.dt_flags_1,
        dt_flags: args.elf.z_flags.dt_flags,
        relro: args.elf.relro,
        now: args.elf.now,
        pack_relative_relocs: args.elf.pack_relative_relocs,
        hash_style: args.elf.hash_style,
        file_input_indices: file_indices,
        dso_input_indices: dso_indices,
        positional_input_order: !has_lto,
        unresolved: args.elf.unresolved,
        no_undefined: args.elf.no_undefined,
        allow_shlib_undefined: args.elf.allow_shlib_undefined,
        soname: args.common.soname.as_deref(),
        export_dynamic: args.elf.export_dynamic,
        rpath,
        // The tags carry a colon-separated list, which is how the loader
        // reads several audit libraries out of one entry.
        audit: (!args.elf.audit.is_empty()).then(|| args.elf.audit.join(":")),
        depaudit: (!args.elf.depaudit.is_empty()).then(|| args.elf.depaudit.join(":")),
        filter: &args.elf.filter,
        auxiliary: &args.elf.auxiliary,
        spare_dynamic_tags: args.elf.spare_dynamic_tags,
        output_basename: args
            .common
            .output
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("a.out"),
        init: args.common.init.as_deref(),
        fini: args.elf.fini.as_deref(),
    };
    let symbols = SymbolOptions {
        retain_symbols: args.elf.retain_symbols.as_deref(),
        symbol_order: &args.elf.symbol_order,
        warn_symbol_ordering: args.elf.warn_symbol_ordering,
        gnu_unique: args.elf.gnu_unique,
        version_script: args.elf.version_script.as_ref(),
        dynamic_list: args.elf.dynamic_list.as_ref(),
        dynamic_list_symbolic: args.elf.dynamic_list_symbolic,
        dynamic_data: args.elf.dynamic_data,
        no_undefined_version: args.elf.no_undefined_version,
        bsymbolic: args.elf.bsymbolic,
        excluded_lto_symbols,
        exclude_libs: &args.elf.exclude_libs,
    };
    let script = ScriptOptions {
        orphan_handling: args.elf.orphan_handling,
        section_start: &args.elf.section_start,
        sections: args.elf.script_sections.as_deref(),
        force_common: args.elf.force_common,
    };
    let opts = Options {
        target,
        image,
        sections,
        dynamic,
        symbols,
        script,
    };
    Ok(opts)
}
