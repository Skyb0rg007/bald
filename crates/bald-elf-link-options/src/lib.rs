//! ELF target validation and layout-option construction.

use anyhow::Result;
use rustc_hash::FxHashSet;

use bald_args_elf::{DebugCompress, LinkArgs};
use bald_dynamic::SharedObject;
use bald_input_types::FileRef;
use bald_layout_options::{Options, Tuning};

pub struct LinkOptionsInputs<'a> {
    pub tuning: Tuning,
    pub args: &'a LinkArgs<'a>,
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
    if args.execute_only && arch != bald_elf::Arch::Aarch64 {
        anyhow::bail!("--execute-only is only supported on aarch64 targets");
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
    // A script's OUTPUT_FORMAT names the target it was written for. bald
    // takes the real one from the objects, so a mismatch means the script
    // belongs to another link — and applying its addresses anyway would
    // produce an image nobody asked for.
    if let Some(want) = &args.script_format {
        let ok = match arch {
            bald_elf::Arch::X86_64 => want.contains("x86-64") || want.contains("x86_64"),
            bald_elf::Arch::Aarch64 => want.contains("aarch64"),
            bald_elf::Arch::Riscv64 => want.contains("riscv"),
            // ld's name for the 32-bit target is "elf32-i386"; a script
            // written for x86-64 says "x86-64" and must not be applied here.
            bald_elf::Arch::X86 => want.contains("i386"),
        };
        if !ok {
            anyhow::bail!("the linker script is written for {want}, but this link is {arch:?}");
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
    let opts = Options {
        bin_path: tuning.bin_path,
        aarch64_branch_range: tuning.aarch64_branch_range,
        arch,
        e_flags,
        gnu_osabi,
        entry: &args.common.entry,
        interp: &args.dynamic_linker,
        pie: args.pie,
        execstack: args.execstack,
        build_id: args.build_id.clone(),
        package_metadata: args.package_metadata.clone(),
        retain_symbols: args.retain_symbols.clone(),
        no_section_headers: args.no_section_headers,
        // The tags carry a colon-separated list, which is how the loader
        // reads several audit libraries out of one entry.
        audit: (!args.audit.is_empty()).then(|| args.audit.join(":")),
        depaudit: (!args.depaudit.is_empty()).then(|| args.depaudit.join(":")),
        filter: &args.filter,
        auxiliary: &args.auxiliary,
        section_order: args.section_order,
        unique: args
            .unique
            .as_deref()
            .map(bald_version_script::Pattern::parse),
        symbol_order: args.symbol_order.clone(),
        warn_symbol_ordering: args.warn_symbol_ordering,
        memtag_mode: args.memtag_mode,
        memtag_heap: args.memtag_heap,
        memtag_stack: args.memtag_stack,
        android_relr_tags: args.android_relr_tags,
        gnu_unique: args.gnu_unique,
        execute_only: args.execute_only,
        call_graph_profile_sort: args.call_graph_profile_sort,
        call_graph_order: args.call_graph_order.clone(),
        print_symbol_order: args.print_symbol_order.clone(),
        magic: args.magic,
        rosegment: args.rosegment,
        spare_program_headers: args.spare_program_headers,
        orphan_handling: args.orphan_handling,
        dt_flags_1: args.z_flags.dt_flags_1,
        dt_flags: args.z_flags.dt_flags,
        stack_size: args.z_flags.stack_size,
        relro: args.relro,
        now: args.now,
        pack_relative_relocs: args.pack_relative_relocs,
        hash_style: args.hash_style,
        relr_hint: std::sync::atomic::AtomicU64::new(0),
        // Not under -r (the output is re-linked; debug stays raw) nor
        // --incremental (the patch path assumes fixed raw section slots).
        compress_debug: if args.common.relocatable || args.incremental {
            DebugCompress::None
        } else {
            args.compress_debug
        },
        compress_sections: if args.common.relocatable || args.incremental {
            Vec::new()
        } else {
            args.compress_rules
                .iter()
                .map(|(glob, scheme)| (bald_version_script::Pattern::parse(glob), *scheme))
                .collect()
        },
        shared: args.common.shared,
        file_input_indices: file_indices,
        dso_input_indices: dso_indices,
        positional_input_order: !has_lto,
        unresolved: args.unresolved,
        no_undefined: args.no_undefined,
        allow_shlib_undefined: args.allow_shlib_undefined,
        soname: args.common.soname.as_deref(),
        export_dynamic: args.export_dynamic,
        rpath,
        version_script: args.version_script.as_ref(),
        dynamic_list: args.dynamic_list.as_ref(),
        dynamic_list_symbolic: args.dynamic_list_symbolic,
        dynamic_data: args.dynamic_data,
        no_undefined_version: args.no_undefined_version,
        spare_dynamic_tags: args.spare_dynamic_tags,
        section_start: &args.section_start,
        eh_frame_hdr: args.eh_frame_hdr,
        output_basename: args
            .common
            .output
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("a.out"),
        strip_debug: args.common.strip_debug || args.common.strip_all,
        strip_all: args.common.strip_all,
        discard_locals: args.common.discard_locals,
        gc_sections: args.gc_sections && !args.common.relocatable,
        incremental: args.incremental && !args.common.relocatable,
        bsymbolic: args.bsymbolic,
        exclude_libs: &args.exclude_libs,
        excluded_lto_symbols,
        init: args.common.init.as_deref(),
        fini: args.fini.as_deref(),
        page_size: args
            .max_page_size
            .unwrap_or_else(|| arch.default_max_page_size()),
        relocatable: args.common.relocatable,
        image_base: args.common.image_base,
        script: args.script_sections.as_deref(),
        force_common: args.force_common,
        unique_orphans: args.unique_orphans,
        relax: args.relax,
        relax_gp: args.relax_gp,
        check_sections: args.check_sections,
        emit_relocs: args.emit_relocs,
    };
    Ok(opts)
}
