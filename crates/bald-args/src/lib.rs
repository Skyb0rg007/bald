//! Command-line argument parsing.
//!
//! We accept the subset of GNU ld's interface that compilers actually pass,
//! ignoring flags that are no-ops for a static x86-64 link so that
//! `cc -fuse-ld=bald`-style invocations have a chance of working as the
//! feature set grows.

use anyhow::{Result, bail};
use std::path::PathBuf;

pub use bald_args_types::*;
pub use bald_args_values::{apply_error_limit, set_error_limit, silence_warnings, warn, warnings};

use bald_args_script::take_aux_files;
use bald_args_state::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, InputState,
    MachoState, OptimizationState, ParseState, PeState, ScriptState,
};
use bald_args_values::{canonical_option, expand_sysroot_path};

#[cfg(test)]
use bald_elf::{DF_1_ORIGIN, DF_ORIGIN};

pub fn parse<I: Iterator<Item = &'static str>>(mut argv: I) -> Result<Args> {
    // A parse that failed leaves its files behind; the next one in the same
    // process (the tests parse many times) must not inherit them.
    let _ = take_aux_files();
    let mut state = ParseState::default();

    while let Some(arg) = argv.next() {
        // Keep slash-form recognition narrow so ordinary absolute Unix paths
        // such as `/tmp/input.obj` remain input filenames.
        let bytes = arg.as_bytes();
        if bytes.len() >= b"/export:".len()
            && bytes[..b"/export:".len()].eq_ignore_ascii_case(b"/export:")
        {
            let value = &arg[b"/export:".len()..];
            if value.is_empty() {
                bail!("/EXPORT: requires an export specification");
            }
            state.pe.exports.push(value.to_string());
            continue;
        }
        if bytes.len() >= b"/def:".len() && bytes[..b"/def:".len()].eq_ignore_ascii_case(b"/def:") {
            let value = &arg[b"/def:".len()..];
            if value.is_empty() {
                bail!("/DEF: requires a module-definition path");
            }
            state.pe.definitions.push(PathBuf::from(value));
            state.input.inputs.push(Input {
                kind: InputKind::File(value),
                direct: false,
                as_needed: state.input.as_needed,
                weak: false,
                whole_archive: state.input.whole_archive,
                link_static: state.input.link_static,
                binary: state.input.binary_format,
                lazy: state.input.lazy_objects,
            });
            continue;
        }
        // Fast path: anything not starting with '-' is an input file. The
        // option match below is a long chain of literal and prefix tests all
        // beginning with '-'; on a many-object command line, running a few
        // dozen of them per object file was ~4% of the whole link's
        // instructions.
        if !arg.starts_with('-') {
            state.input.inputs.push(Input {
                kind: InputKind::File(arg),
                direct: true,
                as_needed: state.input.as_needed,
                weak: false,
                whole_archive: state.input.whole_archive,
                link_static: state.input.link_static,
                binary: state.input.binary_format,
                lazy: state.input.lazy_objects,
            });
            continue;
        }
        // One dash or two: the same option either way.
        let arg: &'static str = canonical_option(arg).unwrap_or(arg);
        if bald_args_parse_a::handle(arg, &mut argv, &mut state)? {
            continue;
        }
        if bald_args_parse_b::handle(arg, &mut argv, &mut state)? {
            continue;
        }
        bald_args_parse_c::handle(arg, &mut argv, &mut state)?;
    }

    // STARTUP(file) in a script is an input, and the first one of all.
    let ParseState {
        input,
        common,
        elf_layout,
        elf_link,
        elf_dynamic,
        diagnostics,
        macho,
        script,
        pe,
        optimization,
    } = state;
    let InputState {
        mut inputs,
        mut lib_dirs,
        framework_dirs,
        as_needed: _,
        whole_archive: _,
        link_static: _,
        binary_format: _,
        lazy_objects: _,
    } = input;
    let CommonState {
        mut output,
        mut entry,
        strip_all,
        strip_debug,
        stats,
        fork,
        threads,
        icf,
        fatal_warnings,
        dependency_file,
        no_warnings,
        shared,
        soname,
        rpath,
        aux_hash,
        time_trace,
        time_trace_on,
        time_trace_granularity,
        reproduce,
        init,
        map_file,
        trace,
        image_base,
        entry_explicit,
        relocatable,
    } = common;
    let ElfLayoutState {
        gc_sections,
        static_mode,
        dynamic_linker,
        pie,
        build_id,
        package_metadata,
        magic,
        unique,
        section_order,
        compress_rules,
        symbol_order,
        warn_symbol_ordering,
        print_icf_sections,
        keep_unique,
        spare_program_headers,
        rosegment,
        eh_frame_hdr,
        hash_style,
        compress_debug,
        section_start,
    } = elf_layout;
    let ElfLinkState {
        retain_symbols,
        undef_action,
        allow_shlib_undefined,
        just_symbols,
        z,
        print_gc_sections,
        orphan_handling,
        verbose,
        gc_keep_exported,
        ignore_unresolved,
        export_dynamic,
        sysroot,
        spare_dynamic_tags,
        unresolved,
        fini,
        incremental,
        force_common,
        inhibit_common,
        default_symver,
        dependent_libraries,
        gnu_unique,
        no_cross_refs,
        plugin,
        plugin_opts,
    } = elf_link;
    let ElfDynamicState {
        audit,
        depaudit,
        filter,
        auxiliary,
        mut version_script,
        mut version_text,
        dynamic_list,
        dynamic_list_symbolic,
        dynamic_data,
        dynamic_list_explicit,
        no_undefined_version,
        wrap,
        defsyms,
        defsym_aliases,
        bsymbolic,
        undefined,
        exclude_libs,
        undefined_glob,
    } = elf_dynamic;
    let DiagnosticsState {
        warn_execstack,
        error_execstack,
        warn_rwx_segments,
        error_rwx_segments,
        print_archive_stats,
        why_extract,
        print_symbol_counts,
        gdb_index,
        separate_debug_file,
        separate_debug_on,
        print_map,
        why_live,
        error_limit,
        save_temps,
        print_symbol_order,
        trace_symbols,
        cref,
    } = diagnostics;
    let MachoState {
        arch,
        dead_strip,
        bundle,
        objc_load,
        discard_locals,
        undefined_dynamic,
        flat_namespace,
        compatibility_version,
        current_version,
        dependency_info,
        sectcreate,
        sectalign,
        segprot,
        aliases,
        lto_library,
        unexported_symbols,
        order_file,
        headerpad,
        headerpad_max,
        no_fixup_chains,
        ignore_optimization_hints,
        exported_symbols,
        syslibroot,
        platform_version,
        why_load,
    } = macho;
    let ScriptState {
        mut script_sections,
        script_format,
        startup_file,
        output_from_script,
        script_entry,
    } = script;
    let PeState {
        subsystem,
        stack_reserve: pe_stack_reserve,
        stack_commit: pe_stack_commit,
        heap_reserve: pe_heap_reserve,
        heap_commit: pe_heap_commit,
        os_version: pe_os_version,
        image_version: pe_image_version,
        subsystem_version: pe_subsystem_version,
        file_alignment: pe_file_alignment,
        section_alignment: pe_section_alignment,
        pdb,
        out_implib,
        output_def,
        export_all_symbols,
        exports: pe_exports,
        definitions: pe_definitions,
        large_address_aware: pe_large_address_aware,
        no_default_libraries,
    } = pe;
    let OptimizationState {
        unique_orphans,
        relax,
        relax_gp,
        remap_inputs,
        android_relr_tags,
        memtag_mode,
        memtag_heap,
        memtag_stack,
        execute_only,
        call_graph_profile_sort,
        call_graph_order,
        oformat_binary,
        print_memory_usage,
        check_sections,
        emit_relocs,
    } = optimization;

    if let Some(file) = startup_file {
        inputs.insert(
            0,
            Input {
                kind: InputKind::File(String::leak(file)),
                direct: false,
                as_needed: false,
                weak: false,
                whole_archive: false,
                link_static: false,
                binary: false,
                lazy: false,
            },
        );
    }
    // OUTPUT("name") in a script says where to write when `-o` did not.
    if output == *"a.out"
        && let Some(o) = output_from_script
    {
        output = PathBuf::from(o);
    }
    // --orphan-handling: it is the SECTIONS command that decides what an
    // orphan is, so the mode lives with the script. Without one bald has no
    // orphans — its built-in layout names everything it creates — and a
    // link that asked for the check deserves to hear that rather than have
    // the flag quietly do nothing.
    match (orphan_handling, script_sections.as_mut()) {
        (OrphanHandling::Place, _) => {}
        (mode, Some(sc)) if sc.insert().is_none() => {
            if mode == OrphanHandling::Discard {
                std::sync::Arc::get_mut(sc)
                    .expect("the script is not shared yet")
                    .set_discard_orphans();
            }
        }
        _ => warn(format_args!(
            "--orphan-handling has nothing to act on without a SECTIONS script"
        )),
    }
    // ENTRY() in a script names the entry symbol, but an explicit -e on the
    // command line outranks it (GNU ld's precedence).
    if !entry_explicit && let Some(e) = script_entry {
        entry = e;
    }
    // --default-symver: every exported symbol that no version script named
    // gets one whose name is the soname. That is a version script — the
    // catch-all node ld's own implementation amounts to — so it is written
    // as one and parsed with the rest, which keeps one set of matching rules
    // in the link (an explicit name still outranks this wildcard).
    if default_symver {
        match &soname {
            Some(name) => version_text.push(format!("{name} {{ global: *; }};")),
            // ld takes the version name from the soname; with no soname
            // there is no name to give, and silently versioning nothing
            // would be the wrong kind of quiet.
            None => bail!("--default-symver needs a -soname to take the version name from"),
        }
    }
    // Every version script the link was given, as one: the grammar is a
    // list of version nodes, so they concatenate.
    if !version_text.is_empty() {
        version_script = Some(
            bald_version_script::VersionScript::parse(&version_text.join("\n"))
                .map_err(|e| anyhow::anyhow!("version script: {e}"))?,
        );
    }
    // Last: a script's STARTUP() or INPUT() may be the only inputs there are.
    if inputs.is_empty() {
        bail!("no input files");
    }
    // ld: "--no-define-common may not be used without -shared". It is a
    // statement about who allocates the storage at run time, and in an
    // executable there is nobody else.
    if inhibit_common && !shared {
        bail!("--no-define-common may not be used without -shared");
    }
    let aux_files = take_aux_files();
    // Both of these write beside the output when given no path of their own.
    let separate_debug_file = separate_debug_on.then(|| {
        separate_debug_file.unwrap_or_else(|| {
            let mut p = output.clone().into_os_string();
            p.push(".dbg");
            PathBuf::from(p)
        })
    });
    // GNU's sysroot marker is interpreted after parsing so --sysroot is
    // global rather than accidentally positional. This also covers
    // SEARCH_DIR entries collected from linker scripts.
    for dir in &mut lib_dirs {
        *dir = expand_sysroot_path(dir, sysroot.as_deref());
    }

    // --time-trace with no path writes beside the output, as lld does.
    let time_trace = time_trace_on.then(|| {
        time_trace.unwrap_or_else(|| {
            let mut p = output.clone().into_os_string();
            p.push(".time-trace");
            PathBuf::from(p)
        })
    });
    Ok(Args {
        common: bald_args_types::CommonArgs {
            inputs,
            lib_dirs,
            output,
            entry,
            // A section header table is the only way to reach `.symtab` and
            // the rest; without one they are bytes nothing can name.
            strip_all: strip_all || z.no_section_headers,
            strip_debug,
            stats,
            icf,
            fork,
            threads,
            fatal_warnings,
            no_warnings,
            dependency_file,
            time_trace,
            time_trace_granularity,
            reproduce,
            aux_files,
            shared,
            soname,
            rpath,
            allow_multiple_def: z.allow_multiple_def,
            init,
            map_file,
            trace,
            image_base,
            relocatable,
        },
        macho: bald_args_types::MachoArgs {
            framework_dirs,
            arch,
            dead_strip,
            bundle,
            objc_load,
            discard_locals,
            undefined_dynamic,
            flat_namespace,
            compatibility_version,
            current_version,
            dependency_info,
            sectcreate,
            lto_library,
            aliases,
            segprot,
            sectalign,
            order_file,
            unexported_symbols,
            headerpad,
            headerpad_max,
            syslibroot,
            platform_version,
            no_fixup_chains,
            ignore_optimization_hints,
            exported_symbols,
            why_load,
        },
        pe: bald_args_types::PeArgs {
            subsystem,
            stack_reserve: pe_stack_reserve,
            stack_commit: pe_stack_commit,
            heap_reserve: pe_heap_reserve,
            heap_commit: pe_heap_commit,
            os_version: pe_os_version,
            image_version: pe_image_version,
            subsystem_version: pe_subsystem_version,
            file_alignment: pe_file_alignment,
            section_alignment: pe_section_alignment,
            pdb,
            out_implib,
            output_def,
            export_all_symbols,
            exports: pe_exports,
            definitions: pe_definitions,
            large_address_aware: pe_large_address_aware,
            no_default_libraries,
        },
        elf: bald_args_types::ElfArgs {
            gc_sections,
            static_mode,
            dynamic_linker,
            pie,
            execstack: z.execstack,
            build_id,
            package_metadata,
            retain_symbols,
            undef_action,
            no_section_headers: z.no_section_headers,
            allow_shlib_undefined,
            just_symbols,
            z_flags: z.flags,
            print_gc_sections,
            orphan_handling,
            print_archive_stats,
            why_extract,
            print_symbol_counts,
            gdb_index,
            separate_debug_file,
            magic,
            unique,
            section_order,
            compress_rules,
            symbol_order,
            warn_symbol_ordering,
            print_icf_sections,
            keep_unique,
            spare_program_headers,
            rosegment,
            verbose,
            gc_keep_exported,
            ignore_unresolved,
            warn_execstack,
            error_execstack,
            warn_rwx_segments,
            error_rwx_segments,
            audit,
            depaudit,
            filter,
            auxiliary,
            relro: z.relro,
            eh_frame_hdr,
            now: z.now,
            pack_relative_relocs: z.pack_relative_relocs,
            hash_style,
            compress_debug,
            sysroot,
            export_dynamic,
            version_script,
            dynamic_list,
            dynamic_list_symbolic,
            // -Bsymbolic-functions is symbolic binding that keeps data dynamic;
            // an explicit list takes that rule's place entirely.
            dynamic_data: dynamic_data
                || (matches!(
                    bsymbolic,
                    Bsymbolic::Functions | Bsymbolic::NonWeakFunctions
                ) && !dynamic_list_explicit),
            no_undefined_version,
            aux_hash,
            wrap,
            defsyms,
            defsym_aliases,
            bsymbolic,
            undefined,
            exclude_libs,
            no_undefined: z.no_undefined,
            spare_dynamic_tags,
            section_start,
            unresolved,
            fini,
            incremental,
            print_map,
            max_page_size: z.max_page_size,
            script_sections,
            script_format,
            force_common,
            unique_orphans,
            relax,
            relax_gp,
            remap_inputs,
            why_live,
            dependent_libraries,
            gnu_unique,
            android_relr_tags,
            memtag_mode,
            memtag_heap,
            memtag_stack,
            execute_only,
            undefined_glob,
            error_limit,
            save_temps,
            call_graph_profile_sort,
            call_graph_order,
            print_symbol_order,
            no_define_common: inhibit_common,
            no_cross_refs,
            oformat_binary,
            print_memory_usage,
            check_sections,
            trace_symbols,
            cref,
            emit_relocs,
            plugin,
            plugin_opts,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Parse from string slices, as if the program name were already skipped.
    // `parse` takes `&'static str` args (production leaks argv), so tests
    // leak their inputs too.
    fn p(args: &[&str]) -> Result<Args> {
        parse(args.iter().map(|s| &*String::leak(s.to_string())))
    }

    fn paths(a: &Args) -> Vec<String> {
        a.common
            .inputs
            .iter()
            .map(|i| match &i.kind {
                InputKind::File(p) => format!("F:{p}"),
                InputKind::Lib(l) => format!("L:{l}"),
                InputKind::Framework(f) => format!("W:{f}"),
            })
            .collect()
    }

    #[test]
    fn no_inputs_is_an_error() {
        assert!(p(&["-o", "out"]).is_err());
    }

    #[test]
    fn output_forms() {
        assert_eq!(
            p(&["-o", "x", "a.o"])
                .unwrap()
                .common
                .output
                .display()
                .to_string(),
            "x"
        );
        assert_eq!(
            p(&["--output", "x", "a.o"])
                .unwrap()
                .common
                .output
                .display()
                .to_string(),
            "x"
        );
        assert_eq!(
            p(&["-ox", "a.o"])
                .unwrap()
                .common
                .output
                .display()
                .to_string(),
            "x"
        ); // glued
    }

    #[test]
    fn entry_forms() {
        assert_eq!(p(&["-e", "start", "a.o"]).unwrap().common.entry, "start");
        assert_eq!(p(&["-estart", "a.o"]).unwrap().common.entry, "start"); // glued
        assert_eq!(p(&["--entry=start", "a.o"]).unwrap().common.entry, "start");
        assert_eq!(p(&["a.o"]).unwrap().common.entry, "_start"); // default
    }

    #[test]
    fn lib_and_libpath_forms() {
        let a = p(&["-L", "/x", "-L/y", "-l", "foo", "-lbar", "a.o"]).unwrap();
        assert_eq!(
            a.common
                .lib_dirs
                .iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>(),
            vec!["/x", "/y"]
        );
        assert_eq!(paths(&a), vec!["L:foo", "L:bar", "F:a.o"]); // order preserved
    }

    #[test]
    fn output_kind_flags() {
        assert!(p(&["-shared", "a.o"]).unwrap().common.shared);
        assert!(p(&["--dll", "a.o"]).unwrap().common.shared);
        assert!(p(&["-pie", "a.o"]).unwrap().pie);
        assert!(!p(&["-pie", "-no-pie", "a.o"]).unwrap().pie); // last wins
        assert!(p(&["-static", "a.o"]).unwrap().static_mode);
        assert!(p(&["-s", "a.o"]).unwrap().common.strip_all);
        assert!(p(&["--strip-all", "a.o"]).unwrap().common.strip_all);
        assert!(p(&["-S", "a.o"]).unwrap().common.strip_debug);
        assert!(!p(&["-S", "a.o"]).unwrap().common.strip_all); // -S keeps the symtab
        assert!(p(&["a.o"]).unwrap().common.fork); // fork on by default
        assert!(!p(&["--no-fork", "a.o"]).unwrap().common.fork);
        assert!(p(&["--gc-sections", "a.o"]).unwrap().gc_sections);
        assert!(
            p(&["-ignore_optimization_hints", "a.o"])
                .unwrap()
                .macho
                .ignore_optimization_hints
        );
    }

    #[test]
    fn thread_count_flags() {
        // Default: no request, the pool policy decides.
        assert_eq!(p(&["a.o"]).unwrap().common.threads, None);
        assert_eq!(p(&["--threads=8", "a.o"]).unwrap().common.threads, Some(8));
        assert_eq!(p(&["--no-threads", "a.o"]).unwrap().common.threads, Some(1));
        // Bare --threads is mold's "decide for me", not an error.
        assert_eq!(p(&["--threads", "a.o"]).unwrap().common.threads, None);
        // A build system passing these must never fail the link outright,
        // but a nonsense count is worth rejecting loudly.
        assert!(p(&["--threads=0", "a.o"]).is_err());
        assert!(p(&["--threads=x", "a.o"]).is_err());
    }

    #[test]
    fn z_keywords_spaced_and_glued() {
        assert!(p(&["-z", "now", "a.o"]).unwrap().now);
        assert!(p(&["-znow", "a.o"]).unwrap().now); // glued form
        assert_eq!(
            p(&["-z", "noexecstack", "a.o"]).unwrap().execstack,
            Some(false)
        );
        assert_eq!(p(&["-zexecstack", "a.o"]).unwrap().execstack, Some(true));
        assert!(!p(&["-z", "norelro", "a.o"]).unwrap().relro);
        assert!(p(&["a.o"]).unwrap().relro); // relro on by default
        let a = p(&[
            "-Bgroup",
            "-z",
            "defs",
            "-zmuldefs",
            "-zpack-relative-relocs",
            "-z",
            "nosectionheader",
            "-z",
            "max-page-size=8192",
            "-z",
            "stack-size=16384",
            "-zorigin",
            "a.o",
        ])
        .unwrap();
        assert!(a.no_undefined);
        assert!(a.common.allow_multiple_def);
        assert!(a.pack_relative_relocs);
        assert!(a.no_section_headers);
        assert!(a.common.strip_all);
        assert_eq!(a.max_page_size, Some(8192));
        assert_eq!(a.z_flags.stack_size, Some(16384));
        assert_ne!(a.z_flags.dt_flags_1 & bald_elf::DF_1_GROUP, 0);
        assert_ne!(a.z_flags.dt_flags_1 & DF_1_ORIGIN, 0);
        assert_ne!(a.z_flags.dt_flags & DF_ORIGIN, 0);
        // Unknown -z keyword is accepted and ignored, not an error.
        assert!(p(&["-z", "somethingelse", "a.o"]).is_ok());
    }

    #[test]
    fn as_needed_is_positional() {
        // Only inputs *after* --as-needed carry the flag; --no-as-needed resets.
        let a = p(&["a.o", "--as-needed", "-lb", "--no-as-needed", "-lc"]).unwrap();
        assert_eq!(a.common.inputs.len(), 3);
        assert!(!a.common.inputs[0].as_needed); // a.o (before)
        assert!(a.common.inputs[1].as_needed); //  -lb (in region)
        assert!(!a.common.inputs[2].as_needed); // -lc (after reset)
    }

    #[test]
    fn whole_archive_is_positional() {
        let a = p(&["--whole-archive", "x.a", "--no-whole-archive", "y.a"]).unwrap();
        assert!(a.common.inputs[0].whole_archive); // x.a bracketed
        assert!(!a.common.inputs[1].whole_archive); // y.a after --no-whole-archive
    }

    #[test]
    fn bstatic_bdynamic_is_positional() {
        // How rustc brackets its static rlibs while leaving system libs dynamic.
        let a = p(&["-Bstatic", "-lfoo", "-Bdynamic", "-lc", "-ldl"]).unwrap();
        assert!(a.common.inputs[0].link_static); // -lfoo inside -Bstatic
        assert!(!a.common.inputs[1].link_static); // -lc after -Bdynamic
        assert!(!a.common.inputs[2].link_static); // -ldl still dynamic
        // -Bstatic is positional, NOT the global -static: a .so must still link.
        assert!(!a.static_mode);
        // -dn/-dy are the classic aliases.
        let b = p(&["-dn", "-lx", "-dy", "-ly"]).unwrap();
        assert!(b.common.inputs[0].link_static);
        assert!(!b.common.inputs[1].link_static);
        // -static remains the global mode and marks every -l static.
        let c = p(&["-static", "-lz"]).unwrap();
        assert!(c.static_mode);
    }

    #[test]
    fn defsym_parsing() {
        assert_eq!(
            p(&["--defsym=a=0x10", "o.o"]).unwrap().defsyms,
            vec![("a".into(), 0x10)]
        );
        assert_eq!(
            p(&["--defsym", "b=42", "o.o"]).unwrap().defsyms,
            vec![("b".into(), 42)]
        );
        assert!(p(&["--defsym=bad", "o.o"]).is_err()); // no '='
        // A bare identifier RHS is a symbol alias, not an error.
        assert_eq!(
            p(&["--defsym=x=other_sym", "o.o"]).unwrap().defsym_aliases,
            vec![("x".into(), "other_sym".into())]
        );
        // Arithmetic expressions are still unsupported.
        assert!(p(&["--defsym=x=other+4", "o.o"]).is_err());
    }

    #[test]
    fn rpath_accumulates() {
        assert_eq!(
            p(&["-rpath", "/a", "-rpath=/b", "-R", "/c", "o.o"])
                .unwrap()
                .common
                .rpath,
            vec!["/a", "/b", "/c"]
        );
    }

    #[test]
    fn wrap_and_export_and_muldefs() {
        assert_eq!(
            p(&["--wrap=malloc", "--wrap", "free", "o.o"]).unwrap().wrap,
            vec!["malloc", "free"]
        );
        assert!(p(&["-E", "o.o"]).unwrap().export_dynamic);
        assert!(p(&["--export-dynamic", "o.o"]).unwrap().export_dynamic);
        assert!(
            p(&["--allow-multiple-definition", "o.o"])
                .unwrap()
                .common
                .allow_multiple_def
        );
    }

    #[test]
    fn soname_forms() {
        assert_eq!(
            p(&["-soname", "libx.so", "o.o"])
                .unwrap()
                .common
                .soname
                .as_deref(),
            Some("libx.so")
        );
        assert_eq!(
            p(&["-h", "libx.so", "o.o"])
                .unwrap()
                .common
                .soname
                .as_deref(),
            Some("libx.so")
        );
        assert_eq!(
            p(&["-hlibx.so", "o.o"]).unwrap().common.soname.as_deref(),
            Some("libx.so")
        ); // glued
        assert_eq!(
            p(&["-soname=libx.so", "o.o"])
                .unwrap()
                .common
                .soname
                .as_deref(),
            Some("libx.so")
        );
        // The glued `-h<soname>` rule must NOT swallow -hash-style=<style>
        // (the GCC driver passes the single-dash form): a shared library's
        // DT_SONAME would otherwise be corrupted to "ash-style=gnu".
        let gnu = p(&["-hash-style=gnu", "o.o"]).unwrap();
        assert_eq!(gnu.common.soname, None);
        assert_eq!(gnu.hash_style, HashStyle::Gnu);
        assert_eq!(
            p(&["--hash-style=sysv", "o.o"]).unwrap().hash_style,
            HashStyle::Sysv
        );
        assert_eq!(
            p(&["--hash-style=both", "o.o"]).unwrap().hash_style,
            HashStyle::Both
        );
        assert!(p(&["--hash-style=unknown", "o.o"]).is_err());
    }

    #[test]
    fn emulation_and_unknown_flags() {
        assert!(p(&["-m", "elf_x86_64", "o.o"]).is_ok());
        assert!(p(&["-m", "i386pep", "o.o"]).is_ok());
        // The 32-bit target is real now; what it does not do (dynamic
        // linking) is refused later, where the link knows it is dynamic.
        assert!(p(&["-m", "elf_i386", "o.o"]).is_ok());
        assert!(p(&["-m", "elf32_x86_64", "o.o"]).is_err()); // x32, which bald has not
        assert!(p(&["--totally-unknown-flag", "o.o"]).is_err());
        // Cross-target emulations the GCC driver passes, in the joined `-m<emu>`
        // spelling it uses — aarch64 and riscv64 must be accepted, not just x86.
        assert!(p(&["-maarch64linux", "o.o"]).is_ok());
        assert!(p(&["-melf64lriscv", "o.o"]).is_ok());
        assert!(p(&["-mfoobar", "o.o"]).is_err()); // still rejects unknown targets
        assert!(p(&["-b", "elf32-i386", "o.o"]).is_ok());
        let bundle = p(&["-bundle", "o.o"]).unwrap();
        assert!(bundle.common.shared && bundle.macho.bundle);
        // Accepted no-ops don't error, including -X/-x (discard locals/all).
        assert!(
            p(&[
                "-O2",
                "--nxcompat",
                "--warn-common",
                "--sort-common",
                "-znoexecstack",
                "o.o"
            ])
            .is_ok()
        );
        assert!(p(&["-X", "-x", "--discard-locals", "--discard-all", "o.o"]).is_ok());
    }

    #[test]
    fn version_script_missing_file_errors() {
        assert!(p(&["--version-script=/no/such/file", "o.o"]).is_err());
    }

    #[test]
    fn subsystem_forms() {
        assert_eq!(
            p(&["--subsystem", "windows", "o.o"])
                .unwrap()
                .pe
                .subsystem
                .as_deref(),
            Some("windows")
        );
        assert_eq!(
            p(&["--subsystem=console", "o.o"])
                .unwrap()
                .pe
                .subsystem
                .as_deref(),
            Some("console")
        );
        assert_eq!(p(&["o.o"]).unwrap().pe.subsystem, None);
    }

    #[test]
    fn pe_optional_header_controls() {
        let a = p(&[
            "--stack=0x300000,0x8000",
            "--heap",
            "0x400000,0x9000",
            "--file-alignment=1024",
            "--section-alignment",
            "8192",
            "--major-os-version=10",
            "--minor-os-version",
            "2",
            "--major-image-version",
            "3",
            "--minor-image-version=4",
            "--subsystem=windows:7.5",
            "o.o",
        ])
        .unwrap();
        assert_eq!((a.pe.stack_reserve, a.pe.stack_commit), (0x300000, 0x8000));
        assert_eq!((a.pe.heap_reserve, a.pe.heap_commit), (0x400000, 0x9000));
        assert_eq!((a.pe.file_alignment, a.pe.section_alignment), (1024, 8192));
        assert_eq!(a.pe.os_version, (10, 2));
        assert_eq!(a.pe.image_version, (3, 4));
        assert_eq!(a.pe.subsystem_version, (7, 5));
        assert_eq!(a.pe.subsystem.as_deref(), Some("windows"));
        assert!(p(&["--stack=4096,8192", "o.o"]).is_err());
        assert!(p(&["--file-alignment=768", "o.o"]).is_err());
        assert_eq!(
            p(&["--pdb=app.pdb", "o.o"]).unwrap().pe.pdb.as_deref(),
            Some(std::path::Path::new("app.pdb"))
        );
        let pe = p(&[
            "--out-implib=app.lib",
            "--output-def",
            "app.def",
            "--export-all-symbols",
            "--disable-large-address-aware",
            "o.o",
        ])
        .unwrap();
        assert_eq!(
            pe.pe.out_implib.as_deref(),
            Some(std::path::Path::new("app.lib"))
        );
        assert_eq!(
            pe.pe.output_def.as_deref(),
            Some(std::path::Path::new("app.def"))
        );
        assert!(pe.pe.export_all_symbols);
        assert!(!pe.pe.large_address_aware);
    }

    #[test]
    fn pe_explicit_exports_preserve_absolute_input_paths() {
        let args = p(&[
            "/ExPoRt:public=internal,@7,DATA",
            "--export",
            "forwarded=KERNEL32.GetCurrentProcessId",
            "--export=plain",
            "/DeF:/tmp/exports.txt",
            "/tmp/input.obj",
        ])
        .unwrap();
        assert_eq!(
            args.pe.exports,
            [
                "public=internal,@7,DATA",
                "forwarded=KERNEL32.GetCurrentProcessId",
                "plain",
            ]
        );
        assert_eq!(paths(&args), ["F:/tmp/exports.txt", "F:/tmp/input.obj"]);
        assert_eq!(args.pe.definitions, [PathBuf::from("/tmp/exports.txt")]);
        assert!(p(&["/EXPORT:", "o.obj"]).is_err());
        assert!(p(&["/DEF:", "o.obj"]).is_err());
        assert!(p(&["--export=", "o.obj"]).is_err());
    }

    #[test]
    fn platform_version_is_parsed_and_validated() {
        assert_eq!(
            p(&[
                "-platform_version",
                "ios-simulator",
                "17.2",
                "18.1.3",
                "o.o"
            ])
            .unwrap()
            .macho
            .platform_version,
            (7, (17 << 16) | (2 << 8), (18 << 16) | (1 << 8) | 3)
        );
        assert!(p(&["-platform_version", "plan9", "1", "1", "o.o"]).is_err());
        assert!(p(&["-platform_version", "macos", "14.256", "15", "o.o"]).is_err());
    }

    #[test]
    fn sysroot_expands_marked_library_paths_independent_of_option_order() {
        let args = p(&[
            "-L=/usr/lib",
            "-L$SYSROOT/lib64",
            "-L${SYSROOT}/opt/lib",
            "-L/not/sysrooted",
            "--sysroot=/sdk",
            "o.o",
        ])
        .unwrap();
        assert_eq!(
            args.common.lib_dirs,
            vec![
                PathBuf::from("/sdk/usr/lib"),
                PathBuf::from("/sdk/lib64"),
                PathBuf::from("/sdk/opt/lib"),
                PathBuf::from("/not/sysrooted"),
            ]
        );
        assert_eq!(args.sysroot, Some(PathBuf::from("/sdk")));
        assert_eq!(
            p(&["-L=/host/lib", "o.o"]).unwrap().common.lib_dirs,
            vec![PathBuf::from("/host/lib")]
        );
    }
}
