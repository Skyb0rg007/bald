use super::{
    CommonState, DebugCompress, ElfDynamicState, ElfLayoutState, ElfLinkState, InputKind,
    InputState, LinkerScriptState, MachoArgs, PathBuf, Result, ScriptInputMode, ScriptState,
    apply_linker_script, bail, load_dynamic_list, load_version_script, parse_hash_style,
    parse_section_address, push_defsym, set_build_id,
};
pub(super) struct State<'state, 'arg> {
    pub input: &'state mut InputState<'arg>,
    pub common: &'state mut CommonState,
    pub elf_dynamic: &'state mut ElfDynamicState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub elf_link: &'state mut ElfLinkState,
    pub macho: &'state mut MachoArgs,
    pub script: &'state mut ScriptState,
}
pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    mut state: State<'_, 'arg>,
) -> Result<bool> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        s if s.starts_with("--build-id=") => {
            set_build_id(
                state.elf_layout,
                &s["--build-id=".len()..],
                state.common.lld,
            );
        }
        s if s.starts_with("-plugin-opt=") => {
            state
                .elf_link
                .push_plugin_option(s["-plugin-opt=".len()..].to_string(), state.common.lld);
        }
        s if s.starts_with("--hash-style=") || s.starts_with("-hash-style=") => {
            state.elf_layout.hash_style = parse_hash_style(s.rsplit_once('=').unwrap().1)?;
        }
        s if s.starts_with("--sysroot=") => {
            state.elf_link.sysroot = Some(PathBuf::from(&s["--sysroot=".len()..]))
        }
        s if s.starts_with("-dynamic-linker=") => {
            state.elf_layout.dynamic_linker = s["-dynamic-linker=".len()..].to_string();
            state.elf_layout.dynamic_linker_given = true;
        }
        s if s.starts_with("-o") && s.len() > 2 => {
            state.common.output = PathBuf::from(&s[2..]);
            state.common.output_explicit = true;
        }
        s if s.starts_with("-e") && s.len() > 2 && !s.starts_with("--") => {
            state.common.entry = s[2..].to_string();
            state.common.entry_explicit = true;
        }
        s if s.starts_with("--entry=") => {
            state.common.entry = s["--entry=".len()..].to_string();
            state.common.entry_explicit = true;
        }
        s if s.starts_with("--version-script=") => load_version_script(
            &mut state.common.aux_files,
            (state.common.chroot.as_deref(), &state.input.lib_dirs),
            &s["--version-script=".len()..],
            &mut state.elf_dynamic.version_text,
            &mut state.common.aux_hash,
        )?,
        s if s.starts_with("--dynamic-list=") => {
            load_dynamic_list(
                &mut state.common.aux_files,
                (state.common.chroot.as_deref(), &state.input.lib_dirs),
                &s["--dynamic-list=".len()..],
                &mut state.elf_dynamic.dynamic_list,
                &mut state.common.aux_hash,
                state.common.lld,
            )?;
            state.elf_dynamic.dynamic_list_symbolic = true;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        s if s.starts_with("--export-dynamic-symbol-list=") => {
            load_dynamic_list(
                &mut state.common.aux_files,
                (state.common.chroot.as_deref(), &state.input.lib_dirs),
                &s["--export-dynamic-symbol-list=".len()..],
                &mut state.elf_dynamic.dynamic_list,
                &mut state.common.aux_hash,
                state.common.lld,
            )?;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        s if s.starts_with("--export-dynamic-symbol=") => {
            state
                .elf_dynamic
                .dynamic_list
                .get_or_insert_with(Default::default)
                .add_str_for(&s["--export-dynamic-symbol=".len()..], state.common.lld)?;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        s if s.starts_with("--wrap=") => state
            .elf_dynamic
            .wrap
            .push(s["--wrap=".len()..].to_string()),
        s if s.starts_with("--undefined=") => state
            .elf_dynamic
            .undefined
            .push(s["--undefined=".len()..].into()),
        s if s.starts_with("--require-defined=") => {
            let name = s["--require-defined=".len()..].to_string();
            state.elf_dynamic.require_defined.push(name.clone());
            state.elf_dynamic.undefined.push(name.into());
        }
        s if s.starts_with("--exclude-libs=") => {
            state.elf_dynamic.exclude_libs.extend(
                s["--exclude-libs=".len()..]
                    .split([',', ':'])
                    .map(str::to_string),
            );
        }
        s if s.starts_with("-Map=") => {
            state.common.map_file = bald_driver_options::report_path(&s["-Map=".len()..]);
            if state.common.map_file.is_none() && !state.common.lld && !state.common.llvm_grammar {
                diagnostics.warn(format_args!(
                    "no file/directory name provided for map output; ignored"
                ));
            }
        }
        s if s.starts_with("-init=") => state.common.init = Some(s["-init=".len()..].to_string()),
        s if s.starts_with("-fini=") => state.elf_link.fini = Some(s["-fini=".len()..].to_string()),
        s if s.starts_with("--defsym=") => push_defsym(
            state.elf_dynamic,
            &s["--defsym=".len()..],
            state.common.lld,
            state.input.inputs.len(),
            state.input.group(),
            diagnostics,
        )?,
        // Both drivers accept a joined or separate compression algorithm.
        // zlib-gabi is GNU's alias for the SHF_COMPRESSED format.
        s if s == "--compress-debug-sections" || s.starts_with("--compress-debug-sections=") => {
            let value = s
                .strip_prefix("--compress-debug-sections=")
                .map_or_else(|| next(s), Ok)?;
            state.elf_layout.compress_debug = match value {
                "zlib" => DebugCompress::Zlib,
                "zlib-gabi" if !state.common.lld => DebugCompress::Zlib,
                "zstd" => DebugCompress::Zstd,
                "none" => DebugCompress::None,
                other => bail!("unsupported --compress-debug-sections mode: {other}"),
            };
        }
        s if s == "--sort-section" || s.starts_with("--sort-section=") => {
            let value = match s.strip_prefix("--sort-section=") {
                Some(value) => value,
                None => next(s)?,
            };
            state.elf_layout.section_order = match value {
                "name" => bald_args_elf::SectionOrder::SortByName,
                "alignment" => bald_args_elf::SectionOrder::SortByAlignment,
                other => bail!("--sort-section: expected name or alignment, got `{other}'"),
            };
        }
        s if s.starts_with("-rpath=") => state.common.rpath.push(s["-rpath=".len()..].to_string()),
        s if s.starts_with("--rpath=") => {
            state.common.rpath.push(s["--rpath=".len()..].to_string())
        }
        s if s.starts_with("-rpath-link=") || s.starts_with("--rpath-link=") => {
            state
                .elf_dynamic
                .rpath_link
                .push(s.split_once('=').unwrap().1.to_string());
        }
        s if s.starts_with("-soname=") => {
            state.common.soname = Some(s["-soname=".len()..].to_string())
        }
        // GNU's text-segment address is unsupported by LLD.
        s if state.common.lld && (s == "-Ttext-segment" || s.starts_with("-Ttext-segment=")) => {
            bail!(
                "-Ttext-segment is not supported. Use --image-base if you intend to set the base address"
            );
        }
        "-Ttext-segment" => {
            state.common.image_base = Some(
                parse_section_address(next("-Ttext-segment")?, state.common.lld)
                    .map_err(|_| anyhow::anyhow!("invalid address for -Ttext-segment"))?,
            )
        }
        s if s.starts_with("-Ttext-segment=") => {
            state.common.image_base = Some(
                parse_section_address(&s["-Ttext-segment=".len()..], state.common.lld)
                    .map_err(|_| anyhow::anyhow!("invalid address for -Ttext-segment"))?,
            )
        }
        // GNU ld's addresses for the read-only data segment and the x86-64
        // large-data segment. Matched before `-T<script>`, which would
        // otherwise read them as a script named `rodata-segment=...`.
        "-Trodata-segment" | "-Tldata-segment" if !state.common.lld => {
            let addr = parse_section_address(next(arg)?, state.common.lld)
                .map_err(|_| anyhow::anyhow!("invalid address for {arg}"))?;
            segment_address(state.elf_layout, arg, addr);
        }
        s if !state.common.lld
            && (s.starts_with("-Trodata-segment=") || s.starts_with("-Tldata-segment=")) =>
        {
            let (name, value) = s.split_once('=').unwrap();
            let addr = parse_section_address(value, state.common.lld)
                .map_err(|_| anyhow::anyhow!("invalid address for {name}"))?;
            segment_address(state.elf_layout, name, addr);
        }
        // -T <script> / --script <script>: a linker script. Everything
        // it says that bald can honor is applied; anything it cannot is
        // an error naming the construct, never a silent partial apply.
        // -dT/--default-script differs only in precedence against the
        // built-in script, and bald has no built-in script to lose to.
        "-T" | "--script" | "-dT" | "--default-script" => {
            apply_script(&mut state, next(arg)?, arg.starts_with("-d"))?
        }
        s if s.starts_with("--script=")
            || s.starts_with("--default-script=")
            || (s.starts_with("-T") && s.len() > 2) =>
        {
            // `-T` joins its value without `=`: `-Tdir/a=b.ld` names the
            // script `dir/a=b.ld`, as getopt reads it.
            let path = (s.strip_prefix("--script="))
                .or_else(|| s.strip_prefix("--default-script="))
                .unwrap_or(&s["-T".len()..]);
            apply_script(&mut state, path, s.starts_with("--default-script="))?;
        }
        s if s.starts_with("--soname=") => {
            state.common.soname = Some(s["--soname=".len()..].to_string())
        }
        s if s.starts_with("-h") && s.len() > 2 => state.common.soname = Some(s[2..].to_string()),
        s if s.starts_with("-F") => {
            state.macho.framework_dirs.push(PathBuf::from(&s[2..]));
            state.elf_dynamic.push_filter(&s[2..], state.common.lld);
        }
        s if s.starts_with("-L") => state.input.lib_dirs.push(PathBuf::from(&s[2..])),
        s if s.starts_with("-l") => state.input.push(InputKind::Lib(s[2..].to_string())),
        // POSIX end of options: everything after it is a file, whatever
        // it looks like.
        "--" => {
            for rest in argv.by_ref() {
                if !state.input.native_argv.active() || !state.input.push_transported_file(rest)? {
                    state.input.push_file(rest);
                }
            }
        }
        // getopt's joined short options, once no long option matched:
        // `-fNAME` (GNU ld only), `-uSYM`, `-RPATH` and `-aKEYWORD`.
        s if s.starts_with("-f") && s.len() > 2 && !state.common.lld => {
            state.elf_dynamic.auxiliary.push(s[2..].to_string())
        }
        s if s.starts_with("-u") && s.len() > 2 => state.elf_dynamic.undefined.push(s[2..].into()),
        s if s.starts_with("-R") && s.len() > 2 => {
            // As for `-R PATH`: an existing file is --just-symbols (not
            // for ld.lld).
            let root = state.common.chroot.as_deref();
            if !state.common.lld
                && bald_args_script::r_is_just_symbols(root, &s[2..], &mut state.common.aux_hash)
            {
                state.elf_link.just_symbols.push(s[2..].to_string());
            } else {
                state.common.rpath.push(s[2..].to_string());
            }
        }
        "-aarchive" => state.input.link_static = true,
        "-ashared" | "-adefault" => state.input.link_static = false,
        s if s.starts_with('-') => bail!("unknown flag: {s}"),
        _ => {
            let input = state
                .input
                .input(InputKind::File(arg.to_owned().into()), true);
            state.input.inputs.push(input);
        }
    }
    Ok(true)
}
/// --subsystem <name>[:major[.minor]] selects the Windows PE subsystem and
/// can set its optional-header version in one form.
/// `default`: `-dT`, which ld reads only after the whole command line.
fn apply_script(state: &mut State<'_, '_>, path: &str, default: bool) -> Result<()> {
    let position = if default {
        usize::MAX
    } else {
        state.input.inputs.len()
    };
    if state.common.lld {
        bald_args_defsym_order::implicit::before_script(state.elf_dynamic);
    }
    let group = state.input.group();
    apply_linker_script(
        path,
        LinkerScriptState {
            pages: (
                state.elf_link.z.max_page_size,
                state.elf_link.z.flags.common_page_size,
            ),
            default_max_page_size: 0x1000,
            lld: state.common.lld,
            cli_script_order: &mut state.elf_dynamic.cli_script_order,
            sections: &mut state.script.script_sections,
            insert_text: &mut state.script.insert_text,
            entry: &mut state.script.script_entry,
            lib_dirs: &mut state.input.lib_dirs,
            search_dirs: &mut state.script.search_dirs,
            aux_hash: &mut state.common.aux_hash,
            aux_files: &mut state.common.aux_files,
            targets: &mut state.script.script_targets,
            format_events: &mut state.script.format_events,
            output_arch: &mut state.script.script_output_arch,
            output: &mut state.script.output_from_script,
            startup: &mut state.script.startup_file,
            externs: &mut state.elf_dynamic.undefined,
            force_common: &mut state.elf_link.force_common,
            force_group_allocation: &mut state.script.force_group_allocation,
            linker_version: state.script.linker_version,
            inhibit_common: &mut state.elf_link.inhibit_common,
            version_text: &mut state.elf_dynamic.version_text,
            no_cross_refs: &mut state.elf_link.no_cross_refs,
            inputs: &mut state.input.inputs,
            root: state.common.chroot.as_deref(),
            warnings: &mut state.script.warnings,
        },
        ScriptInputMode {
            as_needed: state.input.as_needed,
            copy_needed: state.input.copy_needed,
            whole_archive: state.input.whole_archive,
            link_static: state.input.link_static,
            group,
            lazy: state.input.lazy_objects,
        },
    )?;
    if !state.common.lld
        && let Some(script) = &state.script.script_sections
    {
        state.elf_dynamic.extraction_definitions.extend(
            script
                .symbols()
                .into_iter()
                .map(|(name, provide, _)| (name.to_vec(), position, provide, group)),
        );
    }
    if !default && state.script.script_position.is_none() && state.script.script_sections.is_some()
    {
        state.script.script_position = Some(state.input.inputs.len());
        state.script.script_group = group;
    }
    bald_args_defsym_order::implicit::record_script_counts(state.elf_dynamic, default);
    Ok(())
}
fn segment_address(layout: &mut ElfLayoutState, option: &str, addr: u64) {
    if option == "-Trodata-segment" {
        layout.control.rodata_segment = Some(addr);
    } else {
        layout.control.ldata_segment = Some(addr);
    }
}
