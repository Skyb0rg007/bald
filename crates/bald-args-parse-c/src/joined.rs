use super::{
    CommonState, DebugCompress, DefsymRhs, ElfDynamicState, ElfLayoutState, ElfLinkState, Input,
    InputKind, InputState, LinkerScriptState, MachoArgs, PathBuf, PeArgs, Result, ScriptInputMode,
    ScriptState, apply_linker_script, bail, load_dynamic_list, load_version_script, parse_build_id,
    parse_defsym, parse_hash_style, parse_pe_subsystem, parse_u64,
};

pub(super) struct State<'state, 'arg> {
    pub input: &'state mut InputState<'arg>,
    pub common: &'state mut CommonState,
    pub elf_dynamic: &'state mut ElfDynamicState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub elf_link: &'state mut ElfLinkState,
    pub macho: &'state mut MachoArgs,
    pub pe: &'state mut PeArgs,
    pub script: &'state mut ScriptState,
}

pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    state: State<'_, 'arg>,
) -> Result<bool> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        s if s.starts_with("--build-id=") => {
            state.elf_layout.build_id = parse_build_id(&s["--build-id=".len()..])?
        }
        s if s.starts_with("-plugin-opt=") => {
            state
                .elf_link
                .plugin_opts
                .push(s["-plugin-opt=".len()..].to_string());
        }
        s if s.starts_with("--hash-style=") || s.starts_with("-hash-style=") => {
            state.elf_layout.hash_style = parse_hash_style(s.rsplit_once('=').unwrap().1)?;
        }
        s if s.starts_with("--sysroot=") => {
            state.elf_link.sysroot = Some(PathBuf::from(&s["--sysroot=".len()..]))
        }
        s if s.starts_with("-dynamic-linker=") => {
            state.elf_layout.dynamic_linker = s["-dynamic-linker=".len()..].to_string()
        }
        s if s.starts_with("-o") && s.len() > 2 => state.common.output = PathBuf::from(&s[2..]),
        s if s.starts_with("-e") && s.len() > 2 && !s.starts_with("--") => {
            state.common.entry = s[2..].to_string();
        }
        s if s.starts_with("--entry=") => state.common.entry = s["--entry=".len()..].to_string(),
        s if s.starts_with("--version-script=") => load_version_script(
            &mut state.common.aux_files,
            &s["--version-script=".len()..],
            &mut state.elf_dynamic.version_text,
            &mut state.common.aux_hash,
        )?,
        s if s.starts_with("--dynamic-list=") => {
            load_dynamic_list(
                &mut state.common.aux_files,
                &s["--dynamic-list=".len()..],
                &mut state.elf_dynamic.dynamic_list,
                &mut state.common.aux_hash,
            )?;
            state.elf_dynamic.dynamic_list_symbolic = true;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        s if s.starts_with("--export-dynamic-symbol-list=") => {
            load_dynamic_list(
                &mut state.common.aux_files,
                &s["--export-dynamic-symbol-list=".len()..],
                &mut state.elf_dynamic.dynamic_list,
                &mut state.common.aux_hash,
            )?;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        s if s.starts_with("--export-dynamic-symbol=") => {
            state
                .elf_dynamic
                .dynamic_list
                .get_or_insert_with(Default::default)
                .add_str(&s["--export-dynamic-symbol=".len()..]);
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        s if s.starts_with("--wrap=") => state
            .elf_dynamic
            .wrap
            .push(s["--wrap=".len()..].to_string()),
        s if s.starts_with("--undefined=") => state
            .elf_dynamic
            .undefined
            .push(s["--undefined=".len()..].to_string()),
        s if s.starts_with("--require-defined=") => {
            let name = s["--require-defined=".len()..].to_string();
            state.elf_dynamic.require_defined.push(name.clone());
            state.elf_dynamic.undefined.push(name);
        }
        s if s.starts_with("--exclude-libs=") => {
            state.elf_dynamic.exclude_libs.extend(
                s["--exclude-libs=".len()..]
                    .split([',', ':'])
                    .map(str::to_string),
            );
        }
        s if s.starts_with("-Map=") => {
            state.common.map_file = Some(PathBuf::from(&s["-Map=".len()..]))
        }
        s if s.starts_with("-init=") => state.common.init = Some(s["-init=".len()..].to_string()),
        s if s.starts_with("-fini=") => state.elf_link.fini = Some(s["-fini=".len()..].to_string()),
        s if s.starts_with("--defsym=") => match parse_defsym(&s["--defsym=".len()..])? {
            (n, DefsymRhs::Abs(v)) => state.elf_dynamic.defsyms.push((n, v)),
            (n, DefsymRhs::Alias(a)) => state.elf_dynamic.defsym_aliases.push((n, a)),
        },
        // Linker -O level and debug-section compression don't affect output
        // correctness for bald; accept and ignore.
        s if s.len() == 3 && s.starts_with("-O") && s.as_bytes()[2].is_ascii_digit() => {}
        // --compress-debug-sections[=zlib|zstd|none]. A bare flag means zlib.
        // Refuse unsupported algorithms instead of silently changing the
        // requested output format to uncompressed sections.
        "--compress-debug-sections" => state.elf_layout.compress_debug = DebugCompress::Zlib,
        s if s.starts_with("--compress-debug-sections=") => {
            state.elf_layout.compress_debug = match &s["--compress-debug-sections=".len()..] {
                "zlib" => DebugCompress::Zlib,
                "zstd" => DebugCompress::Zstd,
                "none" => DebugCompress::None,
                other => bail!("unsupported --compress-debug-sections mode: {other}"),
            };
        }
        s if s.starts_with("--sort-section") => {
            bail!("{s} is not implemented: section sorting changes input-section layout")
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
        // -Ttext-segment=<addr> / -Ttext-segment <addr>: set the load
        // address of the first (text) segment for a non-PIE image.
        "-Ttext-segment" => {
            state.common.image_base = Some(
                parse_u64(next("-Ttext-segment")?)
                    .map_err(|_| anyhow::anyhow!("invalid address for -Ttext-segment"))?,
            )
        }
        s if s.starts_with("-Ttext-segment=") => {
            state.common.image_base = Some(
                parse_u64(&s["-Ttext-segment=".len()..])
                    .map_err(|_| anyhow::anyhow!("invalid address for -Ttext-segment"))?,
            )
        }
        // GNU ld's addresses for the read-only data segment and the x86-64
        // large-data segment. Matched before `-T<script>`, which would
        // otherwise read them as a script named `rodata-segment=...`.
        "-Trodata-segment" | "-Tldata-segment" => {
            let addr =
                parse_u64(next(arg)?).map_err(|_| anyhow::anyhow!("invalid address for {arg}"))?;
            segment_address(state.elf_layout, arg, addr);
        }
        s if s.starts_with("-Trodata-segment=") || s.starts_with("-Tldata-segment=") => {
            let (name, value) = s.split_once('=').unwrap();
            let addr =
                parse_u64(value).map_err(|_| anyhow::anyhow!("invalid address for {name}"))?;
            segment_address(state.elf_layout, name, addr);
        }
        // -T <script> / --script <script>: a linker script. Everything
        // it says that bald can honor is applied; anything it cannot is
        // an error naming the construct, never a silent partial apply.
        // -dT/--default-script differs only in precedence against the
        // built-in script, and bald has no built-in script to lose to.
        "-T" | "--script" | "-dT" | "--default-script" => {
            let path = next(arg)?;
            apply_linker_script(
                path,
                LinkerScriptState {
                    sections: &mut state.script.script_sections,
                    entry: &mut state.script.script_entry,
                    lib_dirs: &mut state.input.lib_dirs,
                    aux_hash: &mut state.common.aux_hash,
                    aux_files: &mut state.common.aux_files,
                    targets: &mut state.script.script_targets,
                    output: &mut state.script.output_from_script,
                    startup: &mut state.script.startup_file,
                    externs: &mut state.elf_dynamic.undefined,
                    force_common: &mut state.elf_link.force_common,
                    inhibit_common: &mut state.elf_link.inhibit_common,
                    version_text: &mut state.elf_dynamic.version_text,
                    no_cross_refs: &mut state.elf_link.no_cross_refs,
                    inputs: &mut state.input.inputs,
                },
                ScriptInputMode {
                    as_needed: state.input.as_needed,
                    whole_archive: state.input.whole_archive,
                    link_static: state.input.link_static,
                },
            )?;
        }
        s if s.starts_with("--script=")
            || s.starts_with("--default-script=")
            || (s.starts_with("-T") && s.len() > 2) =>
        {
            let path = match s.split_once('=') {
                Some((_, p)) => p,
                None => &s["-T".len()..],
            };
            apply_linker_script(
                path,
                LinkerScriptState {
                    sections: &mut state.script.script_sections,
                    entry: &mut state.script.script_entry,
                    lib_dirs: &mut state.input.lib_dirs,
                    aux_hash: &mut state.common.aux_hash,
                    aux_files: &mut state.common.aux_files,
                    targets: &mut state.script.script_targets,
                    output: &mut state.script.output_from_script,
                    startup: &mut state.script.startup_file,
                    externs: &mut state.elf_dynamic.undefined,
                    force_common: &mut state.elf_link.force_common,
                    inhibit_common: &mut state.elf_link.inhibit_common,
                    version_text: &mut state.elf_dynamic.version_text,
                    no_cross_refs: &mut state.elf_link.no_cross_refs,
                    inputs: &mut state.input.inputs,
                },
                ScriptInputMode {
                    as_needed: state.input.as_needed,
                    whole_archive: state.input.whole_archive,
                    link_static: state.input.link_static,
                },
            )?;
        }
        // --subsystem <name>[:major[.minor]]> selects the Windows PE
        // subsystem and can set its optional-header version in one form.
        "--subsystem" => {
            let (name, version) = parse_pe_subsystem(next("--subsystem")?)?;
            state.pe.subsystem = Some(name);
            if let Some(version) = version {
                state.pe.subsystem_version = version;
            }
        }
        s if s.starts_with("--subsystem=") => {
            let (name, version) = parse_pe_subsystem(&s["--subsystem=".len()..])?;
            state.pe.subsystem = Some(name);
            if let Some(version) = version {
                state.pe.subsystem_version = version;
            }
        }
        s if s.starts_with("--soname=") => {
            state.common.soname = Some(s["--soname=".len()..].to_string())
        }
        s if s.starts_with("-h") && s.len() > 2 => state.common.soname = Some(s[2..].to_string()),
        s if s.starts_with("-F") => state.macho.framework_dirs.push(PathBuf::from(&s[2..])),
        s if s.starts_with("-L") => state.input.lib_dirs.push(PathBuf::from(&s[2..])),
        s if s.starts_with("-l") => state.input.inputs.push(Input {
            kind: InputKind::Lib(s[2..].to_string()),
            direct: false,
            as_needed: state.input.as_needed,
            weak: false,
            whole_archive: state.input.whole_archive,
            link_static: state.input.link_static,
            binary: state.input.binary_format,
            lazy: state.input.lazy_objects,
        }),
        // POSIX end of options: everything after it is a file, whatever
        // it looks like.
        "--" => {
            for rest in argv.by_ref() {
                state.input.inputs.push(Input {
                    kind: InputKind::File(rest.into()),
                    direct: true,
                    as_needed: state.input.as_needed,
                    weak: false,
                    whole_archive: state.input.whole_archive,
                    link_static: state.input.link_static,
                    binary: state.input.binary_format,
                    lazy: state.input.lazy_objects,
                });
            }
        }
        s if s.starts_with('-') => bail!("unknown flag: {s}"),
        _ => state.input.inputs.push(Input {
            kind: InputKind::File(arg.to_owned().into()),
            direct: true,
            as_needed: state.input.as_needed,
            weak: false,
            whole_archive: state.input.whole_archive,
            link_static: state.input.link_static,
            binary: state.input.binary_format,
            lazy: state.input.lazy_objects,
        }),
    }
    Ok(true)
}

fn segment_address(layout: &mut ElfLayoutState, option: &str, addr: u64) {
    if option == "-Trodata-segment" {
        layout.control.rodata_segment = Some(addr);
    } else {
        layout.control.ldata_segment = Some(addr);
    }
}
