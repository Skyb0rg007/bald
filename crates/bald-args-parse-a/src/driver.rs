use super::{
    CommonState, ElfLayoutState, Input, InputKind, InputState, MachoArgs, PathBuf, Result, bail,
    check_input_format,
};
use bald_args_state::{ParseAction, PrintRequest};

pub(super) struct State<'state, 'arg> {
    pub input: &'state mut InputState<'arg>,
    pub common: &'state mut CommonState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub macho: &'state mut MachoArgs,
}

pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    state: State<'_, 'arg>,
) -> Result<ParseAction> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        "-o" | "--output" => state.common.output = PathBuf::from(next("-o")?),
        "-e" | "--entry" => {
            state.common.entry = next("-e")?.to_string();
            state.common.entry_explicit = true;
        }
        "-L" | "--library-path" => state.input.lib_dirs.push(PathBuf::from(next("-L")?)),
        "-F" => state.macho.framework_dirs.push(PathBuf::from(next("-F")?)),
        // -weak_framework differs only in how dyld treats a missing
        // symbol at runtime; the search is the same, and bald does not
        // yet distinguish weak imports here.
        "-framework" | "-weak_framework" => state.input.inputs.push(Input {
            kind: InputKind::Framework(next(arg)?.to_string()),
            direct: false,
            as_needed: state.input.as_needed,
            weak: arg == "-weak_framework",
            whole_archive: state.input.whole_archive,
            link_static: state.input.link_static,
            binary: state.input.binary_format,
            lazy: state.input.lazy_objects,
        }),
        // -b/--format: how the inputs that follow are read. `binary`
        // embeds the file; every other name is the ELF this linker
        // reads anyway, and a name for another target is refused rather
        // than silently ignored.
        "-b" | "--format" => state.input.binary_format = check_input_format(next(arg)?)?,
        // This exact ld64 option must precede the joined `-bFORMAT`
        // spelling below, or `-bundle` is misread as `-b undle`.
        "-bundle" => {
            state.common.shared = true;
            state.macho.bundle = true;
        }
        s if s.starts_with("--format=") => {
            state.input.binary_format = check_input_format(&s["--format=".len()..])?
        }
        s if s.starts_with("-b") && s.len() > 2 => {
            state.input.binary_format = check_input_format(&s[2..])?
        }
        "-l" | "--library" => state.input.inputs.push(Input {
            kind: InputKind::Lib(next("-l")?.to_string()),
            direct: false,
            as_needed: state.input.as_needed,
            weak: false,
            whole_archive: state.input.whole_archive,
            link_static: state.input.link_static,
            binary: state.input.binary_format,
            lazy: state.input.lazy_objects,
        }),
        "--stats" => state.common.stats = true,
        "-s" | "--strip-all" => state.common.strip_all = true,
        "-S" | "--strip-debug" => state.common.strip_debug = true,
        "--no-fork" | "-no-fork" => state.common.fork = false,
        "--fork" | "-fork" => state.common.fork = true,
        // mold's --perf prints its per-pass timers; bald's per-phase timers
        // are --stats.
        "--perf" | "-perf" => state.common.stats = true,
        // mold's --quick-exit skips teardown; bald's fast exit discards the
        // link arenas and leaves without exit handlers. --no-quick-exit
        // returns through `exit`, so atexit handlers (profilers, coverage,
        // leak checkers) run.
        "--quick-exit" | "-quick-exit" => state.common.quick_exit = true,
        "--no-quick-exit" | "-no-quick-exit" => state.common.quick_exit = false,
        // Thread control, spelled as mold and lld spell it. Build systems
        // do pass these through; an unknown-flag bail on `--threads=N`
        // fails the link outright.
        "--no-threads" => state.common.threads = Some(1),
        "--threads" => state.common.threads = None,
        s if s.starts_with("--threads=") => {
            let v = &s["--threads=".len()..];
            match v.parse::<usize>() {
                Ok(n) if n > 0 => state.common.threads = Some(n),
                _ => bail!("--threads: expected a positive count, got {v}"),
            }
        }
        "-v" | "--version" | "-V" => {
            return Ok(ParseAction::Print(PrintRequest::Version));
        }
        "--help" => {
            return Ok(ParseAction::Print(PrintRequest::Help));
        }
        "-static" | "--static" => state.elf_layout.static_mode = true,
        // Positional library-search toggles (GNU ld / Solaris ld spellings).
        // Unlike -static these don't force the whole link static — they only
        // steer subsequent -l between lib<name>.a and lib<name>.so.
        "-Bstatic" | "-dn" | "-non_shared" => state.input.link_static = true,
        "-Bdynamic" | "-dy" | "-call_shared" => state.input.link_static = false,
        // --start-group/--end-group are no-ops: archive extraction is a
        // reachability fixpoint, so circular archive dependencies resolve
        // without grouping. The other flags are accepted so compiler
        // drivers can invoke us.
        "-pie" | "--pic-executable" => state.elf_layout.pie = true,
        "-no-pie" | "--no-pie" | "-nopie" | "--nopie" => state.elf_layout.pie = false,
        "-shared" | "--shared" | "-Bshareable" | "--dll" => state.common.shared = true,
        // Mach-O spellings: -dylib builds a shared library; -install_name
        // is its recorded id (the DT_SONAME analogue).
        // Mach-O whole-archive spellings. GNU ld's --whole-archive is a
        // positional toggle; ld64's -all_load is global and -force_load
        // names ONE archive, so the flag has to attach to that input
        // rather than to a region of the command line.
        // Not positional: ld64 loads every archive in full, wherever the
        // flag appears; after the archives it was ignored.
        "-all_load" => state.macho.all_load = true,
        // A library whose absence at runtime is tolerated.
        "-weak_library" => state.input.inputs.push(Input {
            kind: InputKind::File(next("-weak_library")?.into()),
            direct: false,
            as_needed: state.input.as_needed,
            weak: true,
            whole_archive: state.input.whole_archive,
            link_static: state.input.link_static,
            binary: state.input.binary_format,
            lazy: state.input.lazy_objects,
        }),
        s2 if s2.starts_with("-weak-l") => state.input.inputs.push(Input {
            kind: InputKind::Lib(s2["-weak-l".len()..].to_string()),
            direct: false,
            as_needed: state.input.as_needed,
            weak: true,
            whole_archive: state.input.whole_archive,
            link_static: state.input.link_static,
            binary: state.input.binary_format,
            lazy: state.input.lazy_objects,
        }),
        // Libraries the output keeps whatever -dead_strip_dylibs finds, or
        // re-exports: each an input like -l, -framework or a path, whose
        // index says which.
        // -hidden-l is -l for an archive whose globals become private
        // externs.
        s if s.starts_with("-needed")
            || s.starts_with("-reexport")
            || s.starts_with("-hidden-l") =>
        {
            let (list, rest) = if let Some(rest) = s.strip_prefix("-needed") {
                (&mut state.macho.needed_inputs, rest)
            } else if let Some(rest) = s.strip_prefix("-reexport") {
                (&mut state.macho.reexport_inputs, rest)
            } else {
                (&mut state.macho.hidden_inputs, &s["-hidden".len()..])
            };
            let kind = match rest {
                "_library" => InputKind::File(next(s)?.into()),
                "_framework" => InputKind::Framework(next(s)?.to_string()),
                lib if lib.starts_with("-l") && lib.len() > 2 => {
                    InputKind::Lib(lib[2..].to_string())
                }
                _ => return Ok(ParseAction::Unrecognized),
            };
            list.push(state.input.inputs.len());
            state.input.inputs.push(Input {
                kind,
                direct: false,
                as_needed: state.input.as_needed,
                weak: false,
                whole_archive: state.input.whole_archive,
                link_static: state.input.link_static,
                binary: state.input.binary_format,
                lazy: state.input.lazy_objects,
            });
        }
        // ld64's -ObjC: pull every archive member that defines an
        // Objective-C class or category, even if nothing references it.
        // A category adds methods to a class that already exists, so
        // nothing ever refers to the member by symbol and normal archive
        // extraction leaves it out — the program then fails at runtime
        // with an unrecognised selector.
        "-ObjC" => state.macho.objc_load = true,
        "-filelist" => {
            let spec = next("-filelist")?;
            let paths = bald_args_macho::read_filelist(spec)
                .map_err(|error| anyhow::anyhow!("-filelist {spec}: {error}"))?;
            for path in paths {
                state.input.inputs.push(Input {
                    kind: InputKind::File(path.into()),
                    direct: false,
                    as_needed: state.input.as_needed,
                    weak: false,
                    whole_archive: state.input.whole_archive,
                    link_static: state.input.link_static,
                    binary: state.input.binary_format,
                    lazy: state.input.lazy_objects,
                });
            }
        }
        "-force_load" => {
            let p = next("-force_load")?;
            state.input.inputs.push(Input {
                kind: InputKind::File(p.into()),
                direct: false,
                as_needed: state.input.as_needed,
                weak: false,
                whole_archive: true,
                link_static: state.input.link_static,
                binary: state.input.binary_format,
                lazy: state.input.lazy_objects,
            });
        }
        _ => return Ok(ParseAction::Unrecognized),
    }
    Ok(ParseAction::Handled)
}
