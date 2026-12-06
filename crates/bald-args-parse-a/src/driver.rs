use super::{CommonState, Input, InputKind, InputState, MachoArgs, PathBuf, Result, bail, check_input_format};
use bald_args_state::{ParseAction, PrintRequest};
pub(super) struct State<'state, 'arg> {
    pub input: &'state mut InputState<'arg>,
    pub formats: &'state mut Vec<(usize, bool)>,
    pub common: &'state mut CommonState,
    pub macho: &'state mut MachoArgs,
    pub elf_link: &'state mut bald_args_state::ElfLinkState,
    pub elf_dynamic: &'state mut bald_args_state::ElfDynamicState,
}
pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut bald_args_spelling::JoinedValues<'_, 'arg, I>,
    mut state: State<'_, 'arg>,
) -> Result<ParseAction> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    let macho = state.common.cross_driver_options || state.macho.ld64_syntax;
    match arg {
        // LLD parses this tuning option on all targets. Bald has no MIPS
        // backend, but the operand still takes precedence over joined -m.
        s if state.common.llvm_grammar
            && (matches!(s, "-mips-got-size" | "--mips-got-size")
                || s.starts_with("-mips-got-size=")
                || s.starts_with("--mips-got-size=")) =>
        {
            let value = match s.split_once('=') {
                Some((_, value)) => value,
                None => next(s)?,
            };
            if bald_args_spelling::numbers::llvm_signed(value, 10).is_none() {
                bail!("{s}: number expected, but got '{value}'");
            }
        }
        "-o" | "--output" => {
            let output = next("-o")?;
            let path = if output.is_empty() && state.common.mode.lld() { "a.out" } else { output };
            state.common.output = state.input.native_argv.output(path).map_err(anyhow::Error::msg)?;
            state.common.output_explicit = !state.common.mode.lld() || !output.is_empty();
        }
        "-e" | "--entry" => {
            state.common.entry = next("-e")?.to_string();
            if state.common.entry.is_empty() && state.macho.ld64_syntax {
                bail!("undefined entry symbol: empty -e");
            }
            state.common.entry_explicit = !state.common.mode.lld() || !state.common.entry.is_empty();
            if state.common.mode.lld() && state.common.entry.is_empty() {
                state.common.entry = "_start".into();
            }
        }
        s if s.starts_with("--thumb-entry=") || s == "--thumb-entry" => {
            state.common.entry = match s.strip_prefix("--thumb-entry=") {
                Some(symbol) => symbol.to_string(),
                None => next(s)?.to_string(),
            };
            state.common.entry_explicit = true;
            state.common.thumb_entry = true;
        }
        // GNU interprets a directory as an rpath. LLD always treats -R as an rpath.
        "-R" | "--just-symbols" => {
            let rpath = state.common.mode.lld() && arg == "-R";
            just_symbols_or_rpath(next(arg)?.to_string(), rpath, &mut state);
        }
        value if value.starts_with("--just-symbols=") => {
            just_symbols_or_rpath(value["--just-symbols=".len()..].to_string(), false, &mut state);
        }
        "-L" | "--library-path" => state.input.lib_dirs.push(PathBuf::from(next("-L")?)),
        "-F" => {
            let value = next("-F")?;
            state.macho.framework_dirs.push(PathBuf::from(value));
            state.elf_dynamic.push_filter(value, state.common.mode.lld());
        }
        "-framework" | "-weak_framework" if macho => {
            let kind = InputKind::Framework(next(arg)?.to_string());
            state.input.inputs.push(Input { weak: arg == "-weak_framework", ..state.input.input(kind, false) });
        }
        "-b" | "--format" => set_input_format(&mut state, next(arg)?)?,
        s if s.starts_with("--format=") => set_input_format(&mut state, &s[9..])?,
        s if s.starts_with("-b") && s.len() > 2 => set_input_format(&mut state, &s[2..])?,
        "-l" if state.macho.ld64_syntax => state.input.push(InputKind::Lib(String::new())),
        "-l" | "--library" => state.input.push(InputKind::Lib(next("-l")?.to_string())),
        "--stats" => state.common.stats = true,
        // BALD_CACHE as an option, which wins over the variable.
        "--cache" => bald_env::set_cache_option(&mut state.common.cache, next(arg)?).map_err(anyhow::Error::msg)?,
        s if s.starts_with("--cache=") => {
            bald_env::set_cache_option(&mut state.common.cache, &s["--cache=".len()..]).map_err(anyhow::Error::msg)?;
        }
        "-s" if state.macho.ld64_syntax => {
            state.macho.warnings.push("Option `-s' is obsolete. Please modernize your usage.".into())
        }
        "-s" | "--strip-all" => {
            state.common.strip_all = true;
            bald_args_values::retain_mode(state.common, state.elf_link, false);
        }
        // GNU ld and lld keep one strip mode: a later -S undoes -s. ld64
        // ignores its obsolete -s anyway.
        "-S" | "--strip-debug" => {
            state.common.strip_debug = true;
            bald_args_values::retain_mode(state.common, state.elf_link, false);
            state.common.strip_all &= state.macho.ld64_syntax;
        }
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
        "--no-threads" => {
            state.common.threads = Some(1);
            state.common.invalid_thread_jobs = None;
        }
        "--threads" if state.common.mode.lld() || state.common.llvm_grammar => set_threads(state.common, next(arg)?)?,
        "--threads" => {
            match argv.next() {
                Some(value) if bald_args_spelling::scan::thread_count_operand(value) => {
                    set_threads(state.common, value)?;
                }
                following => {
                    // A bare GNU-style --threads requests automatic sizing.
                    if let Some(following) = following {
                        argv.prepend(following);
                    }
                    state.common.threads = None;
                    state.common.invalid_thread_jobs = None;
                }
            }
        }
        s if s.starts_with("--threads=") => set_threads(state.common, &s["--threads=".len()..])?,
        "--version" if state.common.mode.lld() => {
            state.common.deferred_print.get_or_insert(PrintRequest::Version);
        }
        "--version" => return Ok(ParseAction::Print(PrintRequest::Version)),
        // GNU ld's -v and -V print the version and go on to link; only a
        // command line without inputs stops there.
        "-v" | "-V" => state.common.print_version = true,
        "--help" if state.common.mode.lld() => {
            state.common.deferred_print.get_or_insert(PrintRequest::Help);
        }
        "--help" => {
            return Ok(ParseAction::Print(PrintRequest::Help));
        }
        // Not positional: ld64 loads every archive in full, wherever the
        // flag appears.
        "-all_load" if macho => state.macho.all_load = true,
        // A library whose absence at runtime is tolerated.
        "-weak_library" if macho => {
            let kind = InputKind::File(next("-weak_library")?.into());
            state.input.inputs.push(Input { weak: true, ..state.input.input(kind, false) });
        }
        s if macho && s.starts_with("-weak-l") => {
            let kind = InputKind::Lib(s["-weak-l".len()..].to_string());
            state.input.inputs.push(Input { weak: true, ..state.input.input(kind, false) });
        }
        // Deprecated in ld64, which links these as -l, a path and
        // -framework would, warning.
        "-lazy_library" if macho => {
            state.macho.warnings.push(format!("{arg} is deprecated, changing to regular link"));
            state.input.push(InputKind::File(next(arg)?.into()));
        }
        "-lazy_framework" if macho => {
            state.macho.warnings.push(format!("{arg} is deprecated, changing to regular link"));
            state.input.push(InputKind::Framework(next(arg)?.to_string()));
        }
        s if macho && s.starts_with("-lazy-l") && s.len() > 7 => {
            state.macho.warnings.push("-lazy-l is deprecated, changing to regular link".into());
            state.input.push(InputKind::Lib(s[7..].to_string()));
        }
        // Libraries the output keeps whatever -dead_strip_dylibs finds, or
        // re-exports: each an input like -l, -framework or a path, whose
        // index says which.
        // -hidden-l is -l for an archive whose globals become private
        // externs. An -upward_* dylib gets LC_LOAD_UPWARD_DYLIB.
        s if macho
            && (s.starts_with("-needed")
                || s.starts_with("-reexport")
                || s.starts_with("-hidden-l")
                || s.starts_with("-upward")) =>
        {
            let (list, rest) = if let Some(rest) = s.strip_prefix("-needed") {
                (Some(&mut state.macho.needed_inputs), rest)
            } else if let Some(rest) = s.strip_prefix("-reexport") {
                (Some(&mut state.macho.reexport_inputs), rest)
            } else if let Some(rest) = s.strip_prefix("-upward") {
                (Some(&mut state.macho.upward_inputs), rest)
            } else {
                (Some(&mut state.macho.hidden_inputs), &s["-hidden".len()..])
            };
            let kind = match rest {
                "_library" => InputKind::File(next(s)?.into()),
                "_framework" => InputKind::Framework(next(s)?.to_string()),
                lib if lib.starts_with("-l") => InputKind::Lib(lib[2..].to_string()),
                _ => return Ok(ParseAction::Unrecognized),
            };
            if let Some(list) = list {
                list.push(state.input.inputs.len());
            }
            state.input.push(kind);
        }
        // An archive, like -hidden-l, named by its path.
        "-load_hidden" if macho => {
            let kind = InputKind::File(next(arg)?.into());
            state.macho.hidden_inputs.push(state.input.inputs.len());
            state.input.push(kind);
        }
        // ld64's -ObjC: pull every archive member that defines an
        // Objective-C class or category, even if nothing references it.
        // A category adds methods to a class that already exists, so
        // nothing ever refers to the member by symbol and normal archive
        // extraction leaves it out — the program then fails at runtime
        // with an unrecognised selector.
        "-ObjC" if macho => state.macho.objc_load = true,
        "-filelist" if macho => {
            let spec = next("-filelist")?;
            bald_args_macho::for_filelist(spec, |path| {
                // List-selected inputs fold into the relink argument identity.
                let (bytes, kind) = match path {
                    bald_args_macho::FilelistPath::Text(path) => {
                        (bald_args_values::fnv1a(path.as_bytes()), InputKind::File(path.into()))
                    }
                    bald_args_macho::FilelistPath::Native(path) => {
                        (bald_args_values::fnv1a(path.as_os_str().as_encoded_bytes()), InputKind::NativeFile(path))
                    }
                };
                let hash = &mut state.common.aux_hash;
                *hash = hash.rotate_left(17) ^ bytes;
                state.input.push(kind);
            })
            .map_err(|error| anyhow::anyhow!("-filelist {spec}: {error}"))?;
            state.macho.filelist_given = true;
        }
        "-force_load" if macho => {
            let kind = InputKind::File(next("-force_load")?.into());
            state.input.inputs.push(Input { whole_archive: true, ..state.input.input(kind, false) });
        }
        _ => return Ok(ParseAction::Unrecognized),
    }
    Ok(ParseAction::Handled)
}
fn thread_count(value: &str, decimal: bool) -> Result<usize> {
    bald_args_spelling::numbers::llvm_unsigned(value, if decimal { 10 } else { 0 })
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| (1..=bald_pool_policy::MAX_THREADS).contains(n))
        .ok_or_else(|| {
            anyhow::anyhow!("--threads: expected a count in 1..={}, got {value}", bald_pool_policy::MAX_THREADS)
        })
}
fn set_input_format(state: &mut State<'_, '_>, name: &str) -> Result<()> {
    state.input.binary_format = input_format_checked(name, state.common.mode.lld())?;
    state.formats.push((state.input.inputs.len(), state.input.binary_format));
    Ok(())
}
fn input_format_checked(name: &str, lld: bool) -> Result<bool> {
    if lld && !matches!(name, "elf" | "default" | "binary") {
        bail!("unknown input format: {name}");
    }
    check_input_format(if lld && name == "elf" { "default" } else { name })
}
fn set_threads(common: &mut CommonState, value: &str) -> Result<()> {
    common.threads = Some(thread_count(value, common.llvm_grammar && !common.mode.lld())?);
    common.invalid_thread_jobs = (common.mode.lld()
        && bald_args_spelling::numbers::llvm_unsigned(value, 10).and_then(|n| u32::try_from(n).ok()).is_none())
    .then(|| value.to_owned());
    Ok(())
}

#[cold]
fn just_symbols_or_rpath(value: String, rpath: bool, state: &mut State<'_, '_>) {
    let root = state.common.chroot.as_deref();
    if rpath
        || !state.common.mode.lld() && !bald_args_script::r_is_just_symbols(root, &value, &mut state.common.aux_hash)
    {
        state.common.rpath.push(value);
    } else if !state.common.mode.lld() && bald_args_script::r_is_archive(root, &value, &mut state.common.aux_hash) {
        let mut input = state.input.input(InputKind::File(value.into()), true);
        input.binary = false;
        state.input.inputs.push(input);
    } else {
        state.elf_link.just_symbols.push(value);
        state.elf_link.just_symbol_positions.push(state.input.inputs.len());
    }
}
