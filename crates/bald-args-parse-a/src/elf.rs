use super::{
    Bsymbolic, BuildId, CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState,
    ElfLinkState, Result, UndefAction, load_dynamic_list, load_version_script,
    parse_orphan_handling, parse_section_address, parse_section_start, parse_u64, parse_unresolved,
};

pub(super) struct State<'state> {
    pub common: &'state mut CommonState,
    pub input_position: usize,
    /// The `-L` directories so far, which ld searches for named scripts.
    pub lib_dirs: &'state [std::path::PathBuf],
    pub diagnostics: &'state mut DiagnosticsState,
    pub elf_dynamic: &'state mut ElfDynamicState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub elf_link: &'state mut ElfLinkState,
    /// GNU ld runs a PE emulation (`-m i386pep`, a MinGW linker's name).
    pub pe_gnu: bool,
}

/// GNU ld's ELF emulations take `--image-base` as `-Ttext-segment`, a
/// hexadecimal address with an optional sign (`16777216` is 0x16777216).
/// ld.lld and GNU ld's PE emulations read a C integer, decimal unless
/// prefixed.
fn image_base(text: &str, state: &State<'_>) -> Result<u64> {
    if state.pe_gnu {
        bald_args_pe_values::mingw::address(text, state.common.lld)
    } else if state.common.lld {
        bald_args_spelling::numbers::llvm_unsigned(text, 0)
            .ok_or_else(|| anyhow::anyhow!("invalid address for --image-base"))
    } else {
        parse_section_address(text, false)
            .map_err(|_| anyhow::anyhow!("invalid address for --image-base"))
    }
}

pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    state: State<'_>,
) -> Result<bool> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        "-soname" | "-h" | "--soname" => state.common.soname = Some(next(arg)?.to_string()),
        "-E" | "--export-dynamic" | "-export-dynamic" => state.elf_link.export_dynamic = true,
        "--no-export-dynamic" => state.elf_link.export_dynamic = false,
        "-rpath" | "--rpath" => state.common.rpath.push(next(arg)?.to_string()),
        "--image-base" => state.common.image_base = Some(image_base(next(arg)?, &state)?),
        s if s.starts_with("--image-base=") => {
            state.common.image_base = Some(image_base(&s["--image-base=".len()..], &state)?)
        }
        // -R is two flags wearing one name: an existing file is
        // --just-symbols, anything else (a directory, or a path that is
        // not there yet) is an rpath. That is ld's own rule, decided by
        // one stat.
        // ld.lld's -R is always an rpath.
        "-R" => {
            let v = next(arg)?.to_string();
            let root = state.common.chroot.as_deref();
            if !state.common.lld
                && bald_args_script::r_is_just_symbols(root, &v, &mut state.common.aux_hash)
            {
                state.elf_link.just_symbols.push(v);
                state
                    .elf_link
                    .just_symbol_positions
                    .push(state.input_position);
            } else {
                state.common.rpath.push(v);
            }
        }
        "--just-symbols" => {
            state.elf_link.just_symbols.push(next(arg)?.to_string());
            state
                .elf_link
                .just_symbol_positions
                .push(state.input_position);
        }
        s if s.starts_with("--just-symbols=") => {
            state
                .elf_link
                .just_symbols
                .push(s["--just-symbols=".len()..].to_string());
            state
                .elf_link
                .just_symbol_positions
                .push(state.input_position);
        }
        "--version-script" => load_version_script(
            &mut state.common.aux_files,
            (state.common.chroot.as_deref(), state.lib_dirs),
            next(arg)?,
            &mut state.elf_dynamic.version_text,
            &mut state.common.aux_hash,
        )?,
        // Both families feed one list; only --dynamic-list* also makes a
        // shared library bind its unlisted exports directly.
        "--dynamic-list" => {
            load_dynamic_list(
                &mut state.common.aux_files,
                (state.common.chroot.as_deref(), state.lib_dirs),
                next(arg)?,
                &mut state.elf_dynamic.dynamic_list,
                &mut state.common.aux_hash,
                state.common.lld,
            )?;
            state.elf_dynamic.dynamic_list_symbolic = true;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        "--dynamic-list-data" => {
            state
                .elf_dynamic
                .dynamic_list
                .get_or_insert_with(Default::default)
                .add_all_data();
            state.elf_dynamic.dynamic_list_symbolic = true;
            state.elf_dynamic.dynamic_data = true;
        }
        "--dynamic-list-cpp-new" => {
            state
                .elf_dynamic
                .dynamic_list
                .get_or_insert_with(Default::default)
                .add_cpp_new();
            state.elf_dynamic.dynamic_list_symbolic = true;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        "--dynamic-list-cpp-typeinfo" => {
            state
                .elf_dynamic
                .dynamic_list
                .get_or_insert_with(Default::default)
                .add_cpp_typeinfo();
            state.elf_dynamic.dynamic_list_symbolic = true;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        "--export-dynamic-symbol" => {
            let pattern = next(arg)?;
            state
                .elf_dynamic
                .dynamic_list
                .get_or_insert_with(Default::default)
                .add_str_for(pattern, state.common.lld)?;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        "--export-dynamic-symbol-list" => {
            load_dynamic_list(
                &mut state.common.aux_files,
                (state.common.chroot.as_deref(), state.lib_dirs),
                next(arg)?,
                &mut state.elf_dynamic.dynamic_list,
                &mut state.common.aux_hash,
                state.common.lld,
            )?;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        s if s.starts_with("--unresolved-symbols=") => state
            .elf_link
            .set_unresolved(parse_unresolved(&s["--unresolved-symbols=".len()..])?),
        "--no-undefined-version" => state.elf_dynamic.no_undefined_version = true,
        "--undefined-version" => state.elf_dynamic.no_undefined_version = false,
        "--wrap" => state.elf_dynamic.wrap.push(next(arg)?.to_string()),
        "-rpath-link" | "--rpath-link" => state.elf_dynamic.rpath_link.push(next(arg)?.to_string()),
        "--enable-new-dtags" => state.elf_dynamic.legacy_rpath = false,
        "--disable-new-dtags" => state.elf_dynamic.legacy_rpath = true,
        "--no-dynamic-linker" => state.elf_layout.dynamic_linker.clear(),
        // The last of these wins, as in lld: -Bno-symbolic cancels an
        // earlier one.
        "-Bno-symbolic" => state.elf_dynamic.bsymbolic = Bsymbolic::Off,
        "-Bsymbolic" => state.elf_dynamic.bsymbolic = Bsymbolic::All,
        "-Bsymbolic-functions" => state.elf_dynamic.bsymbolic = Bsymbolic::Functions,
        "--Bsymbolic-non-weak" | "-Bsymbolic-non-weak" => {
            state.elf_dynamic.bsymbolic = Bsymbolic::NonWeak
        }
        "--Bsymbolic-non-weak-functions" | "-Bsymbolic-non-weak-functions" => {
            state.elf_dynamic.bsymbolic = Bsymbolic::NonWeakFunctions
        }
        "--no-undefined" | "-no-undefined" => state.elf_link.set_no_undefined(),
        s if s.starts_with("--section-start=") => state.elf_layout.set_section_start(
            parse_section_start(&s["--section-start=".len()..], state.common.lld)?,
            false,
            state.common.lld,
        ),
        // -Ttext/-Tdata/-Tbss name the same request for the three
        // sections a bare-metal link usually places by hand.
        s if s.starts_with("-Ttext=") || s.starts_with("-Tdata=") || s.starts_with("-Tbss=") => {
            let (which, addr) = s.split_once('=').unwrap();
            state.elf_layout.set_section_start(
                (
                    format!(".{}", &which[2..]),
                    parse_section_address(addr, state.common.lld)?,
                ),
                true,
                state.common.lld,
            );
        }
        s if s.starts_with("--spare-dynamic-tags=") => {
            let value = &s["--spare-dynamic-tags=".len()..];
            state.elf_link.spare_dynamic_tags =
                bald_args_spelling::numbers::strtoul(value).0.unwrap_or(0);
        }
        // Both GNU ld and the pinned LLD 23 reference default to SHA-1.
        "--build-id" => {
            state.elf_layout.build_id = Some(BuildId::Hash(20));
            state.elf_layout.build_id_ignored = false;
            state.elf_layout.build_id_error = None;
        }
        "--warn-unresolved-symbols" => state.elf_link.undef_action = UndefAction::Warn,
        "--error-unresolved-symbols" => state.elf_link.undef_action = UndefAction::Fail,
        // Keeping the output takes precedence over downgrading the
        // report: both keep linking, and this one says the error text
        // stands.
        "--noinhibit-exec" => state.elf_link.undef_action = UndefAction::ReportOnly,
        "--allow-shlib-undefined" => state.elf_link.set_allow_shlib_undefined(true),
        "--no-allow-shlib-undefined" => state.elf_link.set_allow_shlib_undefined(false),
        s if s.starts_with("--orphan-handling=") => {
            state.elf_link.orphan_handling =
                parse_orphan_handling(&s["--orphan-handling=".len()..])?
        }
        "--orphan-handling" => state.elf_link.orphan_handling = parse_orphan_handling(next(arg)?)?,
        s if s.starts_with("--dependency-file=") => {
            state.common.dependency_file =
                bald_driver_options::report_path(&s["--dependency-file=".len()..])
        }
        "--dependency-file" => {
            state.common.dependency_file = bald_driver_options::report_path(next(arg)?)
        }
        // Audit and filter libraries: names the loader acts on, carried
        // into .dynamic and nothing more.
        "--audit" => state.elf_dynamic.audit.push(next(arg)?.to_string()),
        s if s.starts_with("--audit=") => state
            .elf_dynamic
            .audit
            .push(s["--audit=".len()..].to_string()),
        // GNU ld's `-P` is `--depaudit`'s short form, not `--audit`'s.
        "--depaudit" | "-P" => state.elf_dynamic.depaudit.push(next(arg)?.to_string()),
        s if s.starts_with("--depaudit=") => state
            .elf_dynamic
            .depaudit
            .push(s["--depaudit=".len()..].to_string()),
        // As a short option it also takes its argument joined: `-Paudit.so`.
        s if s.len() > 2 && s.starts_with("-P") => {
            state.elf_dynamic.depaudit.push(s[2..].to_string())
        }
        // `--filter` only: `-F` is ld's short form for it, but it is also
        // ld64's framework search path, which the Mach-O side of this
        // linker takes and drivers pass far more often.
        "--filter" => state.elf_dynamic.push_filter(next(arg)?, state.common.lld),
        s if s.starts_with("--filter=") => state
            .elf_dynamic
            .push_filter(&s["--filter=".len()..], state.common.lld),
        "--auxiliary" | "-f" => state.elf_dynamic.auxiliary.push(next(arg)?.to_string()),
        s if s.starts_with("--auxiliary=") => state
            .elf_dynamic
            .auxiliary
            .push(s["--auxiliary=".len()..].to_string()),
        // Executable stacks and RWX segments: ld warns about both by
        // default, and so does bald. The error forms make them fatal.
        "--warn-execstack" | "--warn-execstack-objects" => {
            state.diagnostics.warn_execstack = true;
            state.diagnostics.warn_execstack_explicit = arg == "--warn-execstack";
        }
        "--no-warn-execstack" => state.diagnostics.warn_execstack = false,
        "--error-execstack" => {
            state.diagnostics.warn_execstack = true;
            state.diagnostics.error_execstack = true;
        }
        "--no-error-execstack" => state.diagnostics.error_execstack = false,
        "--warn-textrel" | "--warn-shared-textrel" => state.diagnostics.warn_textrel = Some(true),
        "--warn-common" => state.diagnostics.warn_common = true,
        "--no-warn-common" => state.diagnostics.warn_common = false,
        "--sort-common" | "--sort-common=descending" => {
            state.elf_link.sort_common = bald_args_elf::SortCommon::Descending;
        }
        "--sort-common=ascending" => {
            state.elf_link.sort_common = bald_args_elf::SortCommon::Ascending
        }
        // bald reports each undefined symbol once already, and ld itself
        // ignores constructor warnings for ELF.
        "--warn-once" | "--warn-constructors" | "--no-warn-constructors" => {}
        // A compiler-driver option mold also accepts when it leaks through.
        "-nodefaultlibs" => {}
        "--no-build-id" => state.elf_layout.build_id = None,
        "--no-warn-textrel" | "--no-warn-shared-textrel" => {
            state.diagnostics.warn_textrel = Some(false)
        }
        "--warn-rwx-segments" => {
            state.diagnostics.warn_rwx_segments = true;
            state.diagnostics.warn_rwx_explicit = true;
        }
        "--no-warn-rwx-segments" => state.diagnostics.warn_rwx_segments = false,
        "--error-rwx-segments" => {
            state.diagnostics.warn_rwx_segments = true;
            state.diagnostics.error_rwx_segments = true;
        }
        "--no-error-rwx-segments" => state.diagnostics.error_rwx_segments = false,
        // lld/mold spellings a build may reach for. Implemented:
        "--print-icf-sections" => state.elf_layout.print_icf_sections = true,
        "--no-print-icf-sections" => state.elf_layout.print_icf_sections = false,
        "--keep-unique" => state.elf_layout.keep_unique.push(next(arg)?.to_string()),
        s if s.starts_with("--keep-unique=") => state
            .elf_layout
            .keep_unique
            .push(s["--keep-unique=".len()..].to_string()),
        s if s.starts_with("--spare-program-headers=") => {
            state.elf_layout.spare_program_headers = Some(
                parse_u64(&s["--spare-program-headers=".len()..])
                    .map_err(|_| anyhow::anyhow!("{s}: bad count"))?,
            );
        }
        _ => return Ok(false),
    }
    Ok(true)
}
