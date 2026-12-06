use crate::lld::{self, Pending};
use crate::pe;
use anyhow::Result;
use bald_args_common::{Input, InputKind};
use bald_args_diagnostics::Diagnostics;
use bald_args_state::ParseState;
use bald_error::implementation::{literal, message as msg};
use std::path::PathBuf;
/// What the slash options have seen so far.
#[derive(Default)]
pub struct Flags {
    program_is_lld_link: bool,
    program_is_ms_link: bool,
    native_subsystem: bool,
    explicit_os_version: bool,
    explicit_ref: bool,
    explicit_icf: bool,
    /// A GNU option: the command line comes from a GNU-style (MinGW) driver.
    gnu: bool,
    pending: Pending,
}
impl Flags {
    /// Decide executable-name defaults from the original, already-loaded argv[0].
    pub fn for_program(program: Option<&std::ffi::OsStr>) -> Self {
        let program_is_lld_link =
            bald_args_spelling::program::flavor(program) == Some(bald_args_spelling::program::Flavor::Coff);
        let program_is_ms_link =
            bald_args_spelling::program::name(program).is_some_and(|name| name.eq_ignore_ascii_case("link"));
        Self { program_is_lld_link, program_is_ms_link, ..Self::default() }
    }
    /// Note the GNU spellings that also decide lld-link's late defaults.
    pub fn gnu_option(&mut self, arg: &str) {
        // Bald's own process and LTO controls say nothing about the driver.
        // Once a GNU option has been seen, later options cannot undo that choice.
        self.gnu = self.gnu
            || !matches!(
                arg.split('=').next().unwrap_or(arg).trim_start_matches('-'),
                "fork"
                    | "no-fork"
                    | "stats"
                    | "perf"
                    | "threads"
                    | "no-threads"
                    | "cache"
                    | "quick-exit"
                    | "no-quick-exit"
                    | "detach"
                    | "no-detach"
                    | "incremental"
                    | "no-incremental"
                    | "repro"
                    | "reproduce"
                    | "chroot"
                    | "dependency-file"
                    | "time-trace"
                    | "time-trace-file"
                    | "time-trace-granularity"
                    | "lto-library"
                    | "lto-adapter"
                    | "mmap-output-file"
                    | "no-mmap-output-file"
            );
        if let Some(version) = arg.strip_prefix("--major-").or_else(|| arg.strip_prefix("--minor-")) {
            self.explicit_os_version |= matches!(version.split('=').next(), Some("os-version" | "subsystem-version"));
        }
        self.explicit_ref |= matches!(arg, "--gc-sections" | "--no-gc-sections");
        self.explicit_icf |= arg.starts_with("--icf");
    }
}
/// Take an lld-link option. A recognised `/option` marks the command line
/// as an lld-link invocation.
pub fn handle(arg: &str, state: &mut ParseState<'_>, diagnostics: &Diagnostics, flags: &mut Flags) -> Result<bool> {
    // Every form below starts with one of these; an input path does not,
    // and links name thousands.
    if !arg.starts_with(['/', '-']) {
        return Ok(false);
    }
    // After `-lldmingw`, as lld's MinGW driver writes the rest of its
    // lld-link command line, a dash also starts an lld-link option.
    let lld_link = flags.program_is_lld_link || state.pe.lld_link && state.pe.lld_mingw;
    if lld_link && arg.eq_ignore_ascii_case("-add-stdcall-alias") {
        diagnostics.warn(format_args!("ignoring unknown argument '{arg}'"));
        return Ok(true);
    }
    let taken = if pe::handle(arg, state, diagnostics, lld_link)? {
        let key = arg[1..].split(':').next().unwrap_or("");
        flags.native_subsystem |= key.eq_ignore_ascii_case("subsystem");
        flags.explicit_os_version |= key.eq_ignore_ascii_case("osversion");
        true
    } else {
        lld::handle(arg, state, diagnostics, &mut flags.pending, lld_link)?
            || other(arg, state, flags)?
            || bald_args_pe_mingw::handle(arg, state, flags.program_is_lld_link)?
    };
    if taken && arg.starts_with('/') {
        state.pe.lld_link = true;
    }
    Ok(taken)
}
fn other(arg: &str, state: &mut ParseState<'_>, flags: &mut Flags) -> Result<bool> {
    if let Some(options) = strip_prefix_ignore_case(arg, "/opt:").or_else(|| strip_prefix_ignore_case(arg, "-opt:")) {
        let named = bald_args_pe_compat::opt(options, state)?;
        flags.explicit_ref |= named.reference;
        flags.explicit_icf |= named.icf;
        return Ok(true);
    }
    // Keep slash-form recognition narrow so ordinary absolute Unix paths
    // such as `/tmp/input.obj` remain input filenames.
    if let Some(value) = strip_prefix_ignore_case(arg, "/export:").or_else(|| strip_prefix_ignore_case(arg, "-export:"))
    {
        if value.is_empty() || value.starts_with('\0') {
            return Err(literal("/EXPORT: requires an export specification"));
        }
        state.pe.exports.push(value.to_string());
        return Ok(true);
    }
    if let Some(value) = strip_prefix_ignore_case(arg, "/def:").or_else(|| strip_prefix_ignore_case(arg, "-def:")) {
        if value.is_empty() {
            return Err(literal("/DEF: requires a module-definition path"));
        }
        // A later /DEF replaces the earlier file rather than merging fields.
        if !state.pe.definitions.is_empty() {
            state.input.inputs.retain(|input| !matches!(&input.kind,
                InputKind::File(path) if !input.direct && state.pe.definitions.iter().any(|old| old == std::path::Path::new(path.as_ref()))));
            state.pe.definitions.clear();
        }
        state.pe.definitions.push(PathBuf::from(value));
        state.input.inputs.push(Input {
            kind: InputKind::File(value.to_owned().into()),
            direct: false,
            script_applied: false,
            as_needed: state.input.as_needed,
            copy_needed: false,
            weak: false,
            whole_archive: state.input.whole_archive,
            link_static: state.input.link_static,
            binary: state.input.binary_format,
            lazy: state.input.lazy_objects,
            group: 0,
        });
        return Ok(true);
    }
    Ok(false)
}
/// A slash before the first colon rules out a PE option name.
/// Slashes in option values, such as `/out:/tmp/app.exe`, do not.
pub fn is_nested_absolute_path(arg: &str) -> bool {
    arg.strip_prefix('/').is_some_and(|rest| rest.bytes().take_while(|byte| *byte != b':').any(|byte| byte == b'/'))
}
/// Refuse a `/name` or `/name:value` that is no lld-link option and names
/// no file: lld-link would report it as a missing input, which hides the
/// typo. Absolute paths that exist stay inputs.
pub fn check_input(arg: &str) -> Result<()> {
    let Some(rest) = arg.strip_prefix('/') else {
        return Ok(());
    };
    let name = rest.split_once(':').map_or(rest, |(name, _)| name);
    let option_like =
        !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if option_like && !std::path::Path::new(arg).exists() {
        return Err(msg(format!("unknown option /{name}")));
    }
    Ok(())
}
/// The settings that depend on the whole command line.
///
/// An lld-link invocation is one whose program is named `lld-link` (or
/// `link`), or whose options are all lld-link's: at least one `/option` and
/// no GNU option. MSVC-style drivers never pass GNU options and GNU-style
/// (MinGW) drivers never pass `/options`; a command line mixing the two keeps
/// the GNU defaults.
pub fn finish(state: &mut ParseState<'_>, flags: Flags) -> Result<()> {
    state.pe.lld_link = flags.program_is_lld_link || (state.pe.lld_link && !flags.gnu);
    state.pe.native_msvc =
        state.pe.lld_link && (!flags.program_is_lld_link || flags.program_is_ms_link) && !state.pe.lld_mingw;
    state.pe.no_entry &= !(state.pe.native_msvc && state.pe.entry_after_no_entry);
    if state.pe.lld_link {
        bald_args_pe_defaults::apply(state);
        if !state.pe.manifest_explicit && !state.pe.manifest_dependencies.is_empty() {
            state.pe.manifest_side_by_side = true;
        }
    }
    if (flags.native_subsystem || (state.common.mode.lld() && state.pe.subsystem.is_some()))
        && !flags.explicit_os_version
    {
        state.pe.os_version = state.pe.subsystem_version;
    }
    anyhow::ensure!(
        !(state.pe.fixed && state.pe.dynamic_base == Some(true)),
        "/FIXED must not be specified with /DYNAMICBASE"
    );
    if state.pe.lld_link && !state.elf_link.incremental_explicit {
        // link.exe: /INCREMENTAL with /DEBUG, unless /OPT:REF or /OPT:ICF
        // was asked for.
        let asked_ref = flags.explicit_ref && state.elf_layout.gc_sections;
        let asked_icf = flags.explicit_icf && state.common.icf != bald_args_common::IcfArg::None;
        state.elf_link.incremental = state.pe.debug_keep_sections && !asked_ref && !asked_icf;
    }
    let incremental_ref = bald_args_pe_compat::incremental_ref_warning(state, flags.explicit_ref);
    state.pe.note_incremental_ref(incremental_ref);
    if incremental_ref {
        state.elf_link.incremental = false;
    }
    bald_args_pe_defaults::optimization(state, flags.explicit_ref, flags.explicit_icf);
    if !state.pe.order.is_empty() {
        anyhow::ensure!(
            state.optimization.call_graph_order.is_empty(),
            "/order and /call-graph-order-file may not be used together"
        );
        state.optimization.call_graph_profile_sort = bald_call_graph_types::CallGraphProfileSort::None;
    }
    if state.pe.no_implib {
        state.pe.out_implib = None;
    }
    // lld-link writes a PDB for /DEBUG[:FULL|GHASH|NOGHASH] only, and
    // ignores /PDB otherwise; an empty /PDB: is the default name.
    let unnamed = (state.pe.pdb.as_ref()).is_some_and(|pdb| pdb.as_os_str().is_empty());
    if state.pe.lld_link && !state.pe.debug {
        state.pe.pdb = None;
    } else if unnamed && !state.pe.lld_link && !state.common.mode.lld() {
        // GNU ld's `--pdb=`: the output's base name, in the working
        // directory.
        let mut name = state.common.output.file_stem().unwrap_or_default().to_owned();
        name.push(".pdb");
        state.pe.pdb = Some(name.into());
    } else if state.pe.debug && state.pe.pdb.is_none() || unnamed {
        state.pe.pdb = Some(state.common.output.with_extension("pdb"));
    }
    // lld-link: a map without a file name goes beside the output, as `.map`.
    for map in [&mut state.pe.lld_map, &mut state.pe.map].into_iter().flatten() {
        if map.as_os_str().is_empty() {
            *map = state.common.output.with_extension("map");
        }
    }
    let pending = flags.pending;
    if pending.link_repro
        && let Some(dir) = state.common.reproduce.as_ref().and_then(|tar| tar.parent())
        && !dir.is_dir()
    {
        return Err(msg(format!("/linkrepro: {} is not a directory", dir.display())));
    }
    crate::sysroot::add_search_paths(&pending, state);
    Ok(())
}
/// `arg` without `prefix`, compared ASCII-case-insensitively.
fn strip_prefix_ignore_case<'a>(arg: &'a str, prefix: &str) -> Option<&'a str> {
    arg.get(..prefix.len()).filter(|head| head.eq_ignore_ascii_case(prefix)).map(|_| &arg[prefix.len()..])
}
