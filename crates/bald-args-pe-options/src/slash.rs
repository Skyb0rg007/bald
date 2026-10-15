//! The lld-link front end's place in the unified parser: which arguments it
//! takes, how it tells an lld-link invocation from a GNU one, and the
//! settings only the whole command line decides.
use anyhow::{Result, bail};
use bald_args_common::{IcfArg, Input, InputKind};
use bald_args_diagnostics::Diagnostics;
use bald_args_state::ParseState;
use std::path::PathBuf;

use crate::lld::{self, Pending};
use crate::pe;

/// What the slash options have seen so far.
#[derive(Default)]
pub struct Flags {
    program_is_lld_link: bool,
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
        let program_is_lld_link = program
            .and_then(|program| std::path::Path::new(program).file_stem())
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| {
                stem.eq_ignore_ascii_case("lld-link") || stem.eq_ignore_ascii_case("link")
            });
        Self {
            program_is_lld_link,
            ..Self::default()
        }
    }

    /// Note the GNU spellings that also decide lld-link's late defaults.
    pub fn gnu_option(&mut self, arg: &str) {
        // Bald's own process and LTO controls say nothing about the driver.
        const NEUTRAL: [&str; 7] = [
            "--no-fork",
            "--fork",
            "--stats",
            "--perf",
            "--threads",
            "--lto-library",
            "--lto-cache-dir",
        ];
        self.gnu |= !NEUTRAL.iter().any(|neutral| {
            arg.strip_prefix(neutral)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
        });
        self.explicit_os_version |= matches!(
            arg.split('=').next(),
            Some("--major-os-version" | "--minor-os-version")
        );
        self.explicit_ref |= matches!(arg, "--gc-sections" | "--no-gc-sections");
        self.explicit_icf |= arg.starts_with("--icf");
    }
}

/// Take an lld-link option. A recognised `/option` marks the command line
/// as an lld-link invocation.
pub fn handle<'arg>(
    arg: &'arg str,
    state: &mut ParseState<'arg>,
    diagnostics: &Diagnostics,
    flags: &mut Flags,
) -> Result<bool> {
    // Every form below starts with one of these; an input path does not,
    // and links name thousands.
    if !arg.starts_with(['/', '-']) {
        return Ok(false);
    }
    let taken = if pe::handle(arg, state, diagnostics, flags.program_is_lld_link)? {
        let key = arg[1..].split(':').next().unwrap_or("");
        flags.native_subsystem |= key.eq_ignore_ascii_case("subsystem");
        flags.explicit_os_version |= key.eq_ignore_ascii_case("osversion");
        true
    } else {
        lld::handle(
            arg,
            state,
            diagnostics,
            &mut flags.pending,
            flags.program_is_lld_link,
        )? || other(arg, state, flags)?
            || bald_args_pe_mingw::handle(arg, state, flags.program_is_lld_link)?
    };
    if taken && arg.starts_with('/') {
        state.pe.lld_link = true;
    }
    Ok(taken)
}

fn other<'arg>(arg: &'arg str, state: &mut ParseState<'arg>, flags: &mut Flags) -> Result<bool> {
    if let Some(options) =
        strip_prefix_ignore_case(arg, "/opt:").or_else(|| strip_prefix_ignore_case(arg, "-opt:"))
    {
        for option in options.split(',') {
            let lower = option.to_ascii_lowercase();
            match lower.as_str() {
                "ref" | "noref" => {
                    state.elf_layout.gc_sections = lower == "ref";
                    flags.explicit_ref = true;
                }
                // lld-link reads ICF=N (link.exe's iteration count) as ICF.
                _ if lower == "icf" || lower.starts_with("icf=") => {
                    state.common.icf = IcfArg::All;
                    flags.explicit_icf = true;
                }
                "safeicf" | "noicf" => {
                    state.common.icf = if lower == "safeicf" {
                        IcfArg::Safe
                    } else {
                        IcfArg::default()
                    };
                    flags.explicit_icf = true;
                }
                // Bald merges no string tails, which only shrinks .rdata;
                // lld-link ignores LBR.
                "lldtailmerge" | "nolldtailmerge" | "lbr" | "nolbr" => {}
                _ => {
                    let Some(level) = lower.strip_prefix("lldlto=") else {
                        bail!(
                            "/OPT:{option} is not implemented for PE/COFF; supported values are REF, NOREF, ICF[=N], SAFEICF, NOICF, LLDLTO=N, [NO]LLDTAILMERGE and [NO]LBR"
                        );
                    };
                    anyhow::ensure!(
                        matches!(level, "0" | "1" | "2" | "3"),
                        "/opt:lldlto: LTO optimization level must be 0, 1, 2 or 3"
                    );
                    let options = &mut state.common.llvm_options;
                    options
                        .retain(|option| !matches!(option.as_str(), "-O0" | "-O1" | "-O2" | "-O3"));
                    options.push(format!("-O{level}"));
                    state.elf_link.plugin_opts.push(format!("O{level}"));
                }
            }
        }
        return Ok(true);
    }
    // Keep slash-form recognition narrow so ordinary absolute Unix paths
    // such as `/tmp/input.obj` remain input filenames.
    if let Some(value) = strip_prefix_ignore_case(arg, "/export:") {
        if value.is_empty() {
            bail!("/EXPORT: requires an export specification");
        }
        state.pe.exports.push(value.to_string());
        return Ok(true);
    }
    if let Some(value) = strip_prefix_ignore_case(arg, "/def:") {
        if value.is_empty() {
            bail!("/DEF: requires a module-definition path");
        }
        state.pe.definitions.push(PathBuf::from(value));
        state.input.inputs.push(Input {
            kind: InputKind::File(value.into()),
            direct: false,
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
    arg.strip_prefix('/').is_some_and(|rest| {
        rest.bytes()
            .take_while(|byte| *byte != b':')
            .any(|byte| byte == b'/')
    })
}

/// Refuse a `/name` or `/name:value` that is no lld-link option and names
/// no file: lld-link would report it as a missing input, which hides the
/// typo. Absolute paths that exist stay inputs.
pub fn check_input(arg: &str) -> Result<()> {
    let Some(rest) = arg.strip_prefix('/') else {
        return Ok(());
    };
    let name = rest.split_once(':').map_or(rest, |(name, _)| name);
    let option_like = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if option_like && !std::path::Path::new(arg).exists() {
        bail!("unknown option /{name}");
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
    if state.pe.lld_link {
        bald_args_pe_defaults::apply(state);
    }
    if flags.native_subsystem && !flags.explicit_os_version {
        state.pe.os_version = state.pe.subsystem_version;
    }
    anyhow::ensure!(
        !(state.pe.fixed && state.pe.dynamic_base == Some(true)),
        "/FIXED must not be specified with /DYNAMICBASE"
    );
    bald_args_pe_defaults::optimization(state, flags.explicit_ref, flags.explicit_icf);
    if !state.pe.order.is_empty() {
        anyhow::ensure!(
            state.optimization.call_graph_order.is_empty(),
            "/order and /call-graph-order-file may not be used together"
        );
        state.optimization.call_graph_profile_sort =
            bald_call_graph_types::CallGraphProfileSort::None;
    }
    if state.pe.no_implib {
        state.pe.out_implib = None;
    }
    // lld-link writes a PDB for /DEBUG[:FULL|GHASH|NOGHASH] only, and
    // ignores /PDB otherwise; an empty /PDB: is the default name.
    let unnamed = (state.pe.pdb.as_ref()).is_some_and(|pdb| pdb.as_os_str().is_empty());
    if state.pe.lld_link && !state.pe.debug {
        state.pe.pdb = None;
    } else if unnamed && !state.pe.lld_link {
        // GNU ld's `--pdb=`: the output's base name, in the working
        // directory.
        let mut name = state
            .common
            .output
            .file_stem()
            .unwrap_or_default()
            .to_owned();
        name.push(".pdb");
        state.pe.pdb = Some(name.into());
    } else if state.pe.debug && state.pe.pdb.is_none() || unnamed {
        state.pe.pdb = Some(state.common.output.with_extension("pdb"));
    }
    // lld-link: a map without a file name goes beside the output, as `.map`.
    for map in [&mut state.pe.lld_map, &mut state.pe.map]
        .into_iter()
        .flatten()
    {
        if map.as_os_str().is_empty() {
            *map = state.common.output.with_extension("map");
        }
    }
    let pending = flags.pending;
    if pending.link_repro
        && let Some(dir) = state.common.reproduce.as_ref().and_then(|tar| tar.parent())
        && !dir.is_dir()
    {
        bail!("/linkrepro: {} is not a directory", dir.display());
    }
    crate::sysroot::add_search_paths(&pending, state);
    Ok(())
}

/// `arg` without `prefix`, compared ASCII-case-insensitively.
fn strip_prefix_ignore_case<'a>(arg: &'a str, prefix: &str) -> Option<&'a str> {
    arg.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &arg[prefix.len()..])
}
