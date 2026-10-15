//! ld64 options whose effect depends on the output kind or target, checked
//! and turned into what the backend takes.

use anyhow::{Result, bail};
use bald_args_diagnostics::Diagnostics;
use bald_args_macho::MachoArgs;
use bald_macho_core::{Arch, DylibUse, OutputKind};
use std::path::{Path, PathBuf};

/// `-rpath`s, each once: dyld rejects an image that repeats one. lld drops
/// the repeats and, unless `--no-warn-duplicate-rpath`, says so.
pub fn rpaths(diagnostics: &Diagnostics, args: &MachoArgs, rpaths: &[String]) -> Vec<String> {
    let mut unique: Vec<String> = Vec::with_capacity(rpaths.len());
    for rpath in rpaths {
        if unique.contains(rpath) {
            if args.warn_duplicate_rpath {
                diagnostics.warn(format_args!(
                    "duplicate -rpath '{rpath}' ignored [--warn-duplicate-rpath]"
                ));
            }
        } else {
            unique.push(rpath.clone());
        }
    }
    unique
}

/// What the options make of this output, once its target is known.
pub struct Ld64 {
    /// `-no_pie` on an x86-64 executable.
    pub no_pie: bool,
    /// LC_SUB_CLIENT and LC_DYLD_ENVIRONMENT, as (cmd, string).
    pub string_commands: Vec<(u32, String)>,
}

pub fn apply(
    diagnostics: &Diagnostics,
    args: &MachoArgs,
    kind: OutputKind,
    arch: Option<Arch>,
    soname: Option<&str>,
    missing_autolinks: &[String],
) -> Result<Ld64> {
    let executable = matches!(kind, OutputKind::Executable);
    // As lld: ld64 ignores -no_pie for arm64, which is always PIE, and a
    // dylib or bundle is position-independent whatever is asked.
    let no_pie = args.no_pie && executable && arch != Some(Arch::Arm64);
    if args.no_pie && executable && arch == Some(Arch::Arm64) {
        diagnostics.warn(format_args!("-no_pie ignored for arm64"));
    }
    if no_pie && args.fixup_chains == Some(true) {
        bail!("-fixup_chains with -no_pie is not supported by bald: chained fixups need a PIE");
    }
    if !args.dyld_env.is_empty() && !executable {
        bail!("-dyld_env can only be used when creating executable output");
    }
    if args.warn_dylib_install_name
        && !matches!(kind, OutputKind::Dylib)
        && let Some(name) = soname
    {
        diagnostics.warn(format_args!(
            "-install_name {name}: ignored, only has effect with -dylib"
        ));
    }
    if args.strict_auto_link {
        for missing in missing_autolinks {
            diagnostics.warn(format_args!("{missing}"));
        }
    }
    // lld lists a dylib's allowable clients and ignores them elsewhere.
    let clients = (args.allowable_clients.iter())
        .filter(|_| matches!(kind, OutputKind::Dylib))
        .map(|client| (bald_macho_types::LC_SUB_CLIENT, client.clone()));
    let environment =
        (args.dyld_env.iter()).map(|entry| (bald_macho_types::LC_DYLD_ENVIRONMENT, entry.clone()));
    Ok(Ld64 {
        no_pie,
        string_commands: clients.chain(environment).collect(),
    })
}

/// How the output loads each dylib input (`dylibs`: path, weak), from the
/// options naming inputs by their index in `paths`. Those past the
/// `explicit` ones are auto-linked.
pub fn dylib_uses<'p>(
    diagnostics: &Diagnostics,
    args: &MachoArgs,
    kind: OutputKind,
    paths: &[PathBuf],
    dylibs: impl Iterator<Item = (&'p Path, bool)> + Clone,
    explicit: usize,
) -> Result<Vec<DylibUse>> {
    // -needed_*, -reexport_* and -upward_* name inputs; a dylib is each by
    // its path.
    let named = |indices: &[usize]| -> Vec<&Path> {
        (indices.iter())
            .filter_map(|&index| paths.get(index).map(PathBuf::as_path))
            .collect()
    };
    let (needed, mut reexported, upward) = (
        named(&args.needed_inputs),
        named(&args.reexport_inputs),
        named(&args.upward_inputs),
    );
    let sub_reexports = sub_reexports(args, dylibs.clone().map(|(path, _)| path))?;
    reexported.extend(sub_reexports.iter().map(PathBuf::as_path));
    // ld64 makes an upward link (LC_LOAD_UPWARD_DYLIB) only from a dylib.
    let dylib = matches!(kind, OutputKind::Dylib);
    Ok((dylibs.enumerate())
        .map(|(index, (path, weak))| {
            let upward = upward.contains(&path);
            if upward && !dylib {
                diagnostics.warn(format_args!(
                    "ignoring upward dylib option for {}",
                    path.display()
                ));
            }
            DylibUse {
                weak,
                reexport: reexported.contains(&path),
                needed: needed.contains(&path),
                upward: upward && dylib,
                autolinked: index >= explicit,
            }
        })
        .collect())
}

/// The dylib inputs `-sub_library` and `-sub_umbrella` re-export, as lld
/// finds them: the file named `<name>` plus `.dylib` or `.tbd` (a library),
/// or `<name>` or `<name>.tbd` (a framework).
fn sub_reexports<'p>(
    args: &MachoArgs,
    dylibs: impl Iterator<Item = &'p Path> + Clone,
) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for (name, umbrella) in &args.sub_reexports {
        let extensions: &[&str] = if *umbrella {
            &["", ".tbd"]
        } else {
            &["", ".dylib", ".tbd"]
        };
        let path = dylibs.clone().find(|path| {
            let file = path.file_name().and_then(|f| f.to_str()).unwrap_or("");
            file.strip_prefix(name.as_str())
                .is_some_and(|rest| extensions.contains(&rest))
        });
        let Some(path) = path else {
            let option = if *umbrella {
                "-sub_umbrella"
            } else {
                "-sub_library"
            };
            bail!("{option} {name} does not match a supplied dylib");
        };
        found.push(path.to_path_buf());
    }
    Ok(found)
}

/// Whether pointer-bearing constant data (`__const`, `__cfstring`, the
/// Objective-C lists, ...) goes to __DATA_CONST, which dyld makes read-only
/// once fixups are applied, when neither -data_const nor -no_data_const is
/// given: as ld64.lld decides, from the deployment target, and never for an
/// x86-64 executable built with -no_pie.
pub fn data_const_by_default((platform, minos, _): (u32, u32, u32), no_pie: bool) -> bool {
    let (major, minor) = (minos >> 16, (minos >> 8) & 0xFF);
    let at_least = |want: (u32, u32)| (major, minor) >= want;
    !no_pie
        && match platform {
            // macOS
            1 => at_least((10, 15)),
            // iOS, tvOS, Mac Catalyst and their simulators
            2 | 3 | 6 | 7 | 8 => at_least((13, 0)),
            // watchOS and its simulator
            4 | 9 => at_least((6, 0)),
            // bridgeOS
            5 => at_least((4, 0)),
            _ => true,
        }
}
