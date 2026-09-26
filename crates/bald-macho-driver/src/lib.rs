//! Mach-O linker-driver orchestration.

use anyhow::{Context, Result};
use bald_args_common::{IcfArg, Input};
use bald_args_macho::MachoArgs;
use bald_error::{ErrorKind, ResultExt as _};
use bald_fast_relink_commit::commit_null;
use bald_fast_relink_plan::FastVerdict;
use bald_fast_relink_probe::cached_fast_relink;
use bald_input_load::InputContext;
use bald_macho_core::{MachoOpts, OutputKind};
use bald_macho_driver_dylibs::{DylibRequest, parse as parse_dylibs};
use bald_macho_driver_load::load;
use bald_macho_link as macho_layout;
use bald_macho_load_types::{LoadRequest, LoadedInputs};
use bald_output_io::{OutputMode, OutputTransaction, write_artifact, write_file};
use bald_timing::Timer;

pub struct LinkRequest<'view, 'arg> {
    pub inputs: &'view [Input<'arg>],
    pub lib_dirs: &'view [std::path::PathBuf],
    pub output: &'view std::path::Path,
    pub output_transaction: &'view OutputTransaction,
    pub entry: &'view str,
    pub strip_all: bool,
    pub strip_debug: bool,
    pub discard_locals: bool,
    pub icf: IcfArg,
    pub shared: bool,
    pub soname: Option<&'view str>,
    pub relocatable: bool,
    pub rpaths: &'view [String],
    pub init: Option<&'view str>,
    pub map_file: Option<&'view std::path::Path>,
    pub trace: bool,
    pub why_load: bool,
    pub llvm_options: &'view [String],
    pub options: &'view MachoArgs,
    /// `-u`: names that must be defined, pulled from archives if need be.
    pub undefined: &'view [String],
    /// `-static`: an executable that loads no dylib, not even libSystem.
    pub static_executable: bool,
    /// No thread count was configured, so a large link may use every core.
    pub widen_pool: bool,
}

#[cfg(unix)]
fn ensure_executable(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = std::fs::metadata(path)
        .with_context(|| format!("cannot inspect output permissions for {}", path.display()))?;
    let mut permissions = metadata.permissions();
    let mode = permissions.mode();
    if mode & 0o111 != 0o111 {
        permissions.set_mode(mode | 0o111);
        std::fs::set_permissions(path, permissions)
            .with_context(|| format!("cannot make linked output {} executable", path.display()))?;
    }
    Ok(())
}

/// Loaded input sections from which a link runs on every core; see
/// `link_inner`.
const WIDE_POOL_MIN_SECTIONS: usize = 20_000;

pub fn link(
    input_context: &InputContext<'_>,
    cache_commit: bald_input_cache_state::CacheCommit<'_>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    request: LinkRequest<'_, '_>,
    timer: &mut Timer,
) -> bald_error::Result<()> {
    link_inner(input_context, cache_commit, diagnostics, request, timer)
        .with_kind(ErrorKind::MalformedInput)
}

fn link_inner(
    input_context: &InputContext<'_>,
    cache_commit: bald_input_cache_state::CacheCommit<'_>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    request: LinkRequest<'_, '_>,
    timer: &mut Timer,
) -> Result<()> {
    let LinkRequest {
        inputs,
        lib_dirs,
        output,
        output_transaction,
        entry,
        strip_all,
        strip_debug,
        discard_locals,
        icf,
        shared,
        soname,
        relocatable,
        rpaths,
        init,
        map_file,
        trace,
        why_load,
        llvm_options,
        options: macho_args,
        undefined,
        static_executable,
        widen_pool,
    } = request;

    // The null-link proof covers the image, not the requested LTO side file.
    if macho_args.object_path_lto.is_none()
        && macho_args.dependency_info.is_none()
        && !macho_args.warn_unused_dylibs
        && !macho_args.warn_duplicate_libraries
        && let FastVerdict::Null(plan) = cached_fast_relink(input_context.cache_read(), inputs)
    {
        // chmod changes ctime, not the output identity used by the null-link
        // proof, so restore an accidentally cleared executable bit explicitly.
        #[cfg(unix)]
        ensure_executable(output)?;
        commit_null(cache_commit, &plan)?;
        timer.phase("null-link");
        return Ok(());
    }

    let LoadedInputs {
        mut paths,
        duplicate_archives,
        mut objects,
        dylib_paths,
        target_cputype,
        explicit_dylibs,
        lto_objects,
    } = load(
        input_context,
        LoadRequest {
            inputs,
            lib_dirs,
            entry,
            shared,
            relocatable,
            init,
            trace,
            why_load,
            llvm_options,
            options: macho_args,
            undefined,
        },
        &mut |phase| timer.phase(phase),
    )?;

    for path in duplicate_archives {
        diagnostics.warn(format_args!("duplicate library: {}", path.display()));
    }

    for (path, bytes) in &lto_objects {
        // Refuse an input alias before opening the side output for writing.
        if let Ok(existing) = std::fs::canonicalize(path) {
            anyhow::ensure!(
                !paths
                    .iter()
                    .any(|input| std::fs::canonicalize(input).ok().as_ref() == Some(&existing)),
                "-object_path_lto must not overwrite an input"
            );
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating LTO object directory {}", parent.display()))?;
        }
        write_artifact(path, bytes, output_transaction)
            .with_context(|| format!("cannot write -object_path_lto {}", path.display()))?;
    }

    // A partial link does not bind against dylibs and has a separate writer.
    if relocatable {
        if explicit_dylibs > 0 {
            diagnostics.warn(format_args!(
                "-r ignores dynamic libraries on the command line"
            ));
        }
        let image = bald_macho_rel::build(
            &mut objects,
            macho_args.platform_version,
            macho_args.demangle,
        )?;
        write_file(output, &image, output_transaction, OutputMode::Regular)?;
        timer.phase("write");
        return Ok(());
    }

    let parsed_dylibs = parse_dylibs(DylibRequest {
        input_context,
        record_paths: macho_args.dependency_info.is_some(),
        overrides: &macho_args.dylib_files,
        inputs: &dylib_paths,
        objects: &objects,
        target_cputype,
        syslibroot: &macho_args.syslibroot,
    })?;

    paths.extend(parsed_dylibs.dependency_paths);
    let dylibs = parsed_dylibs.dylibs;
    // -pagezero_size rounds up to a page, as Apple ld rounds it, warning.
    let page = if bald_macho_core::Arch::from_cputype(target_cputype)
        == Some(bald_macho_core::Arch::X86_64)
    {
        0x1000
    } else {
        0x4000
    };
    let pagezero_size = macho_args.pagezero_size.map(|size| {
        let aligned = size.next_multiple_of(page);
        if aligned != size {
            diagnostics.warn(format_args!(
                "-pagezero_size not aligned, rounded up to: {aligned:#x}"
            ));
        }
        aligned
    });
    // -bundle_loader: the bundle may bind to what its loader exports.
    let loader_exports = match &macho_args.bundle_loader {
        Some(path) => {
            let data = bald_input_load::mmap_input(input_context, path)
                .with_context(|| format!("cannot read -bundle_loader {}", path.display()))?;
            bald_macho_dylib::parse_loader_bytes(&path.display().to_string(), data, target_cputype)
                .map_err(bald_error::Error::into_anyhow)?
                .exports
        }
        None => Vec::new(),
    };
    let explicit_install_names: rustc_hash::FxHashSet<_> = if macho_args.warn_unused_dylibs {
        dylibs
            .iter()
            .take(explicit_dylibs)
            .map(|dylib| dylib.install_name.clone())
            .collect()
    } else {
        Default::default()
    };
    if macho_args.warn_duplicate_libraries {
        let mut seen = rustc_hash::FxHashSet::default();
        let mut warned = rustc_hash::FxHashSet::default();
        for dylib in dylibs.iter().take(explicit_dylibs) {
            if !seen.insert(&dylib.install_name) && warned.insert(&dylib.install_name) {
                diagnostics.warn(format_args!("duplicate library: {}", dylib.install_name));
            }
        }
    }

    // Read synthetic section contents before the backend starts writing.
    let sectcreate: Vec<(String, String, Vec<u8>)> = macho_args
        .sectcreate
        .iter()
        .map(|(segment, section, path)| -> Result<_> {
            let data = std::fs::read(path).map_err(|error| {
                anyhow::anyhow!("cannot read -sectcreate {}: {error}", path.display())
            })?;
            Ok((segment.clone(), section.clone(), data))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        // -add_empty_section: a section with nothing in it, which the
        // same path creates as it does any other.
        .chain(
            (macho_args.empty_sections.iter())
                .map(|(segment, section)| (segment.clone(), section.clone(), Vec::new())),
        )
        .collect();

    // ld64 reads `-oso_prefix .` as the working directory and its slash.
    let oso_prefix = match macho_args.oso_prefix.as_deref() {
        Some(".") => Some(format!(
            "{}/",
            std::env::current_dir()
                .context("cannot resolve -oso_prefix .")?
                .display()
        )),
        other => other.map(str::to_string),
    };

    // Opened before linking so that emission can write the segments while
    // the symbol table is still being built. A failed link rolls the
    // transaction back, which removes it.
    #[cfg(unix)]
    let output_file = {
        let (file, _) = bald_output_io::open_output(output, output_transaction)?;
        file.set_len(0)
            .with_context(|| format!("cannot truncate output file {}", output.display()))?;
        file
    };
    let options = MachoOpts {
        #[cfg(unix)]
        early_output: Some(&output_file),
        #[cfg(not(unix))]
        early_output: None,
        retain_link: input_context.storage().is_one_shot(),
        warn_unused_dylibs: macho_args.warn_unused_dylibs,
        kind: if macho_args.bundle {
            OutputKind::Bundle
        } else if shared {
            OutputKind::Dylib
        } else {
            OutputKind::Executable
        },
        entry,
        demangle: macho_args.demangle,
        platform_version: macho_args.platform_version,
        install_name: soname,
        chained_fixups: macho_args.fixup_chains.unwrap_or_else(|| {
            bald_macho_core::Arch::from_cputype(target_cputype).is_none_or(|arch| {
                bald_macho_core::chained_fixups_by_default(arch, macho_args.platform_version)
            })
        }),
        optimize_hints: !macho_args.ignore_optimization_hints,
        exported_symbols: macho_args.exported_symbols.as_deref(),
        unexported_symbols: macho_args.unexported_symbols.as_deref(),
        order_file: macho_args.order_file.as_deref(),
        rpaths,
        ast_paths: &macho_args.ast_paths,
        dead_strip: macho_args.dead_strip,
        undefined_dynamic: macho_args.undefined_dynamic,
        flat_namespace: macho_args.flat_namespace,
        compatibility_version: macho_args.compatibility_version,
        current_version: macho_args.current_version,
        sectcreate: &sectcreate,
        sectalign: &macho_args.sectalign,
        segprot: &macho_args.segprot,
        aliases: &macho_args.aliases,
        headerpad: macho_args.headerpad,
        headerpad_max: macho_args.headerpad_max,
        strip_debug: strip_debug || strip_all,
        init,
        emit_map: map_file.is_some(),
        header: bald_macho_core::HeaderOptions {
            app_extension_safe: macho_args.app_extension_safe,
            dead_strippable_dylib: macho_args.dead_strippable_dylib,
            stack_size: macho_args.stack_size.unwrap_or(0),
            umbrella: macho_args.umbrella.clone(),
            no_uuid: macho_args.no_uuid,
            no_function_starts: macho_args.no_function_starts,
            no_code_signature: macho_args.no_adhoc_codesign,
            pagezero_size,
            source_version: macho_args.source_version,
        },
        oso_prefix: oso_prefix.as_deref(),
        dynamic_lookup: &macho_args.dynamic_lookup,
        dead_strip_dylibs: macho_args.dead_strip_dylibs,
        loader_exports: &loader_exports,
        why_live: &macho_args.why_live,
        undefined,
        static_executable,
        no_compact_unwind: macho_args.no_compact_unwind,
        discard_locals: discard_locals || strip_all,
        icf: match icf {
            IcfArg::None if macho_args.deduplicate.unwrap_or(macho_args.optimize > 0) => {
                bald_macho_atoms::IcfMode::Deduplicate
            }
            IcfArg::None => bald_macho_atoms::IcfMode::None,
            IcfArg::Safe => bald_macho_atoms::IcfMode::Safe,
            IcfArg::All => bald_macho_atoms::IcfMode::All,
        },
    };

    write_dependency_info(macho_args, &paths, output, output_transaction)?;
    timer.phase("dylibs");
    // -hidden-l: what the archive's members define is private to the image.
    for index in &macho_args.hidden_inputs {
        let Some(archive) = paths.get(*index) else {
            continue;
        };
        let prefix = format!("{}(", archive.display());
        for object in objects
            .iter_mut()
            .filter(|object| object.name.starts_with(&prefix))
        {
            for symbol in &mut object.symbols {
                if symbol.is_ext() && symbol.is_defined_sect() {
                    symbol.n_type |= bald_macho::N_PEXT;
                }
            }
        }
    }
    // -needed_* and -reexport_* name inputs; a dylib is either by its path.
    let named = |indices: &[usize]| -> Vec<&std::path::Path> {
        (indices.iter())
            .filter_map(|&index| paths.get(index).map(|path| path.as_path()))
            .collect()
    };
    let (needed, reexported) = (
        named(&macho_args.needed_inputs),
        named(&macho_args.reexport_inputs),
    );
    // Those after the explicit ones are auto-linked.
    let dylib_uses: Vec<bald_macho_core::DylibUse> = (dylib_paths.iter().enumerate())
        .map(|(index, (path, _, weak, _))| bald_macho_core::DylibUse {
            weak: *weak,
            reexport: reexported.contains(&path.as_path()),
            needed: needed.contains(&path.as_path()),
            autolinked: index >= explicit_dylibs,
        })
        .collect();
    // The default pool keeps to the performance cores, which suits small
    // links (hello world and ripgrep lose 9% on all ten cores of an M4) and
    // links of a few large objects, whose per-object work leaves a slower
    // efficiency core as the straggler (rust-analyzer's release link, 6,000
    // input sections, loses 6%). Links with many sections gain from every
    // core: libLLVM, clang and opt 5 to 10%. Loading has sized the link;
    // link the rest on every core.
    let wide_pool = (widen_pool && cfg!(target_os = "macos"))
        .then(|| {
            objects
                .iter()
                .map(|object| object.sections.len())
                .sum::<usize>()
        })
        .filter(|&sections| sections >= WIDE_POOL_MIN_SECTIONS)
        .and_then(|_| {
            let cores = std::thread::available_parallelism().map_or(1, usize::from);
            (cores > rayon::current_num_threads())
                .then(|| {
                    rayon::ThreadPoolBuilder::new()
                        .num_threads(cores)
                        .build()
                        .ok()
                })
                .flatten()
        });
    let run = || {
        macho_layout::link(
            output,
            &options,
            objects,
            dylibs,
            &dylib_uses,
            &mut |phase| timer.phase(phase),
        )
    };
    let linked = match &wide_pool {
        Some(pool) => pool.install(run),
        None => run(),
    }?;
    for name in &linked.unused_dylibs {
        if explicit_install_names.contains(name) {
            diagnostics.warn(format_args!(
                "unused dylib: {name} supplies no live symbols"
            ));
        }
    }
    if let (Some(path), Some(map)) = (map_file, linked.map.as_ref()) {
        write_artifact(path, map.as_bytes(), output_transaction)
            .with_context(|| format!("cannot write map file {}", path.display()))?;
    }
    #[cfg(unix)]
    write_signed(output, &output_file, linked)?;
    #[cfg(not(unix))]
    write_signed(output, linked, output_transaction)?;
    timer.phase("macho-write");
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::ensure_executable;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn executable_repair_preserves_other_permission_bits() {
        let path = std::env::temp_dir().join(format!(
            "bald-macho-permissions-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, b"output").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        ensure_executable(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o751
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn executable_repair_reports_missing_output() {
        let path = std::env::temp_dir().join(format!(
            "bald-missing-macho-output-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        assert!(ensure_executable(&path).is_err());
    }
}

/// Write Xcode's compact linker-dependency ledger when requested.
fn write_dependency_info(
    options: &MachoArgs,
    inputs: &[std::path::PathBuf],
    output: &std::path::Path,
    output_transaction: &OutputTransaction,
) -> Result<()> {
    let Some(path) = &options.dependency_info else {
        return Ok(());
    };
    let mut bytes = Vec::new();
    let mut record = |opcode: u8, value: &str| {
        bytes.push(opcode);
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
    };
    record(0x00, &format!("bald {}", env!("CARGO_PKG_VERSION")));
    let cwd = inputs
        .iter()
        .any(|input| input.is_relative())
        .then(std::env::current_dir)
        .transpose()
        .context("cannot resolve relative inputs for -dependency_info")?;
    for input in inputs {
        // Prefer the filesystem identity while the input still exists, but
        // retain a correct absolute spelling if it vanished after being read.
        let absolute = match std::fs::canonicalize(input) {
            Ok(absolute) => absolute,
            Err(_) => match &cwd {
                Some(cwd) if input.is_relative() => cwd.join(input),
                _ => input.clone(),
            },
        };
        record(0x10, &absolute.display().to_string());
    }
    record(0x40, &output.display().to_string());
    write_artifact(path, &bytes, output_transaction)
        .with_context(|| format!("cannot write -dependency_info {}", path.display()))
}

/// Sign `image` and write it. Only the pages holding the UUID, and the
/// signature itself, depend on the page hashes, so every other page is
/// written while the hashes are computed, and those follow.
/// Complete the signature and write whatever of the image `emit` did not
/// already write early: the header pages, which hold the UUID, and the
/// link-edit data, which ends in the signature.
#[cfg(unix)]
fn write_signed(
    path: &std::path::Path,
    file: &std::fs::File,
    linked: macho_layout::LinkedImage,
) -> Result<()> {
    use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
    let macho_layout::LinkedImage {
        mut image,
        mut linkedit,
        linkedit_start: base,
        early,
        signature,
        ..
    } = linked;
    let head = early.as_ref().map_or(image.len(), |early| early.start);
    let [uuid, blob] = signature.deferred(&image);
    // Everything but the UUID's pages and the signature is final; write it
    // while the page hashes are taken.
    let (written, hashes) = rayon::join(
        || -> std::io::Result<()> {
            let end = uuid.start.min(head);
            file.write_all_at(&image[..end], 0)?;
            if uuid.end < head {
                file.write_all_at(&image[uuid.end..head], uuid.end as u64)?;
            }
            file.write_all_at(&linkedit[..blob.start - base], base as u64)?;
            file.write_all_at(&linkedit[blob.end - base..], blob.end as u64)
        },
        || bald_macho_finish_emit::signed_page_hashes(&image, &linkedit, base, &signature, early),
    );
    written.with_context(|| format!("cannot write {}", path.display()))?;
    bald_macho_finish_emit::complete_signature(
        &mut image,
        &mut linkedit,
        base,
        &signature,
        hashes,
    )?;
    file.write_all_at(&image[uuid.clone()], uuid.start as u64)
        .and_then(|()| {
            file.write_all_at(
                &linkedit[blob.start - base..blob.end - base],
                blob.start as u64,
            )
        })
        .with_context(|| format!("cannot write {}", path.display()))?;
    file.set_permissions(std::fs::Permissions::from_mode(0o755))
        .with_context(|| format!("cannot set permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn write_signed(
    path: &std::path::Path,
    linked: macho_layout::LinkedImage,
    transaction: &OutputTransaction,
) -> Result<()> {
    let macho_layout::LinkedImage {
        mut image,
        mut linkedit,
        linkedit_start,
        signature,
        ..
    } = linked;
    let hashes = bald_macho_finish_emit::signed_page_hashes(
        &image,
        &linkedit,
        linkedit_start,
        &signature,
        None,
    );
    bald_macho_finish_emit::complete_signature(
        &mut image,
        &mut linkedit,
        linkedit_start,
        &signature,
        hashes,
    )?;
    image.extend_from_slice(&linkedit);
    write_file(path, &image, transaction, OutputMode::Executable)
}
