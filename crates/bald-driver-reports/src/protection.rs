use bald_args_common::InputKind;
use bald_args_types::Args;
use bald_input_load::InputContext;
use bald_output_io::OutputTransaction;
use std::path::{Path, PathBuf};

/// Enable the dependency ledger for side-file writers, including the implicit
/// PE files. Ordinary links leave recording disabled.
#[inline]
pub fn needed(args: &Args<'_>) -> bool {
    let common = &args.common;
    let diagnostics = &args.elf.diagnostics;
    let pe = &args.pe;
    common.map_file.is_some()
        || common.dependency_file.is_some()
        || common.time_trace.is_some()
        || common.reproduce.is_some()
        || diagnostics.why_extract.is_some()
        || diagnostics.print_archive_stats.is_some()
        || diagnostics.print_symbol_counts.is_some()
        || diagnostics.print_symbol_order.is_some()
        || diagnostics.separate_debug_file.is_some()
        || args.elf.linking.print_gc_sections_file.is_some()
        || args.elf.linking.out_implib.is_some()
        || args.macho.dependency_info.is_some()
        || args.macho.object_path_lto.is_some()
        || pe.debug
        || pe.pdb.is_some()
        || pe.map.is_some()
        || pe.lld_map.is_some()
        || pe.base_file.is_some()
        || pe.output_def.is_some()
        || pe.out_implib.is_some()
        || pe.manifest_side_by_side
        || pe.manifest_file.is_some()
        || pe.print_symbol_order.is_some()
        || pe.full_path_rsp.is_some()
        || pe.lld_link && implicit_pe_output_exists(args)
}

#[cold]
fn implicit_pe_output_exists(args: &Args<'_>) -> bool {
    let pe = &args.pe;
    if !pe.no_implib && args.common.output.with_extension("lib").exists() {
        return true;
    }
    if pe.manifest_explicit {
        return false;
    }
    let mut manifest = args.common.output_name.as_os_str().to_owned();
    manifest.push(".manifest");
    Path::new(&manifest).exists()
}

#[inline]
pub fn transaction(args: &Args<'_>, context: &InputContext<'_>, protect: bool, has_image: bool) -> OutputTransaction {
    if protect { guarded_transaction(args, context, has_image) } else { OutputTransaction::default() }
}

#[cold]
fn guarded_transaction(args: &Args<'_>, context: &InputContext<'_>, has_image: bool) -> OutputTransaction {
    let mut declared = args.common.aux_files.clone();
    for (position, input) in args.common.inputs.iter().enumerate() {
        let path = match &input.kind {
            InputKind::File(name) => Path::new(name.as_ref()),
            InputKind::NativeFile(path) => path,
            InputKind::ScriptFile(script) => &script.path,
            InputKind::Framework(_) | InputKind::Lib(_) => continue,
        };
        declared.push(context.resolve(&context.remap_path_at(path, position)).into_owned());
    }
    declared.extend(args.pe.definitions.iter().chain(&args.pe.natvis).chain(&args.pe.manifest_inputs).cloned());
    declared.extend(args.pe.pdb_streams.iter().map(|(_, path)| path.clone()));
    declared.extend(args.macho.ast_paths.iter().map(PathBuf::from));
    declared.extend(args.pe.stub.iter().chain(args.macho.bundle_loader.iter()).cloned());
    let root = args.common.chroot.clone();
    let output = args.common.output.clone();
    let ledger = context.dependency_ledger();
    let cached = context.cache_read().loaded().map_or_else(Vec::new, |loaded| {
        let cached = bald_input_cache_notes::dependencies::Ledger::new(true);
        cached.restore(loaded.notes, loaded.notes_off);
        cached.snapshot().into_iter().map(|path| bald_chroot::resolve(root.as_deref(), &path).into_owned()).collect()
    });
    OutputTransaction::default().with_artifact_check(Box::new(move |path, publishing| {
        if publishing && has_image && path == output {
            // Native personality rules govern the image's own input aliasing.
            return Ok(());
        }
        let stdout = path.as_os_str() == "-";
        let destination = if stdout { Path::new("/dev/stdout") } else { path };
        let Ok(identity) = bald_output_stage::followed_identity(destination) else { return Ok(()) };
        let dependencies = ledger.snapshot();
        let resolved: Vec<_> = dependencies.iter().map(|input| bald_chroot::resolve(root.as_deref(), input)).collect();
        let inputs = declared.iter().chain(&cached).map(PathBuf::as_path).chain(resolved.iter().map(|p| p.as_ref()));
        if let Some(input) = conflicting_input(destination, identity, inputs) {
            return Err(bald_special_output::artifact_overwrites_input(path, input));
        }
        Ok(())
    }))
}

fn conflicting_input<'a>(
    destination: &Path,
    identity: bald_output_stage::FileIdentity,
    inputs: impl Iterator<Item = &'a Path>,
) -> Option<&'a Path> {
    let inputs: rustc_hash::FxHashSet<_> = inputs.collect();
    let aliases = |input: &&Path| bald_output_stage::followed_identity(input).ok() == Some(identity);
    // A singly linked destination can only alias another spelling of its own
    // name or a symlink. Amortize that check across object directories.
    if inputs.len() >= 32
        && let Some(name) = single_link_name(destination)
    {
        return find_in_directories(inputs, name.as_encoded_bytes(), aliases);
    }
    inputs.into_iter().find(aliases)
}

/// The on-disk name of `destination` when it is a regular file with one link.
#[cfg(unix)]
fn single_link_name(destination: &Path) -> Option<std::ffi::OsString> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::metadata(destination).ok()?;
    (metadata.is_file() && metadata.nlink() == 1).then_some(())?;
    ascii_name(&std::fs::canonicalize(destination).ok()?)
}

/// The on-disk name of `destination` when it is a regular file with one link.
/// Case-folded, short (8.3) and stream spellings of inputs never match a
/// listed long name exactly, so `find_in_directories` checks them in full.
#[cfg(windows)]
fn single_link_name(destination: &Path) -> Option<std::ffi::OsString> {
    let file = std::fs::File::open(destination).ok()?;
    (file.metadata().ok()?.is_file() && bald_input_name::windows_file_identity(&file)?.links == 1).then_some(())?;
    ascii_name(&std::fs::canonicalize(destination).ok()?)
}

#[cfg(not(any(unix, windows)))]
fn single_link_name(_: &Path) -> Option<std::ffi::OsString> {
    None
}

fn ascii_name(path: &Path) -> Option<std::ffi::OsString> {
    path.file_name().filter(|name| name.as_encoded_bytes().is_ascii()).map(ToOwned::to_owned)
}

fn find_in_directories<'a>(
    inputs: rustc_hash::FxHashSet<&'a Path>,
    target_name: &[u8],
    aliases: impl Fn(&&Path) -> bool,
) -> Option<&'a Path> {
    let mut directories = rustc_hash::FxHashMap::<_, Vec<_>>::default();
    for input in inputs {
        let parent = input.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        directories.entry(parent).or_default().push(input);
    }
    for (parent, inputs) in directories {
        if inputs.len() < 16 {
            if let Some(input) = inputs.into_iter().find(&aliases) {
                return Some(input);
            }
            continue;
        }
        let mut ordinary_files = rustc_hash::FxHashSet::default();
        if let Ok(entries) = std::fs::read_dir(parent) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let bytes = name.as_encoded_bytes();
                if bytes.is_ascii()
                    && !bytes.eq_ignore_ascii_case(target_name)
                    && entry.file_type().is_ok_and(|kind| kind.is_file())
                {
                    ordinary_files.insert(name);
                }
            }
        }
        if let Some(input) = inputs
            .into_iter()
            .filter(|path| path.file_name().is_none_or(|name| !ordinary_files.contains(name)))
            .find(&aliases)
        {
            return Some(input);
        }
    }
    None
}
