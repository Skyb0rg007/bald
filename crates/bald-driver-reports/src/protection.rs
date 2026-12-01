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
pub fn transaction(args: &Args<'_>, context: &InputContext<'_>, protect: bool) -> OutputTransaction {
    if protect { guarded_transaction(args, context) } else { OutputTransaction::default() }
}

#[cold]
fn guarded_transaction(args: &Args<'_>, context: &InputContext<'_>) -> OutputTransaction {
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
        if publishing && path == output {
            // Native personality rules govern the image's own input aliasing.
            return Ok(());
        }
        let stdout = path.as_os_str() == "-";
        let destination = if stdout { Path::new("/dev/stdout") } else { path };
        let Ok(identity) = bald_output_stage::followed_identity(destination) else { return Ok(()) };
        let aliases = |input: &Path| bald_output_stage::followed_identity(input).ok() == Some(identity);
        if let Some(input) = declared.iter().chain(&cached).find(|input| aliases(input)) {
            return Err(bald_special_output::artifact_overwrites_input(path, input));
        }
        for input in ledger.snapshot() {
            let input = bald_chroot::resolve(root.as_deref(), &input);
            if aliases(&input) {
                return Err(bald_special_output::artifact_overwrites_input(path, &input));
            }
        }
        Ok(())
    }))
}
