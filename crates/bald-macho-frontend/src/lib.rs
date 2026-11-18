//! Mach-O format frontend and standalone linker.

use bald_error::ErrorKind;
use bald_input_format::InputFormat;
use bald_native_types::{CliFailure, Completion, Invocation, LinkRequest, NativeBackend};
use bald_pool as pool;

/// Link Mach-O inputs through the shared invocation runtime.
pub fn link(argv: &[&str], invocation: Invocation) -> Result<Completion, CliFailure> {
    bald_native_runtime::link(argv, invocation, Some(InputFormat::Macho), &Backend)
}

pub struct Backend;

impl NativeBackend for Backend {
    fn link<'arg: 'link, 'link>(&self, request: LinkRequest<'arg, 'link, '_>) -> bald_error::Result<()> {
        let LinkRequest {
            input_context, diagnostics, output_transaction, args, timer, execution, cache_commit, ..
        } = request;
        let undefined = string_roots(&args.elf.dynamic.undefined)?;
        // ld64.lld looks for each search directory under every -syslibroot
        // (or as given, with none), and warns about one it cannot find.
        let roots: Vec<&std::path::Path> = if args.macho.syslibroot.is_empty() {
            vec![std::path::Path::new("")]
        } else {
            args.macho.syslibroot.iter().map(std::path::PathBuf::as_path).collect()
        };
        let lists = [("-L", &args.common.lib_dirs), ("-F", &args.macho.framework_dirs)];
        for (option, dir) in lists.into_iter().flat_map(|(option, dirs)| dirs.iter().map(move |dir| (option, dir))) {
            let relative = dir.strip_prefix("/").unwrap_or(dir);
            if !roots
                .iter()
                .any(|root| if root.as_os_str().is_empty() { dir.is_dir() } else { root.join(relative).is_dir() })
            {
                diagnostics.warn(format_args!("directory not found for option {option}{}", dir.display()));
            }
        }
        let request = bald_macho_driver::LinkRequest {
            inputs: &args.common.inputs,
            lib_dirs: &args.common.lib_dirs,
            output: &args.common.output,
            output_name: &args.common.output_name,
            output_transaction,
            // Static startup bypasses dyld; dynamic images enter `_main`.
            entry: if args.common.entry_explicit { &args.common.entry } else { "" },
            strip_all: args.common.strip_all,
            strip_debug: args.common.strip_debug,
            discard_locals: args.common.discard_locals,
            icf: args.common.icf,
            shared: args.common.shared,
            soname: args.common.soname.as_deref(),
            relocatable: args.common.relocatable,
            force_common: args.elf.linking.force_common,
            rpaths: &args.common.rpath,
            init: args.common.init.as_deref(),
            map_file: args.common.map_file.as_deref(),
            trace: args.common.trace != 0,
            why_load: args.macho.why_load,
            llvm_options: &args.common.llvm_options,
            options: &args.macho,
            undefined: &undefined,
            static_executable: args.macho.static_executable,
            widen_pool: pool::allows_automatic_route(execution.runtime.workers, args.common.threads),
            stats: args.common.stats,
            incremental: args.elf.linking.incremental,
        };
        let run = || bald_macho_driver::link(input_context, cache_commit, diagnostics, request, timer);
        if execution.defer_pool {
            let one_shot = input_context.storage().is_one_shot();
            let workers = execution.runtime.workers;
            let initial = if one_shot && pool::threads(workers, args.common.threads) == 1 {
                pool::build_for_link(rayon::ThreadPoolBuilder::new().num_threads(1), true, None)
            } else {
                pool::build(workers, args.common.threads)
            };
            pool::install_one_shot(
                initial.map_err(|error| bald_error::categorize(ErrorKind::Environment, error))?,
                one_shot,
                run,
            )
        } else {
            run()
        }
    }
}

// Mach-O's driver and retained-state contract still use UTF-8 option names.
#[inline]
fn string_roots(names: &[bald_script_name::Name]) -> bald_error::Result<Vec<String>> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    convert_roots(names)
}
#[cold]
#[inline(never)]
fn convert_roots(names: &[bald_script_name::Name]) -> bald_error::Result<Vec<String>> {
    names
        .iter()
        .map(|name| {
            std::str::from_utf8(name.as_bytes()).map(str::to_owned).map_err(|_| {
                bald_error::message(
                    ErrorKind::UnsupportedFeature,
                    "non-UTF-8 undefined symbol root is unsupported in Mach-O",
                )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::string_roots;
    #[test]
    fn native_root_adapter_preserves_utf8_and_rejects_byte_loss() {
        assert!(string_roots(&[]).unwrap().is_empty());
        assert_eq!(string_roots(&["_main".into(), "_λ".into()]).unwrap(), ["_main", "_λ"]);
        assert!(string_roots(&[b"_root\xff".as_slice().into()]).is_err());
    }
}
