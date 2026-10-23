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
    fn link<'arg: 'link, 'link>(
        &self,
        request: LinkRequest<'arg, 'link, '_>,
    ) -> bald_error::Result<()> {
        let LinkRequest {
            input_context,
            diagnostics,
            output_transaction,
            args,
            timer,
            execution,
            cache_commit,
            ..
        } = request;
        let request = bald_macho_driver::LinkRequest {
            inputs: &args.common.inputs,
            lib_dirs: &args.common.lib_dirs,
            output: &args.common.output,
            output_transaction,
            // Static startup bypasses dyld; dynamic images enter `_main`.
            entry: if args.common.entry_explicit {
                &args.common.entry
            } else {
                ""
            },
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
            undefined: &args.elf.dynamic.undefined,
            static_executable: args.macho.static_executable,
            widen_pool: pool::allows_automatic_route(
                execution.runtime.workers,
                args.common.threads,
            ),
            stats: args.common.stats,
            incremental: args.elf.linking.incremental,
        };
        let run =
            || bald_macho_driver::link(input_context, cache_commit, diagnostics, request, timer);
        if execution.defer_pool {
            pool::install_one_shot(
                pool::build(execution.runtime.workers, args.common.threads)
                    .map_err(|error| bald_error::categorize(ErrorKind::Environment, error))?,
                input_context.storage().is_one_shot(),
                run,
            )
        } else {
            run()
        }
    }
}
