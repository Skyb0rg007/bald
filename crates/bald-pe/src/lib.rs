//! PE/COFF format frontend and standalone linker.

use bald_error::ErrorKind;
use bald_input_format::InputFormat;
use bald_native_types::{CliFailure, Completion, Invocation, LinkRequest, NativeBackend};
use bald_pool as pool;

/// Link PE/COFF inputs through the shared invocation runtime.
pub fn link(argv: &[&str], invocation: Invocation) -> Result<Completion, CliFailure> {
    bald_native_runtime::link(argv, invocation, Some(InputFormat::Coff), &Backend)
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
            pe_route,
            ..
        } = request;
        let mut request = bald_pe_driver_types::LinkRequest {
            worker_route: pe_route,
            inputs: &args.common.inputs,
            lib_dirs: &args.common.lib_dirs,
            output: &args.common.output,
            output_transaction,
            entry: &args.common.entry,
            shared: args.common.shared,
            image_base: args.common.image_base,
            allow_multiple_definition: args.common.allow_multiple_def,
            llvm_options: &args.common.llvm_options,
            options: &args.pe,
            map_file: args.common.map_file.as_deref(),
            diagnostics,
            gc_sections: args.elf.layout.gc_sections,
            icf: match args.common.icf {
                bald_args_common::IcfArg::None => bald_pe_write_plan::IcfMode::None,
                bald_args_common::IcfArg::Safe => bald_pe_write_plan::IcfMode::Safe,
                bald_args_common::IcfArg::All => bald_pe_write_plan::IcfMode::All,
            },
            incremental: args.elf.linking.incremental,
            strip_debug: args.common.strip_debug,
            strip_all: args.common.strip_all,
            undefined: &args.elf.dynamic.undefined,
            wrap: &args.elf.dynamic.wrap,
            defsyms: &args.elf.dynamic.defsyms,
            defsym_aliases: &args.elf.dynamic.defsym_aliases,
        };
        // `--defsym name=expr` (or a name defined twice) is a script
        // assignment, which a PE link cannot evaluate.
        if args.elf.script.defsyms_only && args.elf.script.script_sections.is_some() {
            return Err(bald_error::message(
                ErrorKind::UnsupportedFeature,
                "--defsym takes only a number or a symbol name, once per name, in a PE link",
            ));
        }
        if let Some(result) = bald_pe_driver_relink::relink::try_relink(
            input_context,
            cache_commit,
            &request,
            args.common.stats,
            timer,
        ) {
            return result;
        }
        // Price only cold deferred Linux links: cache hits avoid metadata
        // probes and explicit worker settings remain authoritative.
        if cfg!(target_os = "linux")
            && execution.defer_pool
            && pool::allows_automatic_route(execution.runtime.workers, args.common.threads)
        {
            let estimate = bald_elf_estimate::input_bytes_estimate(&args.common.inputs, false);
            request.worker_route = pool::pe_small_route(
                execution.runtime.workers,
                args.common.threads,
                args.common.inputs.len(),
                estimate.bytes,
            );
        }
        let workers = request.worker_route.map(|route| route.bootstrap_workers);
        let run = || bald_pe_driver::link(input_context, cache_commit, request, timer);
        if execution.defer_pool {
            pool::install_one_shot(
                pool::build(execution.runtime.workers, workers.or(args.common.threads))
                    .map_err(|error| bald_error::categorize(ErrorKind::Environment, error))?,
                input_context.storage().is_one_shot(),
                run,
            )
        } else {
            run()
        }
    }
}
