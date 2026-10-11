//! ELF format frontend and standalone linker.

use bald_error::ErrorKind;
use bald_input_format::InputFormat;
use bald_native_types::{CliFailure, Completion, Invocation, LinkRequest, NativeBackend};

/// Link ELF inputs through the shared invocation runtime.
pub fn link(argv: &[&str], invocation: Invocation) -> Result<Completion, CliFailure> {
    bald_native_runtime::link(argv, invocation, Some(InputFormat::Elf), &Backend)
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
        if args.macho.lto_adapter.is_some() {
            return Err(bald_error::message(
                ErrorKind::UnsupportedFeature,
                "--lto-adapter is not supported for ELF; use --plugin to select the LTO plugin",
            ));
        }
        if bald_driver_reports::uses_pe_only_options(args) {
            return Err(bald_driver_reports::pe_only_options_error(args));
        }
        let elf_args = bald_args_elf::LinkArgs {
            common: &args.common,
            elf: &args.elf,
        };
        bald_elf_driver::link(
            input_context,
            diagnostics,
            output_transaction,
            &elf_args,
            timer,
            execution,
            cache_commit,
        )
    }
}
