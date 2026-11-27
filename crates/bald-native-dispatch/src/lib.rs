use bald_input_format::InputFormat;
use bald_native_types::{CliFailure, Completion, Invocation, LinkRequest, NativeBackend};

/// Run one link, detecting its format from arguments and inputs.
pub fn link(argv: &[&str], invocation: Invocation) -> Result<Completion, CliFailure> {
    bald_native_runtime::link(argv, invocation, None, &Universal)
}

struct Universal;

impl NativeBackend for Universal {
    fn link<'arg: 'link, 'link>(&self, request: LinkRequest<'arg, 'link, '_>) -> bald_error::Result<()> {
        match request.input_format {
            InputFormat::Elf => bald_elf_frontend::Backend.link(request),
            InputFormat::Macho => bald_macho_frontend::Backend.link(request),
            InputFormat::Coff => bald_pe_frontend::Backend.link(request),
        }
    }
}

pub use bald_args_spelling::program::is_wasm_invocation;
