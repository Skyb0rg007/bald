use bald_args_spelling::program::{Flavor, request_flavor};
use bald_input_format::InputFormat;
use bald_native_types::{CliFailure, Completion, Invocation, LinkRequest, NativeBackend};

/// Run one link, detecting its format when the invocation leaves it unspecified.
pub fn link(argv: &[&str], invocation: Invocation) -> Result<Completion, CliFailure> {
    let target = match request_flavor(invocation.program()) {
        Some(Flavor::Elf) => Some(InputFormat::Elf),
        Some(Flavor::Coff) => Some(InputFormat::Coff),
        Some(Flavor::Macho) => Some(InputFormat::Macho),
        Some(Flavor::Wasm) | None => None,
    };
    bald_native_runtime::link(argv, invocation, target, &Universal)
}

struct Universal;

impl NativeBackend for Universal {
    fn link<'arg: 'link, 'link>(&self, request: LinkRequest<'arg, 'link, '_>) -> bald_error_core::Result<()> {
        match request.input_format {
            InputFormat::Elf => bald_elf_frontend::Backend.link(request),
            InputFormat::Macho => bald_macho_frontend::Backend.link(request),
            InputFormat::Coff => bald_pe_frontend::Backend.link(request),
        }
    }
}
