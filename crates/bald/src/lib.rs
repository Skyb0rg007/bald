//! Universal native linker dispatch; each format owns its callable frontend.

use bald_input_format::InputFormat;
use bald_native_types::{CliFailure, Completion, Invocation, LinkRequest, NativeBackend};

/// Run one link, detecting its format from arguments and inputs.
pub fn link(argv: &[&str], invocation: Invocation) -> Result<Completion, CliFailure> {
    bald_native_runtime::link(argv, invocation, None, &Universal)
}

struct Universal;

impl NativeBackend for Universal {
    fn link<'arg: 'link, 'link>(
        &self,
        request: LinkRequest<'arg, 'link, '_>,
    ) -> bald_error::Result<()> {
        match request.input_format {
            InputFormat::Elf => bald_elf::Backend.link(request),
            InputFormat::Macho => bald_macho::Backend.link(request),
            InputFormat::Coff => bald_pe::Backend.link(request),
        }
    }
}
