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
            InputFormat::Elf => bald_elf_frontend::Backend.link(request),
            InputFormat::Macho => bald_macho_frontend::Backend.link(request),
            InputFormat::Coff => bald_pe_frontend::Backend.link(request),
        }
    }
}

/// Whether command-line conventions explicitly request the Wasm driver.
pub fn is_wasm_invocation(args: &[&str], program: Option<&std::ffi::OsStr>) -> bool {
    if program.is_some_and(|p| {
        matches!(
            std::path::Path::new(p).file_stem().and_then(|p| p.to_str()),
            Some("wasm-ld" | "bald-wasm")
        )
    }) {
        return true;
    }
    let mut previous = "";
    for arg in args.iter().copied().take_while(|arg| *arg != "--") {
        if matches!(arg, "--wasm" | "-mwasm32" | "-mwasm64")
            || matches!(
                (previous, arg),
                ("-m", "wasm32" | "wasm64") | ("-flavor", "wasm")
            )
        {
            return true;
        }
        previous = arg;
    }
    false
}
