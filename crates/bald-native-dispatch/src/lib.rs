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
            InputFormat::Wasm => unreachable!("Wasm dispatch precedes native link setup"),
        }
    }

    fn wasm(&self, argv: &[&str], invocation: Invocation, probe: bool) -> Option<Result<Completion, CliFailure>> {
        if bald_args_spelling::program::flavor(invocation.program()).is_some()
            || invocation.program().is_some_and(bald_args_spelling::names_ld_bfd)
        {
            return None;
        }
        let process = invocation.is_one_shot();
        let parsed = if probe {
            bald_wasm_args::parse_detected(argv, process, |paths| {
                bald_input_format::detect_paths(paths) == Some(InputFormat::Wasm)
            })?
        } else {
            bald_wasm_args::parse_link(argv, process)
        };
        if process {
            bald_memory_advice::process_heap::advise();
            bald_bumpalloc::prefer_huge_pages();
        }
        Some(
            parsed
                .and_then(|parsed| match parsed {
                    Some(parsed) => bald_wasm_frontend::run_impl(argv, process, Some(parsed)),
                    None => Ok(()),
                })
                .map(|()| Completion::default())
                .map_err(|error| {
                    CliFailure::categorized(bald_error_core::ErrorKind::InvalidInvocation, error, 1).with_color(
                        bald_args_diagnostics::color_with_operands(argv, bald_args_spelling::wasm::separate_value),
                    )
                }),
        )
    }

    fn wasm_help(&self, invocation: Invocation) -> Option<&'static str> {
        bald_args_spelling::program::flavor(invocation.program()).is_none().then_some(bald_wasm_args::HELP)
    }
}
