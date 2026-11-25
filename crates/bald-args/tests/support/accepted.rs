use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;

pub fn accepted(program: &str, options: &[&str]) -> bool {
    parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        options.iter().copied().chain(["input.o"]),
        Some(OsStr::new(program)),
    )
    .is_ok()
}
