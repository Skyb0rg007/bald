#![expect(clippy::pub_use, reason = "re-export the types `link` names so users need only this crate")]
#[doc(inline)]
pub use bald_error_core::{Error, ErrorKind, Result};
#[doc(inline)]
pub use bald_link_api::LinkOptions;

pub fn link(argv: &[&str], options: &LinkOptions) -> Result<()> {
    if options.isolated_linker().is_some() {
        return bald_link_isolate::link(argv, options);
    }
    if bald_args_spelling::program::is_wasm_invocation(argv, options.program()) {
        return bald_wasm_lib::link(argv, options);
    }
    // lld's leading `-flavor NAME` picks the personality argv[0] would.
    let (argv, program) = match argv {
        ["-flavor", name, rest @ ..] => match bald_response::flavor_program(name) {
            Some(program) => (rest, Some(std::ffi::OsStr::new(program))),
            None => (argv, options.program()),
        },
        _ => (argv, options.program()),
    };
    let invocation =
        bald_native_types::Invocation::embedded().with_program(program).with_max_threads(options.max_threads());
    bald_native_dispatch::link(argv, invocation).map(|_| ()).map_err(|e| e.into_error())
}
