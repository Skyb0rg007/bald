//! Synchronous embedded linking for every format Bald supports, chosen as the
//! command line chooses it. See `bald-link-api` for host controls.
//!
//! Arguments exclude the executable name and must already have response files
//! expanded. Like the command line's, they are OS strings, so input paths need
//! not be UTF-8.
#![expect(clippy::pub_use, reason = "re-export the types `link` names so users need only this crate")]
#[doc(inline)]
pub use bald_error_core::{Error, ErrorKind, Result};
#[doc(inline)]
pub use bald_link_api::LinkOptions;

pub fn link<I, S>(argv: I, options: &LinkOptions) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let argv: Vec<S> = argv.into_iter().collect();
    let argv: Vec<&std::ffi::OsStr> = argv.iter().map(AsRef::as_ref).collect();
    bald_link_isolate::run(&argv, options, |argv| {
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
    })
}
