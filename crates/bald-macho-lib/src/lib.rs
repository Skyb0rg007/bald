//! Synchronous embedded MACHO linking. See `bald-link-api` for host controls.
//!
//! Arguments exclude the executable name and must already have response files
//! expanded. Like the command line's, they are OS strings, so input paths need
//! not be UTF-8. Warnings and requested reports use the ordinary CLI streams.
//! Calls may run concurrently with distinct output artifacts.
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
        let invocation = bald_native_types::Invocation::embedded()
            .with_program(options.program())
            .with_max_threads(options.max_threads());
        bald_macho_frontend::link(argv, invocation).map(|_| ()).map_err(|e| e.into_error())
    })
}
