//! Synchronous embedded wasm32/wasm64 linking. See `bald-link-api` for host controls.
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
        let _scope = bald_execution::Scope::enter(options.max_threads())
            .map_err(|e| bald_error::categorize(bald_error_core::ErrorKind::Environment, e))?;
        bald_execution::install(|| bald_wasm_frontend::run_impl(argv, false))
            .map_err(|e| bald_error::categorize(bald_error_core::ErrorKind::Environment, e))?
            .map_err(|e| bald_error::categorize(bald_error_core::ErrorKind::MalformedInput, e))
    })
}
