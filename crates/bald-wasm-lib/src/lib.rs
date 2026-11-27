//! Synchronous embedded wasm32/wasm64 linking.
#![expect(clippy::pub_use, reason = "re-export the types `link` names so users need only this crate")]
#[doc(inline)]
pub use bald_error_core::{Error, ErrorKind, Result};
#[doc(inline)]
pub use bald_link_api::LinkOptions;

pub fn link(args: &[&str], options: &LinkOptions) -> Result<()> {
    if options.isolated_linker().is_some() {
        return bald_link_isolate::link(args, options);
    }
    let _scope = bald_execution::Scope::enter(options.max_threads())
        .map_err(|e| bald_error::categorize(bald_error_core::ErrorKind::Environment, e))?;
    bald_execution::install(|| bald_wasm_frontend::run_impl(args, false))
        .map_err(|e| bald_error::categorize(bald_error_core::ErrorKind::Environment, e))?
        .map_err(|e| bald_error::categorize(bald_error_core::ErrorKind::MalformedInput, e))
}
