//! Synchronous embedded wasm32/wasm64 linking.
use bald_link_api::LinkOptions;

pub fn link(args: &[&str], options: &LinkOptions) -> bald_error::Result<()> {
    if options.isolated_linker().is_some() {
        return bald_link_isolate::link(args, options);
    }
    let _scope = bald_execution::Scope::enter(options.max_threads())
        .map_err(|e| bald_error::categorize(bald_error::ErrorKind::Environment, e))?;
    bald_execution::install(|| bald_wasm_frontend::run_impl(args, false))
        .map_err(|e| bald_error::categorize(bald_error::ErrorKind::Environment, e))?
        .map_err(|e| bald_error::categorize(bald_error::ErrorKind::MalformedInput, e))
}
