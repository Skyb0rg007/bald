//! Synchronous embedded linker with native and WebAssembly dispatch.
use bald_link_api::LinkOptions;

pub fn link(argv: &[&str], options: &LinkOptions) -> bald_error::Result<()> {
    if options.isolated_linker().is_some() {
        return bald_link_isolate::link(argv, options);
    }
    if bald_native_dispatch::is_wasm_invocation(argv, options.program()) {
        return bald_wasm_lib::link(argv, options);
    }
    let invocation = bald_native_types::Invocation::embedded()
        .with_program(options.program())
        .with_max_threads(options.max_threads());
    bald_native_dispatch::link(argv, invocation)
        .map(|_| ())
        .map_err(|e| e.into_error())
}
