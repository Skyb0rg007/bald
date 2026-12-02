//! Embedded WebAssembly (wasm32 and wasm64) linking.
//!
//! [`link`] runs one link with a command line, as the `bald-wasm` executable
//! would. The arguments exclude the program name and must have response files
//! already expanded. They are OS strings, so paths need not be UTF-8.
//! [`LinkOptions`] sets a thread limit and whether the link runs in a
//! separate process.
//!
//! Warnings and reports go to stderr, as on the command line. Calls may run at
//! the same time if their outputs differ.
//!
//! # LTO
//!
//! The default `lto` feature builds Bald's LLVM LTO helper when this crate is
//! built. That needs an LLVM development SDK and a C++17 compiler, found
//! through `LLVM_CONFIG` or `llvm-config` on `PATH`; links that use LTO then
//! load that SDK's `libLTO` at run time. See the
//! [LTO requirements](https://github.com/kevinheavey/bald/blob/main/crates/bald-wasm/LTO.md#build-time-and-runtime-requirements).
//! With `default-features = false`, no LLVM is needed, and a link that needs
//! LTO fails.
#![expect(clippy::pub_use, reason = "re-export the types `link` names so users need only this crate")]
#[doc(inline)]
pub use bald_error_core::{Error, ErrorKind, Result};
#[doc(inline)]
pub use bald_link_api::ProcessLinkOptions as LinkOptions;

pub fn link<I, S>(argv: I, options: &LinkOptions) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let argv: Vec<S> = argv.into_iter().collect();
    let argv: Vec<&std::ffi::OsStr> = argv.iter().map(AsRef::as_ref).collect();
    let program = std::ffi::OsStr::new("bald-wasm");
    bald_link_isolate::run(&argv, options, bald_env::isolated::Target::Wasm, program, |argv| {
        let _scope = bald_execution::Scope::enter(options.max_threads())
            .map_err(|e| bald_error::categorize(bald_error_core::ErrorKind::Environment, e))?;
        bald_execution::install(|| bald_wasm_frontend::run_impl(argv, false, None))
            .map_err(|e| bald_error::categorize(bald_error_core::ErrorKind::Environment, e))?
            .map_err(|e| bald_error::categorize(bald_error_core::ErrorKind::InvalidInput, e))
    })
}
