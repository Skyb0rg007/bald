//! Embedded linking for ELF, Mach-O, PE/COFF and WebAssembly.
//!
//! [`link`] runs one link with a command line, as the `bald` executable
//! would. The arguments exclude the program name and must have response files
//! already expanded. They are OS strings, so paths need not be UTF-8.
//! [`LinkOptions`] sets the program name, a thread limit, and whether the link
//! runs in a separate process.
//!
//! Warnings and reports go to stderr, as on the command line. Calls may run at
//! the same time if their outputs differ.
//!
//! The format is chosen as the `bald` executable chooses it. A `wasm-ld`
//! program name, `--wasm`, `-m wasm32` or `-m wasm64` selects WebAssembly.
//! Otherwise the program name, or a leading `-flavor NAME` as in LLD, selects
//! the native format and its command-line conventions.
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
