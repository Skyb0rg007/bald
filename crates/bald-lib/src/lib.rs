//! Embedded linking for ELF, Mach-O, PE/COFF and WebAssembly.
//!
//! [`link`] runs one link with typed inputs, output, and target settings.
//! [`LinkOptions`] sets a thread limit and controls process isolation.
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
#![expect(clippy::pub_use, reason = "expose the public request and error types through the library crate")]
mod request;
mod request_types;

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

#[doc(inline)]
pub use bald_error_core::{Error, ErrorKind, Result};
#[doc(inline)]
pub use request_types::{
    ElfOptions, ElfOutput, LinkInput, LinkRequest, LinkTarget, MachoArchitecture, MachoOptions, MachoOutput,
    MachoPlatform, MachoPlatformVersion, PeEntry, PeOptions, PeOutput, PeSubsystem, WasmAddressWidth, WasmEntry,
    WasmOptions, WasmOutput,
};

/// Host controls for a typed link request. The request chooses the driver.
#[derive(Clone, Debug, Default)]
pub struct LinkOptions {
    host: bald_link_api::LinkOptions,
}

impl LinkOptions {
    /// Run this link in a universal or matching format-specific Bald executable.
    #[must_use]
    pub fn with_isolated_linker(mut self, path: impl Into<PathBuf>) -> Self {
        self.host = self.host.with_isolated_linker(path);
        self
    }

    pub fn isolated_linker(&self) -> Option<&Path> {
        self.host.isolated_linker()
    }

    /// Limit the number of workers this link may use.
    #[must_use]
    pub fn with_max_threads(mut self, maximum: NonZeroUsize) -> Self {
        self.host = self.host.with_max_threads(maximum);
        self
    }

    pub fn max_threads(&self) -> Option<NonZeroUsize> {
        self.host.max_threads()
    }
}

/// Link using a typed request. The request selects the format and driver
/// conventions, and `options` supplies the thread limit and process isolation.
/// Use the universal `bald` or a matching format-specific Bald executable
/// for isolation.
///
/// For PE requests, the typed arguments take the place of the `LINK` and
/// `_LINK_` command-line defaults. Library search paths from `LIB` are
/// available in either mode.
///
/// Use UTF-8 paths for the output, library search directories, and archives
/// named by [`LinkInput::WholeArchive`] in Mach-O and PE requests. On Unix,
/// [`LinkInput::File`] accepts non-UTF-8 paths.
pub fn link(request: &LinkRequest, options: &LinkOptions) -> Result<()> {
    use bald_args_spelling::program::{Flavor, request_program};
    let flavor = request::flavor(&request.target);
    let program = request_program(flavor);
    let options = &options.host;
    let argv = request::arguments(request, flavor, program)?;
    if flavor == Flavor::Wasm && options.isolated_linker().is_none() {
        return bald_wasm_lib::link(&argv[2..], options);
    }
    let argv = argv.iter().map(std::ffi::OsString::as_os_str).collect::<Vec<_>>();
    // The COFF CLI prepends switches from these variables. An embedded
    // request goes straight to the parser and skips that CLI startup.
    let removed_env: &[&str] = if flavor == Flavor::Coff { &["LINK", "_LINK_"] } else { &[] };
    bald_link_isolate::run_without_env(&argv, options, removed_env, |argv| {
        let invocation = bald_native_types::Invocation::embedded()
            .with_program(Some(std::ffi::OsStr::new(program)))
            .with_max_threads(options.max_threads());
        bald_native_dispatch::link(&argv[2..], invocation).map(|_| ()).map_err(|e| e.into_error())
    })
}
