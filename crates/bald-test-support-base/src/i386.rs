//! Execute explicitly i386 fixtures natively, with an optional ENOEXEC runner.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Apply the same configuration to native and runner commands. Callers
/// supply only i386 images; successful native execution always takes priority.
/// The runner variable names one executable, without shell argument parsing.
pub fn output(image: &Path, configure: impl Fn(&mut Command)) -> io::Result<Output> {
    let mut native = Command::new(image);
    configure(&mut native);
    match native.output() {
        Err(error) if error.raw_os_error() == Some(8) => {
            let Some(runner) = std::env::var_os("BALD_TEST_I386_RUNNER") else {
                return Err(error);
            };
            let mut fallback = Command::new(runner);
            fallback.arg(image);
            configure(&mut fallback);
            fallback.output()
        }
        result => result,
    }
}

pub fn run(image: &Path) -> io::Result<Output> {
    output(image, |_| {})
}

/// The native default is unchanged; cross fixtures may name a genuine loader.
pub fn loader() -> PathBuf {
    std::env::var_os("BALD_TEST_I386_LOADER").map_or_else(|| PathBuf::from("/lib/ld-linux.so.2"), PathBuf::from)
}
