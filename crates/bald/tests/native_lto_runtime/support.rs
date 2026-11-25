//! Helpers shared by this binary's modules.

use std::process::Command;
use std::process::Output;

pub(crate) fn success(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
    output
}
