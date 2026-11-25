use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

pub fn checked(program: &str, argv: &[&str]) -> Result<(), String> {
    match parse_with_diagnostics_and_program(&Diagnostics::default(), argv.iter().copied(), Some(OsStr::new(program))) {
        Ok(ControlFlow::Continue(_)) => Ok(()),
        Ok(ControlFlow::Break(_)) => panic!("unexpected print request"),
        Err(error) => Err(error.to_string()),
    }
}
