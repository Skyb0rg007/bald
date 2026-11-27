//! GNU ld 2.44 applies -nostdlib when SEARCH_DIR is parsed, including INCLUDE lookup.
use bald_args::{ParseOutcome, parse_with_diagnostics_and_program};
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parse<'a>(words: &[&'a str]) -> bald_error_core::Result<ParseOutcome<'a>> {
    parse_with_diagnostics_and_program(&Diagnostics::default(), words.iter().copied(), Some(OsStr::new("ld")))
}

#[test]
fn nostdlib_suppresses_new_script_directories_but_keeps_earlier_ones() {
    let temp = tempfile::tempdir().unwrap();
    let library = temp.path().join("d");
    std::fs::create_dir(&library).unwrap();
    std::fs::write(library.join("nested.ld"), "SECTIONS { .text : { *(.text) } }\n").unwrap();
    let script = temp.path().join("main.ld");
    std::fs::write(&script, format!("SEARCH_DIR(\"{}\")\nINCLUDE nested.ld\n", library.display())).unwrap();
    let script = script.to_str().unwrap();
    assert!(parse(&["-nostdlib", "-T", script, "input.o"]).is_err());
    assert!(matches!(parse(&["-T", script, "-nostdlib", "input.o"]).unwrap(), ControlFlow::Continue(_)));
}
